package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.CredentialsRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.exception.UnusableGrantException;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.infrastructure.keycloak.KeycloakErrorMapper.Kind;
import io.github.resilience4j.circuitbreaker.CallNotPermittedException;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import lombok.extern.slf4j.Slf4j;

import java.time.Duration;
import java.util.Locale;
import java.util.Optional;

/**
 * Keycloak's token endpoint on client {@code oms-auth}, behind the {@code keycloak-token} circuit breaker (password
 * grant, refresh, logout). Every failure other than {@code invalid_grant} counts toward the breaker, a
 * misconfiguration included, so an open breaker turns them into an honest 503. Two logouts are not breaker outcomes:
 * {@link #endSession} (a refused sign-in, outside the breaker) and the one ending an unusable refresh's session (run
 * inside the refresh's breaker call, so it needs no permission of its own and is not recorded separately). Logs the
 * operation and a fixed reason, never a body, token or Keycloak message.
 */
@Slf4j
class KeycloakIdentityProvider implements IdentityProvider {

    static final String OP_REFRESH = "refresh";
    static final String OP_LOGOUT = "logout";
    static final String OP_GRANT = "grant";
    static final String OP_SESSION_END = "session_end";
    private static final String TOKEN_PATH = "/protocol/openid-connect/token";
    private static final String LOGOUT_PATH = "/protocol/openid-connect/logout";

    private final KeycloakProperties props;
    private final KeycloakHttp http;
    private final KeycloakErrorMapper errors;
    private final TokenResponseParser parser;
    private final CircuitBreaker breaker;
    private final KeycloakCallMetrics metrics;
    private final Duration openRetryAfter;

    KeycloakIdentityProvider(KeycloakProperties props, KeycloakHttp http, KeycloakErrorMapper errors,
                             TokenResponseParser parser, CircuitBreaker breaker, Duration openRetryAfter,
                             KeycloakCallMetrics metrics) {
        this.props = props;
        this.http = http;
        this.errors = errors;
        this.parser = parser;
        this.breaker = breaker;
        this.metrics = metrics;
        this.openRetryAfter = openRetryAfter;
    }

    @Override
    public TokenGrant passwordGrant(Handle handle, Password password, Deadline deadline) {
        HttpForm form = clientForm().with("grant_type", "password").with("username", handle.value())
                .with("password", password.value());
        Answer answer = callThroughBreaker(OP_GRANT, TOKEN_PATH, form, deadline);
        if (answer.grant() == null) {
            metrics.call(OP_GRANT, "invalid_grant");
            throw new CredentialsRefusedException();
        }
        metrics.call(OP_GRANT, "ok");
        return answer.grant();
    }

    @Override
    public TokenGrant refresh(RefreshToken refreshToken, Deadline deadline) {
        HttpForm form = clientForm().with("grant_type", "refresh_token").with("refresh_token", refreshToken.value());
        Answer answer = callThroughBreaker(OP_REFRESH, TOKEN_PATH, form, deadline);
        if (answer.grant() == null) {
            metrics.call(OP_REFRESH, "invalid_grant");
            throw new SessionEndedException();
        }
        metrics.call(OP_REFRESH, "ok");
        return answer.grant();
    }

    @Override
    public void logout(RefreshToken refreshToken, Deadline deadline) {
        HttpForm form = clientForm().with("refresh_token", refreshToken.value());
        Answer answer = callThroughBreaker(OP_LOGOUT, LOGOUT_PATH, form, deadline);
        metrics.call(OP_LOGOUT, answer.invalidGrant() ? "invalid_grant" : "ok");
    }

    /** The logout of a refused sign-in: no breaker sees it (plan §3 step 5; carried from the PR 1a review). */
    @Override
    public void endSession(RefreshToken refreshToken, Deadline deadline) {
        HttpForm form = clientForm().with("refresh_token", refreshToken.value());
        if (!http.hasTimeFor(deadline)) {
            metrics.call(OP_SESSION_END, "no_time_left");
            throw unavailable("NO_TIME_LEFT");
        }
        Answer answer = exchange(OP_SESSION_END, LOGOUT_PATH, form, deadline);
        metrics.call(OP_SESSION_END, answer.invalidGrant() ? "invalid_grant" : "ok");
    }

    private HttpForm clientForm() {
        return new HttpForm().with("client_id", props.getTokenClient().getId())
                .with("client_secret", props.getTokenClient().getSecret());
    }

    /**
     * A usable answer: {@code invalid_grant}, or OK with (for a grant or refresh) the parsed grant, read once. A grant
     * of null with {@code invalidGrant} false is an OK logout.
     */
    private record Answer(boolean invalidGrant, TokenGrant grant) {
    }

    /**
     * Calls the token or logout endpoint through the breaker (see {@link #exchange}); throws
     * {@link IdentityProviderUnavailableException} for everything that is not an {@link Answer}.
     */
    private Answer callThroughBreaker(String op, String path, HttpForm form, Deadline deadline) {
        if (!http.hasTimeFor(deadline)) {
            // never called: not a breaker outcome
            metrics.call(op, "no_time_left");
            throw new GrantNotSentException("NO_TIME_LEFT", RETRY_AFTER);
        }
        try {
            return breaker.executeCheckedSupplier(() -> exchange(op, path, form, deadline));
        } catch (CallNotPermittedException e) {
            // open, or half-open with its trial calls in use: nothing was sent. Half-open frees up within a call.
            metrics.call(op, "breaker_open");
            boolean halfOpen = breaker.getState() == CircuitBreaker.State.HALF_OPEN;
            throw new GrantNotSentException("BREAKER_OPEN", halfOpen ? HALF_OPEN_RETRY_AFTER : openRetryAfter);
        } catch (IdentityProviderUnavailableException e) {
            throw e;
        } catch (Throwable e) {
            log.error("Keycloak {} failed unexpectedly: {}", op, e.getClass().getName());
            metrics.call(op, "error");
            throw unavailable("ERROR");
        }
    }

    /**
     * One call, sorted: OK or INVALID_GRANT returned as an {@link Answer}; everything else logged, counted and thrown as
     * unavailable. An OK grant or refresh is parsed here, so an unusable one counts as a breaker failure. The session an
     * unusable grant opened is handed to the caller ({@link UnusableGrantException}: sign-in ends it after its answer);
     * one of an unusable refresh is ended here.
     */
    private Answer exchange(String op, String path, HttpForm form, Deadline deadline) {
        KeycloakResponse response;
        try {
            response = http.postForm(props.realmUri(path), form, deadline);
        } catch (KeycloakCallException e) {
            log.warn("Keycloak {} failed: {}", op, e.reason());
            metrics.call(op, e.reason().name().toLowerCase(Locale.ROOT));
            if (e.reason() == KeycloakCallException.Reason.NO_TIME_LEFT) {
                throw new GrantNotSentException(e.reason().name(), RETRY_AFTER); // checked before sending
            }
            throw unavailable(e.reason().name());
        }
        Kind kind = errors.token(response);
        boolean needsGrant = OP_REFRESH.equals(op) || OP_GRANT.equals(op);
        TokenGrant grant = null;
        if (kind == Kind.OK && needsGrant) {
            grant = parser.grant(response.body()).orElse(null);
            if (grant == null) {
                misconfigured(op, response);
                Optional<RefreshToken> open = parser.refreshToken(response.body());
                if (OP_GRANT.equals(op)) {
                    throw new UnusableGrantException(open.orElse(null), RETRY_AFTER);
                }
                open.ifPresent(token -> endUnusableSession(op, token, deadline));
                throw unavailable("MISCONFIGURED");
            }
        }
        switch (kind) {
            case OK -> {
                return new Answer(false, grant);
            }
            case INVALID_GRANT -> {
                return new Answer(true, null);
            }
            case MISCONFIGURED -> {
                misconfigured(op, response);
                throw unavailable("MISCONFIGURED");
            }
            default -> {
                log.warn("Keycloak {} unavailable: status {}", op, response.status());
                metrics.call(op, "unavailable");
                throw unavailable("UNAVAILABLE");
            }
        }
    }

    private void misconfigured(String op, KeycloakResponse response) {
        log.error("Keycloak {} answered status {} that this service cannot use: check the oms-auth client and the "
                + "realm", op, response.status());
        metrics.misconfigured(op);
        metrics.call(op, "misconfigured");
    }

    /**
     * Ends the session an unusable refresh answer may have opened (a refresh has no timing to protect). Runs inside the
     * refresh's breaker call but is not an outcome of its own; {@link #exchange} counts its failures, the outcome is
     * counted here.
     */
    private void endUnusableSession(String op, RefreshToken refreshToken, Deadline deadline) {
        if (!http.hasTimeFor(deadline)) {
            metrics.call(OP_SESSION_END, "no_time_left");
            return;
        }
        try {
            Answer answer = exchange(OP_SESSION_END, LOGOUT_PATH,
                    clientForm().with("refresh_token", refreshToken.value()), deadline);
            metrics.call(OP_SESSION_END, answer.invalidGrant() ? "invalid_grant" : "ok");
        } catch (RuntimeException e) {
            log.error("Ending the session of an unusable {} answer failed: {}", op, e.getClass().getSimpleName());
        }
    }

    private static final Duration HALF_OPEN_RETRY_AFTER = Duration.ofSeconds(1);
    private static final Duration RETRY_AFTER = Duration.ofSeconds(5);

    private static IdentityProviderUnavailableException unavailable(String reason) {
        return new IdentityProviderUnavailableException(reason, RETRY_AFTER);
    }
}
