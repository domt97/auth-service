package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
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
 * Keycloak's token endpoint on client {@code oms-auth}, behind the {@code keycloak-token} circuit breaker. Every
 * failure other than {@code invalid_grant} counts toward the breaker, a misconfiguration included, so an open breaker
 * turns them into an honest 503. Logs the operation and a fixed reason, never a body, token or Keycloak message.
 */
@Slf4j
class KeycloakIdentityProvider implements IdentityProvider {

    static final String OP_REFRESH = "refresh";
    static final String OP_LOGOUT = "logout";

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
    public TokenGrant refresh(RefreshToken refreshToken, Deadline deadline) {
        HttpForm form = clientForm().with("grant_type", "refresh_token").with("refresh_token", refreshToken.value());
        KeycloakResponse response = callToken(OP_REFRESH, form, deadline);
        Kind kind = errors.token(response);
        if (kind == Kind.INVALID_GRANT) {
            metrics.call(OP_REFRESH, "invalid_grant");
            throw new SessionEndedException();
        }
        // OK with an unreadable body is already MISCONFIGURED inside callToken
        Optional<TokenGrant> grant = parser.grant(response.body());
        metrics.call(OP_REFRESH, "ok");
        return grant.orElseThrow();
    }

    @Override
    public void logout(RefreshToken refreshToken, Deadline deadline) {
        HttpForm form = clientForm().with("refresh_token", refreshToken.value());
        KeycloakResponse response = callToken(OP_LOGOUT, form, deadline);
        metrics.call(OP_LOGOUT, errors.token(response) == Kind.INVALID_GRANT ? "invalid_grant" : "ok");
    }

    private HttpForm clientForm() {
        return new HttpForm().with("client_id", props.getTokenClient().getId())
                .with("client_secret", props.getTokenClient().getSecret());
    }

    /**
     * Calls the token or logout endpoint through the breaker. Returns an OK or INVALID_GRANT answer (a refresh's OK body
     * is checked here, so an unusable one counts as a failure); throws {@link IdentityProviderUnavailableException}
     * for everything else.
     */
    private KeycloakResponse callToken(String op, HttpForm form, Deadline deadline) {
        String path = OP_LOGOUT.equals(op) ? "/protocol/openid-connect/logout" : "/protocol/openid-connect/token";
        if (!http.hasTimeFor(deadline)) {
            // never called: not a breaker outcome
            metrics.call(op, "no_time_left");
            throw unavailable("NO_TIME_LEFT");
        }
        try {
            return breaker.executeCheckedSupplier(() -> {
                KeycloakResponse response;
                try {
                    response = http.postForm(props.realmUri(path), form, deadline);
                } catch (KeycloakCallException e) {
                    log.warn("Keycloak {} failed: {}", op, e.reason());
                    metrics.call(op, e.reason().name().toLowerCase(Locale.ROOT));
                    throw unavailable(e.reason().name());
                }
                Kind kind = errors.token(response);
                if (kind == Kind.OK && OP_REFRESH.equals(op) && parser.grant(response.body()).isEmpty()) {
                    kind = Kind.MISCONFIGURED;
                }
                switch (kind) {
                    case OK, INVALID_GRANT -> {
                        return response;
                    }
                    case MISCONFIGURED -> {
                        log.error("Keycloak {} answered status {} that this service cannot use: check the oms-auth "
                                + "client and the realm", op, response.status());
                        metrics.misconfigured(op);
                        metrics.call(op, "misconfigured");
                        throw unavailable("MISCONFIGURED");
                    }
                    default -> {
                        log.warn("Keycloak {} unavailable: status {}", op, response.status());
                        metrics.call(op, "unavailable");
                        throw unavailable("UNAVAILABLE");
                    }
                }
            });
        } catch (CallNotPermittedException e) {
            metrics.call(op, "breaker_open");
            throw new IdentityProviderUnavailableException("BREAKER_OPEN", openRetryAfter);
        } catch (IdentityProviderUnavailableException e) {
            throw e;
        } catch (Throwable e) {
            log.error("Keycloak {} failed unexpectedly: {}", op, e.getClass().getName());
            metrics.call(op, "error");
            throw unavailable("ERROR");
        }
    }

    private static IdentityProviderUnavailableException unavailable(String reason) {
        return new IdentityProviderUnavailableException(reason, Duration.ofSeconds(5));
    }
}
