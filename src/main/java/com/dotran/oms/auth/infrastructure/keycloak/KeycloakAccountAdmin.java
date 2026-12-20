package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.AccountNotVisibleException;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.HandleTakenException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.NewPassword;
import com.dotran.oms.auth.domain.model.StaffUserId;
import com.dotran.oms.auth.infrastructure.keycloak.KeycloakErrorMapper.Kind;
import com.dotran.oms.core.domain.id.UserId;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import lombok.extern.slf4j.Slf4j;

import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.EnumSet;
import java.util.Set;

/**
 * Keycloak admin writes as {@code oms-auth-admin}, with the admin token the scheduler holds (never fetched here; a 401
 * asks for an early fetch, as the account read does). Two breakers of their own, never read by sign-in's availability
 * (ADR 0009): {@code keycloak-sign-up} for create (anyone with the sign-up form can trip it, so it must not block the
 * session actions) and {@code keycloak-account} for the session actions. The outcome is recorded by hand:
 * <ul>
 *   <li>success: an answer the operation expects, about the user and not about Keycloak's health: for create 201,
 *       409 and a password-policy 400; for sign out everywhere 204 and 403/404 (a user the admin client cannot see);
 *       for the password reset 204, a password-policy 400 (history included) and 403/404;</li>
 *   <li>failure: 429, 5xx, I/O, timeout, an answer over the cap, and any other answer (a misconfiguration: ERROR and
 *       {@code auth.keycloak.misconfigured}). A 403 to create is one: the body is fixed, so only a broken {@code staff}
 *       permission causes it (the platform admin's handle answers 409, pinned by {@code AccountActionsIT});</li>
 *   <li>not recorded: not sent (breaker refused, no admin token, no time left), and an admin 401.</li>
 * </ul>
 * The create body is fixed: {@code username}, {@code enabled}, {@code groups: ["/staff"]}, one non-temporary password
 * credential; never an email, a name, a role or an attribute. Logs carry the operation and a fixed reason only.
 */
@Slf4j
class KeycloakAccountAdmin implements AccountAdmin {

    static final String OP_CREATE = "sign_up";
    static final String OP_SIGN_OUT_EVERYWHERE = "sign_out_everywhere";
    static final String OP_RESET_PASSWORD = "reset_password";
    static final String STAFF_GROUP = "/staff";
    private static final Duration RETRY_AFTER = Duration.ofSeconds(5);
    private static final Duration HALF_OPEN_RETRY_AFTER = Duration.ofSeconds(1);

    private final KeycloakProperties props;
    private final KeycloakHttp http;
    private final KeycloakErrorMapper errors;
    private final AdminTokenHolder adminToken;
    private final CircuitBreaker signUpBreaker;
    private final CircuitBreaker accountBreaker;
    private final Duration openRetryAfter;
    private final KeycloakCallMetrics metrics;
    private final ObjectMapper json;

    KeycloakAccountAdmin(KeycloakProperties props, KeycloakHttp http, KeycloakErrorMapper errors,
                         AdminTokenHolder adminToken, CircuitBreaker signUpBreaker, CircuitBreaker accountBreaker,
                         Duration openRetryAfter, KeycloakCallMetrics metrics, ObjectMapper json) {
        this.props = props;
        this.http = http;
        this.errors = errors;
        this.adminToken = adminToken;
        this.signUpBreaker = signUpBreaker;
        this.accountBreaker = accountBreaker;
        this.openRetryAfter = openRetryAfter;
        this.metrics = metrics;
        this.json = json;
    }

    @Override
    public UserId create(Handle handle, NewPassword password, Deadline deadline) {
        ObjectNode body = json.createObjectNode();
        body.put("username", handle.value());
        body.put("enabled", true);
        body.putArray("groups").add(STAFF_GROUP);
        ObjectNode credential = body.putArray("credentials").addObject();
        credential.put("type", "password");
        credential.put("value", password.value());
        credential.put("temporary", false);
        byte[] bytes;
        try {
            bytes = json.writeValueAsBytes(body);
        } catch (Exception e) {
            throw new AdminWriteRefusedException("SERIALIZATION", RETRY_AFTER); // never with a message: it holds the body
        }
        Answer answer = write(OP_CREATE, signUpBreaker, props.adminUri("/users"), bytes, deadline, CREATE_ANSWERS);
        if (answer.kind() == Kind.OK && createdId(answer.response()) == null) {
            // the user was created but its id cannot be read: sent and applied, so never "refused"; a retry answers 409
            signUpBreaker.onError(0, TimeUnit.NANOSECONDS, new IllegalStateException("NO_LOCATION"));
            log.error("Keycloak {} created the user without a usable Location: check that app.keycloak.base-url "
                    + "reaches Keycloak's admin API at /admin/realms/{}/users", OP_CREATE, props.getRealm());
            metrics.misconfigured(OP_CREATE);
            metrics.call(OP_CREATE, "no_location");
            throw new IdentityProviderUnavailableException("NO_LOCATION", RETRY_AFTER);
        }
        switch (answer.kind()) {
            case OK -> {
                metrics.call(OP_CREATE, "ok");
                return createdId(answer.response());
            }
            case CONFLICT -> {
                metrics.call(OP_CREATE, "conflict");
                throw new HandleTakenException();
            }
            case PASSWORD_POLICY -> {
                metrics.call(OP_CREATE, "password_policy");
                throw new PasswordPolicyException();
            }
            default -> throw new IllegalStateException("unhandled " + answer.kind());
        }
    }

    @Override
    public void signOutEverywhere(UserId userId, Deadline deadline) {
        if (!StaffUserId.isValid(userId.getValue())) {
            throw new AccountNotVisibleException(); // never put into a URL
        }
        Answer answer = write(OP_SIGN_OUT_EVERYWHERE, accountBreaker,
                props.adminUri("/users/" + userId.getValue() + "/logout"), null, deadline, SIGN_OUT_ANSWERS);
        if (answer.kind() == Kind.NOT_VISIBLE) {
            metrics.call(OP_SIGN_OUT_EVERYWHERE, "not_visible");
            throw new AccountNotVisibleException();
        }
        metrics.call(OP_SIGN_OUT_EVERYWHERE, "ok");
    }

    private static final Set<Kind> CREATE_ANSWERS = EnumSet.of(Kind.OK, Kind.CONFLICT, Kind.PASSWORD_POLICY);
    private static final Set<Kind> SIGN_OUT_ANSWERS = EnumSet.of(Kind.OK, Kind.NOT_VISIBLE);
    private static final Set<Kind> RESET_ANSWERS = EnumSet.of(Kind.OK, Kind.PASSWORD_POLICY, Kind.NOT_VISIBLE);

    @Override
    public void resetPassword(UserId userId, NewPassword password, Deadline deadline) {
        if (!StaffUserId.isValid(userId.getValue())) {
            throw new AccountNotVisibleException(); // never put into a URL
        }
        ObjectNode body = json.createObjectNode();
        body.put("type", "password");
        body.put("value", password.value());
        body.put("temporary", false);
        byte[] bytes;
        try {
            bytes = json.writeValueAsBytes(body);
        } catch (Exception e) {
            throw new AdminWriteRefusedException("SERIALIZATION", RETRY_AFTER); // never with a message: it holds the body
        }
        Answer answer = writeAs(true, OP_RESET_PASSWORD, accountBreaker,
                props.adminUri("/users/" + userId.getValue() + "/reset-password"), bytes, deadline, RESET_ANSWERS);
        switch (answer.kind()) {
            case OK -> metrics.call(OP_RESET_PASSWORD, "ok");
            case PASSWORD_POLICY -> {
                metrics.call(OP_RESET_PASSWORD, "password_policy");
                throw new PasswordPolicyException();
            }
            case NOT_VISIBLE -> {
                metrics.call(OP_RESET_PASSWORD, "not_visible");
                throw new AccountNotVisibleException();
            }
            default -> throw new IllegalStateException("unhandled " + answer.kind());
        }
    }

    /** A sent write answered with one of the kinds the operation expects. */
    private record Answer(Kind kind, KeycloakResponse response) {
    }

    /**
     * One admin write through {@code breaker}, its outcome recorded by hand (class comment). Returns an answer of
     * {@code expected} (a breaker success); throws everything else, recorded once.
     */
    private Answer write(String op, CircuitBreaker breaker, URI uri, byte[] body, Deadline deadline,
                         Set<Kind> expected) {
        return writeAs(false, op, breaker, uri, body, deadline, expected);
    }

    /** {@link #write} as a POST, or as a PUT when {@code put}. */
    private Answer writeAs(boolean put, String op, CircuitBreaker breaker, URI uri, byte[] body, Deadline deadline,
                           Set<Kind> expected) {
        String token = adminToken.current().orElse(null);
        if (token == null) {
            metrics.call(op, "no_admin_token");
            throw new GrantNotSentException("NO_ADMIN_TOKEN", RETRY_AFTER);
        }
        if (!http.hasTimeFor(deadline)) {
            metrics.call(op, "no_time_left");
            throw new GrantNotSentException("NO_TIME_LEFT", RETRY_AFTER);
        }
        if (!breaker.tryAcquirePermission()) {
            metrics.call(op, "breaker_open");
            boolean halfOpen = breaker.getState() == CircuitBreaker.State.HALF_OPEN;
            throw new GrantNotSentException("BREAKER_OPEN", halfOpen ? HALF_OPEN_RETRY_AFTER : openRetryAfter);
        }
        long start = System.nanoTime();
        KeycloakResponse response;
        try {
            response = put ? http.putJson(uri, token, body, deadline) : http.postJson(uri, token, body, deadline);
        } catch (KeycloakCallException e) {
            if (e.reason() == KeycloakCallException.Reason.NO_TIME_LEFT) {
                breaker.releasePermission(); // checked before sending: nothing was sent
                metrics.call(op, "no_time_left");
                throw new GrantNotSentException("NO_TIME_LEFT", RETRY_AFTER);
            }
            breaker.onError(elapsed(start), TimeUnit.NANOSECONDS, e);
            log.warn("Keycloak {} failed: {}", op, e.reason());
            metrics.call(op, e.reason().name().toLowerCase(Locale.ROOT));
            throw new IdentityProviderUnavailableException(e.reason().name(), RETRY_AFTER); // sent, outcome unknown
        } catch (RuntimeException e) {
            breaker.onError(elapsed(start), TimeUnit.NANOSECONDS, e);
            log.error("Keycloak {} failed unexpectedly: {}", op, e.getClass().getName());
            metrics.call(op, "error");
            throw new IdentityProviderUnavailableException("ERROR", RETRY_AFTER);
        }
        Kind kind = errors.adminWrite(response);
        if (expected.contains(kind)) {
            if (kind != Kind.OK || breaker != signUpBreaker || createdId(response) != null) {
                breaker.onSuccess(elapsed(start), TimeUnit.NANOSECONDS); // an unusable 201 is recorded by create
            }
            return new Answer(kind, response);
        }
        switch (kind) {
            case ADMIN_TOKEN_REFUSED -> {
                breaker.releasePermission(); // a token problem, not Keycloak's health
                log.warn("Keycloak refused the admin token on {}; an early fetch is requested", op);
                adminToken.requestEarlyFetch();
                metrics.call(op, "admin_token_refused");
                throw new AdminWriteRefusedException("ADMIN_TOKEN_REFUSED", RETRY_AFTER);
            }
            case UNAVAILABLE -> {
                breaker.onError(elapsed(start), TimeUnit.NANOSECONDS, new IllegalStateException("UNAVAILABLE"));
                log.warn("Keycloak {} unavailable: status {}", op, response.status());
                metrics.call(op, "unavailable");
                throw new IdentityProviderUnavailableException("UNAVAILABLE", RETRY_AFTER); // sent, outcome unknown
            }
            default -> {
                breaker.onError(elapsed(start), TimeUnit.NANOSECONDS, new IllegalStateException("MISCONFIGURED"));
                log.error("Keycloak {} answered status {} that this service cannot use: check the oms-auth-admin "
                        + "permission on the staff group and the realm", op, response.status());
                metrics.misconfigured(op);
                metrics.call(op, "misconfigured");
                throw new AdminWriteRefusedException("MISCONFIGURED", RETRY_AFTER);
            }
        }
    }

    /**
     * The id from {@code Location}: its path must end in {@code /admin/realms/<realm>/users/<lower-case UUID>}; else
     * null. Only the tail is matched: Keycloak builds {@code Location} from its own hostname settings, which behind a
     * proxy need not share the path of {@code app.keycloak.base-url}.
     */
    private UserId createdId(KeycloakResponse response) {
        String location = response.location();
        if (location == null) {
            return null;
        }
        try {
            String path = URI.create(location).getPath();
            String tail = "/admin/realms/" + props.getRealm() + "/users/";
            int at = path == null ? -1 : path.lastIndexOf(tail);
            if (at < 0 || (at > 0 && path.charAt(at - 1) == '/')) {
                return null;
            }
            String id = path.substring(at + tail.length());
            return StaffUserId.isValid(id) ? UserId.of(id) : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static long elapsed(long start) {
        return System.nanoTime() - start;
    }
}
