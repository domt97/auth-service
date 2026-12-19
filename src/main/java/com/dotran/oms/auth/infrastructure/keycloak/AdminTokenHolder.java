package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.infrastructure.keycloak.KeycloakErrorMapper.Kind;
import com.dotran.oms.auth.infrastructure.keycloak.TokenResponseParser.AdminToken;
import io.github.resilience4j.circuitbreaker.CallNotPermittedException;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The admin token of client {@code oms-auth-admin} (client credentials), held for the account reads of sign-in.
 * <ul>
 *   <li>Fetched <b>only by the scheduler</b>, every {@code admin-token-tick} (5 s): when none is held or it expires
 *       within {@code admin-token-refresh-ahead} (30 s). Never fetched on a request path.</li>
 *   <li>A failed fetch is not cached and changes nothing: the held token stays valid until its own expiry, and the
 *       next tick retries.</li>
 *   <li>The {@code keycloak-admin} breaker sees only these scheduled fetches, so its state never depends on a sign-in's
 *       password (round-4 review of the plan).</li>
 *   <li>{@link #requestEarlyFetch()} (an admin 401 during a sign-in) never drops the held token; the next tick fetches
 *       a new one (at most one per tick), and that early fetch's result is <b>not</b> recorded in the breaker.</li>
 * </ul>
 */
@Slf4j
class AdminTokenHolder {

    static final String OP = "admin_token";
    /**
     * The held token counts as expired this long before Keycloak's expiry (at most half its lifetime): the expiry is
     * counted from when the answer arrived, and a token Keycloak already rejects would turn a correct staff password
     * into a refusal (review of PR 1b, round 1).
     */
    static final long EXPIRY_SKEW_SECONDS = 10;
    private static final Duration FETCH_BUDGET = Duration.ofSeconds(3);

    private record Held(String value, Instant expiresAt) {
        @Override
        public String toString() {
            return "Held[expiresAt=" + expiresAt + ", value=redacted]";
        }
    }

    private final KeycloakProperties props;
    private final KeycloakHttp http;
    private final KeycloakErrorMapper errors;
    private final TokenResponseParser parser;
    private final CircuitBreaker breaker;
    private final KeycloakCallMetrics metrics;
    private final Clock clock;
    private final AtomicReference<Held> held = new AtomicReference<>();
    private final AtomicBoolean earlyRequested = new AtomicBoolean();

    AdminTokenHolder(KeycloakProperties props, KeycloakHttp http, KeycloakErrorMapper errors,
                     TokenResponseParser parser, CircuitBreaker breaker, KeycloakCallMetrics metrics, Clock clock) {
        this.props = props;
        this.http = http;
        this.errors = errors;
        this.parser = parser;
        this.breaker = breaker;
        this.metrics = metrics;
        this.clock = clock;
    }

    /** The held token while it has not expired. */
    Optional<String> current() {
        Held h = held.get();
        return h != null && clock.instant().isBefore(h.expiresAt()) ? Optional.of(h.value()) : Optional.empty();
    }

    /** 1 while a valid token is held (gauge {@code auth.admin_token.valid}). */
    double validGauge() {
        return current().isPresent() ? 1 : 0;
    }

    /** Asks the next tick for a new token; the held one stays in use until then. */
    void requestEarlyFetch() {
        earlyRequested.set(true);
    }

    @Scheduled(initialDelay = 0, fixedDelayString = "${app.keycloak.admin-token-tick:PT5S}")
    void tick() {
        Held h = held.get();
        boolean due = h == null
                || !clock.instant().isBefore(h.expiresAt().minus(props.getAdminTokenRefreshAhead()));
        boolean early = earlyRequested.getAndSet(false);
        if (due) {
            fetchThroughBreaker();
        } else if (early) {
            fetch(); // not recorded in the breaker
        }
    }

    private void fetchThroughBreaker() {
        try {
            breaker.executeCheckedSupplier(() -> {
                if (!fetch()) {
                    throw new IllegalStateException("admin token fetch failed");
                }
                return null;
            });
        } catch (CallNotPermittedException e) {
            metrics.call(OP, "breaker_open");
        } catch (Throwable e) {
            // already logged and counted by fetch()
        }
    }

    /** One client-credentials call; true when a new token is held. */
    boolean fetch() {
        HttpForm form = new HttpForm().with("grant_type", "client_credentials")
                .with("client_id", props.getAdminClient().getId())
                .with("client_secret", props.getAdminClient().getSecret());
        KeycloakResponse response;
        try {
            response = http.postForm(props.realmUri("/protocol/openid-connect/token"), form,
                    Deadline.after(clock, FETCH_BUDGET));
        } catch (KeycloakCallException e) {
            log.warn("Keycloak admin token fetch failed: {}", e.reason());
            metrics.call(OP, e.reason().name().toLowerCase(Locale.ROOT));
            return false;
        }
        Kind kind = errors.token(response);
        Optional<AdminToken> token = kind == Kind.OK ? parser.adminToken(response.body()) : Optional.empty();
        if (token.isPresent()) {
            long lifetime = token.get().expiresIn();
            long skew = Math.min(EXPIRY_SKEW_SECONDS, lifetime / 2);
            held.set(new Held(token.get().value(), clock.instant().plusSeconds(lifetime - skew)));
            metrics.call(OP, "ok");
            return true;
        }
        if (kind == Kind.UNAVAILABLE) {
            log.warn("Keycloak admin token fetch unavailable: status {}", response.status());
            metrics.call(OP, "unavailable");
        } else {
            log.error("Keycloak admin token fetch answered status {} that this service cannot use: check the "
                    + "oms-auth-admin client and the realm", response.status());
            metrics.misconfigured(OP);
            metrics.call(OP, "misconfigured");
        }
        return false;
    }

    boolean breakerOpen() {
        return breaker.getState() == CircuitBreaker.State.OPEN || breaker.getState() == CircuitBreaker.State.FORCED_OPEN;
    }
}
