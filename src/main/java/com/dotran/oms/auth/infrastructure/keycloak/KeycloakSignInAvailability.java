package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.port.out.SignInAvailability;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Step 2 of sign-in. Unavailable when the {@code keycloak-token} or {@code keycloak-admin} breaker is open (Retry-After =
 * what is left of its open time, at least 1 s), when no valid admin token is held (5 s: the real gate, since the admin
 * breaker sees one scheduled call per few minutes and opens only after a long outage). Reads state only: never calls
 * Keycloak. The breakers leave OPEN by themselves after their wait ({@code KeycloakConfig.breakerConfig}). Whether the
 * budget is large enough is checked once at startup ({@code KeycloakConfig.requireSignInBudget}).
 */
class KeycloakSignInAvailability implements SignInAvailability {

    static final Duration NO_TOKEN_RETRY = Duration.ofSeconds(5);

    private final CircuitBreaker tokenBreaker;
    private final CircuitBreaker adminBreaker;
    private final AdminTokenHolder adminToken;
    private final Duration openFor;
    private final Clock clock;
    private final AtomicReference<Instant> tokenOpenedAt = new AtomicReference<>();
    private final AtomicReference<Instant> adminOpenedAt = new AtomicReference<>();

    KeycloakSignInAvailability(CircuitBreaker tokenBreaker, CircuitBreaker adminBreaker, AdminTokenHolder adminToken,
                               Duration openFor, Clock clock) {
        this.tokenBreaker = tokenBreaker;
        this.adminBreaker = adminBreaker;
        this.adminToken = adminToken;
        this.openFor = openFor;
        this.clock = clock;
        track(tokenBreaker, tokenOpenedAt);
        track(adminBreaker, adminOpenedAt);
    }

    private void track(CircuitBreaker breaker, AtomicReference<Instant> openedAt) {
        breaker.getEventPublisher().onStateTransition(e -> {
            CircuitBreaker.State to = e.getStateTransition().getToState();
            if (to == CircuitBreaker.State.OPEN || to == CircuitBreaker.State.FORCED_OPEN) {
                openedAt.set(clock.instant());
            }
        });
    }

    @Override
    public Optional<Duration> unavailableFor() {
        if (isOpen(tokenBreaker)) {
            return Optional.of(leftOpen(tokenOpenedAt));
        }
        if (isOpen(adminBreaker)) {
            return Optional.of(leftOpen(adminOpenedAt));
        }
        if (adminToken.current().isEmpty()) {
            return Optional.of(NO_TOKEN_RETRY);
        }
        return Optional.empty();
    }

    private static boolean isOpen(CircuitBreaker breaker) {
        CircuitBreaker.State state = breaker.getState();
        return state == CircuitBreaker.State.OPEN || state == CircuitBreaker.State.FORCED_OPEN;
    }

    private Duration leftOpen(AtomicReference<Instant> openedAt) {
        Instant opened = openedAt.get();
        Duration left = opened == null ? openFor : openFor.minus(Duration.between(opened, clock.instant()));
        return left.compareTo(Duration.ofSeconds(1)) < 0 ? Duration.ofSeconds(1) : left;
    }
}
