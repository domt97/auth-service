package com.dotran.oms.auth.application;

import com.dotran.oms.auth.application.port.out.AuthMetrics;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Pads every refused sign-in to the same duration, counted from the start of the request, so the time of a 401 does not
 * tell an unknown handle (Keycloak answers at once) from a wrong password (Keycloak hashes) or a correct password of a
 * refused account (grant + account read; the account read ends by the floor and the logout runs after the answer). The floor must stay above the p99 of the longest path
 * ({@code SignInTimingIT}); an overrun is counted ({@code auth.sign_in.floor_overrun}) because it can be a timing
 * signal under load.
 */
public class CredentialFailureFloor {

    @FunctionalInterface
    public interface Sleeper {
        void sleep(Duration duration) throws InterruptedException;
    }

    private final Duration floor;
    private final Clock clock;
    private final Sleeper sleeper;
    private final AuthMetrics metrics;

    public CredentialFailureFloor(Duration floor, Clock clock, Sleeper sleeper, AuthMetrics metrics) {
        if (floor == null || floor.isNegative() || floor.isZero()) {
            throw new IllegalArgumentException("app.auth.sign-in.floor must be positive");
        }
        this.floor = floor;
        this.clock = clock;
        this.sleeper = sleeper;
        this.metrics = metrics;
    }

    /** When the floor ends for a request that started at {@code started}. */
    public Instant end(Instant started) {
        return started.plus(floor);
    }

    /** Waits until {@code started} + floor; counts an overrun when that moment has already passed. */
    public void await(Instant started) {
        Duration left = Duration.between(clock.instant(), started.plus(floor));
        if (left.isNegative()) {
            metrics.floorOverrun();
            return;
        }
        if (left.isZero()) {
            return;
        }
        try {
            sleeper.sleep(left);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public Duration floor() {
        return floor;
    }
}
