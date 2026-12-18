package com.dotran.oms.auth.application;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * The time a request may still spend on Keycloak calls, fixed when the request starts. Every call takes its timeouts
 * from {@link #remaining()}, so a slow first call leaves less for the next one and the request never outlives its budget.
 */
public final class Deadline {

    private final Clock clock;
    private final Instant end;

    private Deadline(Clock clock, Instant end) {
        this.clock = clock;
        this.end = end;
    }

    public static Deadline after(Clock clock, Duration budget) {
        return new Deadline(clock, clock.instant().plus(budget));
    }

    /** What is left, never negative. */
    public Duration remaining() {
        Duration left = Duration.between(clock.instant(), end);
        return left.isNegative() ? Duration.ZERO : left;
    }

    public boolean isOver() {
        return remaining().isZero();
    }
}
