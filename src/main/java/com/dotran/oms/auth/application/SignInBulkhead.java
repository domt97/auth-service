package com.dotran.oms.auth.application;

import java.util.concurrent.Semaphore;

/**
 * At most {@code capacity} sign-ins at a time (ADR 0009, decided 2026-12-21). A sign-in takes a permit without waiting
 * before anything that depends on the handle or the password, and gives it back once its answer is decided, floor
 * included (the response is written right after). The limit is per instance.
 * Without it a flood of guesses within the gateway's per-address limits, each holding a worker thread for the floor,
 * could take every thread that refresh and sign-out need.
 */
public class SignInBulkhead {

    private final int capacity;
    private final Semaphore permits;

    public SignInBulkhead(int capacity) {
        if (capacity < 1) {
            throw new IllegalArgumentException("app.auth.sign-in.max-concurrent must be at least 1");
        }
        this.capacity = capacity;
        this.permits = new Semaphore(capacity);
    }

    /** Takes a permit if one is free, never waits. Every {@code true} must be followed by one {@link #leave()}. */
    public boolean tryEnter() {
        return permits.tryAcquire();
    }

    public void leave() {
        permits.release();
    }

    public int capacity() {
        return capacity;
    }

    /** Permits free now (tests, and a gauge if one is ever needed). */
    public int available() {
        return permits.availablePermits();
    }
}
