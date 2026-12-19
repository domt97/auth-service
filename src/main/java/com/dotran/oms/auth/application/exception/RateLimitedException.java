package com.dotran.oms.auth.application.exception;

import java.time.Duration;

/** Too many sign-ins for one (handle, address) in the window (BR-USR-10): 429 with {@link #retryAfter()}. */
public class RateLimitedException extends RuntimeException {

    private final Duration retryAfter;

    public RateLimitedException(Duration retryAfter) {
        super("Rate limited", null, false, false);
        this.retryAfter = retryAfter;
    }

    public Duration retryAfter() {
        return retryAfter;
    }
}
