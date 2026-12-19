package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;

import java.time.Duration;

/**
 * The per-(handle, address) sign-in counter (BR-USR-10, plan §3): counted before the password is sent, reset by a
 * successful sign-in. The key never holds the handle or the address in clear.
 */
public interface SignInLimiter {

    /** The count after this attempt and the time until the window ends. */
    record Attempt(long count, Duration retryAfter) {
    }

    /** Counts one attempt. @throws LimiterUnavailableException the store failed (the caller fails open) */
    Attempt count(Handle handle, ClientIp clientIp);

    /**
     * Gives back one attempt (a sign-in that failed before the password was sent). Never below zero, never creates a
     * key. @throws LimiterUnavailableException the store failed
     */
    void release(Handle handle, ClientIp clientIp);

    /** Clears the counter after a successful sign-in. @throws LimiterUnavailableException the store failed */
    void reset(Handle handle, ClientIp clientIp);

    /** The counter store could not answer. Carries no message from below. */
    class LimiterUnavailableException extends RuntimeException {
        public LimiterUnavailableException() {
            super("Limiter unavailable", null, false, false);
        }
    }
}
