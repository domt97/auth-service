package com.dotran.oms.auth.application.exception;

import java.time.Duration;

/**
 * Keycloak could not answer in time or answered with an error that is not about the caller's credentials (5xx, 429, a
 * timeout, an I/O error, the budget spent, an open circuit breaker, a misconfiguration). The caller gets 503 with
 * {@link #retryAfter()}. Never carries a Keycloak message.
 */
public class IdentityProviderUnavailableException extends RuntimeException {

    private final Duration retryAfter;

    public IdentityProviderUnavailableException(String reason, Duration retryAfter) {
        super(reason, null, false, false);
        this.retryAfter = retryAfter;
    }

    public Duration retryAfter() {
        return retryAfter;
    }
}
