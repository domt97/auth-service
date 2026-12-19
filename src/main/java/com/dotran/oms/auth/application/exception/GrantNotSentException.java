package com.dotran.oms.auth.application.exception;

import java.time.Duration;

/**
 * The call failed <b>before</b> anything was sent to Keycloak (an open or half-open breaker turned it away, or too
 * little time was left to start it). For sign-in this matters: the password never left the service, so an honest 503
 * reveals nothing about it (review of PR 1b, decided 2026-12-19).
 */
public class GrantNotSentException extends IdentityProviderUnavailableException {

    public GrantNotSentException(String reason, Duration retryAfter) {
        super(reason, retryAfter);
    }
}
