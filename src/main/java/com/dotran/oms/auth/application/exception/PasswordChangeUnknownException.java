package com.dotran.oms.auth.application.exception;

import java.time.Duration;

/**
 * Change password: the reset was sent and whether it applied is unknown (5xx, 429, I/O, timeout), or something failed
 * after a reset that did apply. Answered 503 PASSWORD_CHANGE_UNKNOWN: the gateway deletes the session and the user signs
 * in again with the new password, else the old (the gateway's change-password contract). Never a subclass of
 * {@link IdentityProviderUnavailableException}, which means "nothing changed".
 */
public class PasswordChangeUnknownException extends RuntimeException {

    private final Duration retryAfter;

    public PasswordChangeUnknownException(Duration retryAfter) {
        super("password change unknown", null, false, false);
        this.retryAfter = retryAfter;
    }

    public Duration retryAfter() {
        return retryAfter;
    }
}
