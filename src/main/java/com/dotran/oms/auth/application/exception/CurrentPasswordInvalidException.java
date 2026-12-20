package com.dotran.oms.auth.application.exception;

/**
 * Change password: Keycloak answered {@code invalid_grant} to the current password (wrong, an account temporarily
 * locked, or a disabled one). Nothing was changed. Answered 422 CURRENT_PASSWORD_INVALID.
 */
public class CurrentPasswordInvalidException extends RuntimeException {

    public CurrentPasswordInvalidException() {
        super("current password invalid", null, false, false);
    }
}
