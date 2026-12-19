package com.dotran.oms.auth.application.exception;

/**
 * A refused sign-in, whatever the reason (wrong or unknown handle or password, locked, disabled, pending, one-time code,
 * not staff, platform admin, Keycloak failing after the password was sent). One answer for all of them: 401
 * INVALID_CREDENTIALS, after the timing floor (ADR 0009). Carries no reason: the reason is in the audit log only.
 */
public class SignInRefusedException extends RuntimeException {

    public SignInRefusedException() {
        super("Sign-in refused", null, false, false);
    }
}
