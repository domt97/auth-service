package com.dotran.oms.auth.domain.exception;

/**
 * A new password the password rule refuses (BR-USR-09): checked here (length, equal to the handle) or by Keycloak's
 * policy and history. Never carries the password or the rule Keycloak named: the message is fixed.
 */
public class PasswordPolicyException extends RuntimeException {

    public PasswordPolicyException() {
        super("password refused by the password rule", null, false, false);
    }
}
