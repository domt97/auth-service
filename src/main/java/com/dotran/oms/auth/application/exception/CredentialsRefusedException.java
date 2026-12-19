package com.dotran.oms.auth.application.exception;

/**
 * Keycloak answered {@code invalid_grant} to the password grant. It does not say why (unknown, wrong, locked, disabled,
 * pending, one-time code), and this service never asks.
 */
public class CredentialsRefusedException extends RuntimeException {

    public CredentialsRefusedException() {
        super("Credentials refused", null, false, false);
    }
}
