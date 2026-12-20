package com.dotran.oms.auth.application.exception;

/**
 * Sign-up: Keycloak refused to create the user because the handle is taken (409; also the platform admin's handle,
 * which the admin client cannot see). Sign-up tells that a handle is taken by rule (BR-USR-08).
 */
public class HandleTakenException extends RuntimeException {

    public HandleTakenException() {
        super("handle taken", null, false, false);
    }
}
