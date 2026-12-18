package com.dotran.oms.auth.application.exception;

/** Keycloak answered {@code invalid_grant} to a refresh: the session is over (signed out, expired, idle, revoked). */
public class SessionEndedException extends RuntimeException {

    public SessionEndedException() {
        super("Session ended", null, false, false);
    }
}
