package com.dotran.oms.auth.infrastructure.keycloak;

/**
 * A Keycloak answer: status, the raw body (it may hold tokens: {@link #toString()} shows the status only) and the
 * {@code Location} header (null when absent; only an admin create reads it).
 */
record KeycloakResponse(int status, byte[] body, String location) {

    KeycloakResponse(int status, byte[] body) {
        this(status, body, null);
    }

    @Override
    public String toString() {
        return "KeycloakResponse[status=" + status + ", body=redacted]";
    }
}
