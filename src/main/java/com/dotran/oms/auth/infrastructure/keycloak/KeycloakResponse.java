package com.dotran.oms.auth.infrastructure.keycloak;

/** A Keycloak answer: status and the raw body (it may hold tokens: {@link #toString()} shows the status only). */
record KeycloakResponse(int status, byte[] body) {

    @Override
    public String toString() {
        return "KeycloakResponse[status=" + status + ", body=redacted]";
    }
}
