package com.dotran.oms.auth.infrastructure.rest.dto;

/** {@code {username, password}}. Checked by the sign-up use case, not by Bean Validation. */
public record SignUpRequest(String username, String password) {
    @Override
    public String toString() {
        return "SignUpRequest[username=redacted, password=redacted]";
    }
}
