package com.dotran.oms.auth.infrastructure.rest.dto;

/** {@code {username, password}}. Checked by {@code Handle.parse} and {@code Password.of}, not by Bean Validation. */
public record SignInRequest(String username, String password) {
    @Override
    public String toString() {
        return "SignInRequest[username=redacted, password=redacted]";
    }
}
