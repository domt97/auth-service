package com.dotran.oms.auth.infrastructure.rest.dto;

/** {@code {refreshToken}}. Checked by {@code RefreshToken.of}, not by Bean Validation. */
public record RefreshRequest(String refreshToken) {
    @Override
    public String toString() {
        return "RefreshRequest[refreshToken=redacted]";
    }
}
