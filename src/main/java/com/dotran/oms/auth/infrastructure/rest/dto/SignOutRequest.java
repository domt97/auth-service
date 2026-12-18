package com.dotran.oms.auth.infrastructure.rest.dto;

/** {@code {refreshToken}}. Checked by {@code RefreshToken.of}, not by Bean Validation. */
public record SignOutRequest(String refreshToken) {
    @Override
    public String toString() {
        return "SignOutRequest[refreshToken=redacted]";
    }
}
