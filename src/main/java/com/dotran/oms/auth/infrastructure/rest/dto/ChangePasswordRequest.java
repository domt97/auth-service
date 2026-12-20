package com.dotran.oms.auth.infrastructure.rest.dto;

/** {@code {currentPassword, newPassword}}. Checked by the controller and the use case, not by Bean Validation. */
public record ChangePasswordRequest(String currentPassword, String newPassword) {

    @Override
    public String toString() {
        return "ChangePasswordRequest[currentPassword=redacted, newPassword=redacted]";
    }
}
