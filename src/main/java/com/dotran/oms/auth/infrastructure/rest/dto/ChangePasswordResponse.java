package com.dotran.oms.auth.infrastructure.rest.dto;

import com.dotran.oms.auth.application.port.in.PasswordChange;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * The answer of a password change that applied: {@code CHANGED} with a new session's tokens, or
 * {@code CHANGED_SIGNED_OUT} without (the user signs in again). {@code otherSessionsSignedOut} false: the user is told
 * and offered sign out everywhere (BR-USR-11).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ChangePasswordResponse(String outcome, boolean otherSessionsSignedOut, String accessToken,
                                     Long accessExpiresIn, String refreshToken, Long refreshExpiresIn) {

    public static ChangePasswordResponse from(PasswordChange change) {
        if (change.grant() == null) {
            return new ChangePasswordResponse(change.outcome().name(), change.otherSessionsSignedOut(), null, null,
                    null, null);
        }
        return new ChangePasswordResponse(change.outcome().name(), change.otherSessionsSignedOut(),
                change.grant().accessToken().value(), change.grant().accessExpiresIn(),
                change.grant().refreshToken().value(), change.grant().refreshExpiresIn());
    }

    @Override
    public String toString() {
        return "ChangePasswordResponse[outcome=" + outcome + ", otherSessionsSignedOut=" + otherSessionsSignedOut
                + ", tokens=redacted]";
    }
}
