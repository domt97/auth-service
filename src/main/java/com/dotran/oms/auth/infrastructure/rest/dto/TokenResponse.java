package com.dotran.oms.auth.infrastructure.rest.dto;

import com.dotran.oms.auth.domain.model.TokenGrant;

/** The answer of a refresh: the user, the new tokens and their lifetimes in seconds. */
public record TokenResponse(String userId, String accessToken, long accessExpiresIn, String refreshToken,
                            long refreshExpiresIn) {

    public static TokenResponse from(TokenGrant grant) {
        return new TokenResponse(grant.userId().getValue(), grant.accessToken().value(), grant.accessExpiresIn(),
                grant.refreshToken().value(), grant.refreshExpiresIn());
    }

    @Override
    public String toString() {
        return "TokenResponse[userId=" + userId + ", accessExpiresIn=" + accessExpiresIn + ", refreshExpiresIn="
                + refreshExpiresIn + ", tokens=redacted]";
    }
}
