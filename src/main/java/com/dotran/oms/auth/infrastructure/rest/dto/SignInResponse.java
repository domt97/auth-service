package com.dotran.oms.auth.infrastructure.rest.dto;

import com.dotran.oms.auth.domain.model.TokenGrant;

/** The answer of a sign-in: the user, the handle to show, the tokens and their lifetimes in seconds. */
public record SignInResponse(String userId, String displayName, String accessToken, long accessExpiresIn,
                             String refreshToken, long refreshExpiresIn) {

    public static SignInResponse from(TokenGrant grant) {
        return new SignInResponse(grant.userId().getValue(), grant.displayName(), grant.accessToken().value(),
                grant.accessExpiresIn(), grant.refreshToken().value(), grant.refreshExpiresIn());
    }

    @Override
    public String toString() {
        return "SignInResponse[userId=" + userId + ", accessExpiresIn=" + accessExpiresIn + ", refreshExpiresIn="
                + refreshExpiresIn + ", displayName=redacted, tokens=redacted]";
    }
}
