package com.dotran.oms.auth.domain.model;

import com.dotran.oms.core.domain.id.UserId;

import java.util.Objects;

/**
 * What a successful sign-in or refresh hands to oms-gateway: the user ({@code sub} of the access token), the tokens and
 * their lifetimes in seconds. {@code displayName} is set by sign-in only (the handle), null after a refresh.
 * {@link #toString()} never shows a token.
 */
public record TokenGrant(UserId userId, String displayName, AccessToken accessToken, long accessExpiresIn,
                         RefreshToken refreshToken, long refreshExpiresIn) {

    public TokenGrant {
        Objects.requireNonNull(userId, "userId");
        Objects.requireNonNull(accessToken, "accessToken");
        Objects.requireNonNull(refreshToken, "refreshToken");
    }

    @Override
    public String toString() {
        return "TokenGrant[userId=" + userId + ", accessExpiresIn=" + accessExpiresIn + ", refreshExpiresIn="
                + refreshExpiresIn + ", tokens=redacted]";
    }
}
