package com.dotran.oms.auth.domain.model;

import java.util.Objects;

/**
 * A Keycloak refresh token (opaque to this service). It ends a session when sent to logout. Not blank, at most {@value #MAX_LENGTH} characters. {@link #toString()} never shows the value.
 */
public final class RefreshToken {

    public static final int MAX_LENGTH = 4096;

    private final String value;

    private RefreshToken(String value) {
        this.value = value;
    }

    /** @throws com.dotran.oms.auth.domain.exception.InvalidInputException null, blank or longer than the maximum */
    public static RefreshToken of(String value) {
        return new RefreshToken(SecretText.require(value, MAX_LENGTH, "refreshToken"));
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof RefreshToken other && value.equals(other.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(value);
    }

    @Override
    public String toString() {
        return "";
    }
}
