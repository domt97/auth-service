package com.dotran.oms.auth.domain.model;

import java.util.Objects;

/**
 * A Keycloak access token, relayed by oms-gateway on `/v1/**`. Not blank, at most {@value #MAX_LENGTH} characters. {@link #toString()} never shows the value.
 */
public final class AccessToken {

    public static final int MAX_LENGTH = 4096;

    private final String value;

    private AccessToken(String value) {
        this.value = value;
    }

    /** @throws com.dotran.oms.auth.domain.exception.InvalidInputException null, blank or longer than the maximum */
    public static AccessToken of(String value) {
        return new AccessToken(SecretText.require(value, MAX_LENGTH, "accessToken"));
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof AccessToken other && value.equals(other.value);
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
