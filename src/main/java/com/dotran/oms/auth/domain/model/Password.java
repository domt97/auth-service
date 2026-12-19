package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;

/**
 * A password as typed: 1 to {@value #MAX_LENGTH} characters ({@link String#length()}, the realm's
 * {@code maxLength(128)}). Never trimmed, never logged: {@link #toString()} shows nothing, and there is no
 * {@code equals} (a password is never compared here, only sent to Keycloak).
 */
public final class Password {

    public static final int MAX_LENGTH = 128;

    private final String value;

    private Password(String value) {
        this.value = value;
    }

    /** @throws InvalidInputException (field {@code password}) when null, empty or too long */
    public static Password of(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_LENGTH) {
            throw new InvalidInputException("password");
        }
        return new Password(value);
    }

    public String value() {
        return value;
    }

    @Override
    public String toString() {
        return "";
    }
}
