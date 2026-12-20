package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;

/**
 * A password to set (sign-up, later change password), checked against BR-USR-09 as far as this service can: 12 to
 * {@value Password#MAX_LENGTH} characters ({@link String#length()}) and not the handle, <b>ignoring ASCII letter case</b>
 * (D4, decided 2026-12-19: handles are lower case, so {@code Owner.Name} is refused for {@code owner.name}; only A-Z
 * are folded, never {@code İ} or the Kelvin sign). Keycloak's policy and its history of 3 stay the backstop. Never
 * trimmed, never logged: {@link #toString()} shows nothing, no {@code equals}.
 */
public final class NewPassword {

    public static final int MIN_LENGTH = 12;

    private final String value;

    private NewPassword(String value) {
        this.value = value;
    }

    /**
     * @throws InvalidInputException (field {@code password}) when null or empty: not a password at all
     * @throws PasswordPolicyException shorter than 12, longer than 128, or the handle
     */
    public static NewPassword of(String value, Handle handle) {
        if (value == null || value.isEmpty()) {
            throw new InvalidInputException("password");
        }
        if (value.length() < MIN_LENGTH || value.length() > Password.MAX_LENGTH
                || asciiLowerCase(value).equals(handle.value())) {
            throw new PasswordPolicyException();
        }
        return new NewPassword(value);
    }

    public String value() {
        return value;
    }

    /** A-Z to a-z, every other character as it is (no locale, no Unicode case folding). */
    static String asciiLowerCase(String s) {
        char[] chars = s.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            if (chars[i] >= 'A' && chars[i] <= 'Z') {
                chars[i] = (char) (chars[i] + ('a' - 'A'));
            }
        }
        return new String(chars);
    }

    @Override
    public String toString() {
        return "";
    }
}
