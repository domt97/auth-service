package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * A staff handle (the Keycloak username; the realm's user profile allows {@code ^(?!service-account-)[a-z0-9._-]{3,64}$}).
 * The raw input must be ASCII letters, digits, '.', '_' or '-' <b>before</b> it is lower-cased, so a character whose
 * lower case is ASCII (the Kelvin sign U+212A becomes 'k') cannot reach Keycloak as another user's handle. Then
 * {@code [a-z0-9._-]{3,64}} and not a service account. A <b>new</b> handle also needs a letter (BR-USR-08), checked only
 * by {@link #parseNew}: the realm does not know that rule, and older handles without a letter keep working.
 * The handle of a sign-in is never logged: {@link #toString()} shows nothing.
 */
public final class Handle {

    public static final int MAX_LENGTH = 64;
    private static final Pattern RAW = Pattern.compile("[A-Za-z0-9._-]+");
    private static final Pattern HANDLE = Pattern.compile("[a-z0-9._-]{3,64}");
    private static final Pattern LETTER = Pattern.compile("[a-z]");
    private static final String SERVICE_ACCOUNT_PREFIX = "service-account-";

    private final String value;

    private Handle(String value) {
        this.value = value;
    }

    /**
     * The handle of an existing account (sign-in, account read), with or without a letter.
     *
     * @throws InvalidInputException (field {@code username}) for anything that cannot be a staff handle
     */
    public static Handle parse(String raw) {
        if (raw == null || raw.length() > MAX_LENGTH || !RAW.matcher(raw).matches()) {
            throw new InvalidInputException("username");
        }
        String lower = raw.toLowerCase(Locale.ROOT);
        if (!HANDLE.matcher(lower).matches() || lower.startsWith(SERVICE_ACCOUNT_PREFIX)) {
            throw new InvalidInputException("username");
        }
        return new Handle(lower);
    }

    /**
     * The handle of a sign-up: as {@link #parse}, with at least one letter.
     *
     * @throws InvalidInputException (field {@code username}) for anything that cannot be a new handle
     */
    public static Handle parseNew(String raw) {
        Handle handle = parse(raw);
        if (!LETTER.matcher(handle.value).find()) {
            throw new InvalidInputException("username");
        }
        return handle;
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Handle other && value.equals(other.value);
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
