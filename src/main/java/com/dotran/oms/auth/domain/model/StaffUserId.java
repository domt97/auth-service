package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.core.domain.id.UserId;

import java.util.regex.Pattern;

/** A Keycloak user id from a path: a lower-case UUID (Keycloak's form), else 400. Nothing else reaches a URL. */
public final class StaffUserId {

    private static final Pattern UUID =
            Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private StaffUserId() {
    }

    /** @throws InvalidInputException (field {@code userId}) when not a lower-case UUID */
    public static UserId parse(String value) {
        if (value == null || !UUID.matcher(value).matches()) {
            throw new InvalidInputException("userId");
        }
        return UserId.of(value);
    }

    public static boolean isValid(String value) {
        return value != null && UUID.matcher(value).matches();
    }
}
