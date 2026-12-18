package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;

/** Checks shared by the token types: present, not blank, at most {@code max} characters. Never logs the value. */
final class SecretText {

    private SecretText() {
    }

    static String require(String value, int max, String field) {
        if (value == null || value.isBlank() || value.length() > max) {
            throw new InvalidInputException(field);
        }
        return value;
    }
}
