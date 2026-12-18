package com.dotran.oms.auth.domain.exception;

/**
 * A request value that is missing, blank or too long. The message names the field only, never the value: every value
 * this service reads is a secret (a token, later a password or a handle).
 */
public class InvalidInputException extends RuntimeException {

    private final String field;

    public InvalidInputException(String field) {
        super(field + " is invalid");
        this.field = field;
    }

    public String field() {
        return field;
    }
}
