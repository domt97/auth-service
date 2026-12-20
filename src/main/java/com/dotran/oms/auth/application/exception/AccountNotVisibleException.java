package com.dotran.oms.auth.application.exception;

/** An admin write answered 403 or 404: the user is not a member of {@code staff} (or gone). */
public class AccountNotVisibleException extends RuntimeException {

    public AccountNotVisibleException() {
        super("account not visible", null, false, false);
    }
}
