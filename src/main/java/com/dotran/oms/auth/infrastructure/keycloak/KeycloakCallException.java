package com.dotran.oms.auth.infrastructure.keycloak;

/**
 * A call that got no usable answer: connect or read timeout, I/O error, the budget spent (also when the watchdog cut
 * the connection), or an answer above the size cap. Carries a fixed reason, never a message from below.
 */
class KeycloakCallException extends Exception {

    enum Reason { NO_TIME_LEFT, TIMEOUT, IO, TOO_LARGE, BUDGET_SPENT }

    private final Reason reason;

    KeycloakCallException(Reason reason) {
        super(reason.name(), null, false, false);
        this.reason = reason;
    }

    Reason reason() {
        return reason;
    }
}
