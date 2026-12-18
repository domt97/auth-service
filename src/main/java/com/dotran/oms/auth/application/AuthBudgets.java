package com.dotran.oms.auth.application;

import java.time.Duration;

/**
 * The time each use case may spend on Keycloak, from the gateway's request to the answer (sign-in 5 s arrives in PR 1b).
 * The gateway's own timeout must be longer.
 */
public record AuthBudgets(Duration refresh, Duration signOut) {

    public AuthBudgets {
        if (refresh == null || refresh.isNegative() || refresh.isZero()
                || signOut == null || signOut.isNegative() || signOut.isZero()) {
            throw new IllegalArgumentException("budgets must be positive");
        }
    }
}
