package com.dotran.oms.auth.application;

import java.time.Duration;

/**
 * The time each use case may spend on Keycloak, from the gateway's request to the answer. The gateway's own timeout
 * must be longer. Sign-in's account check ends by its floor; the grant may use the whole sign-in budget.
 */
public record AuthBudgets(Duration refresh, Duration signOut, Duration signIn, Duration signUp,
                          Duration signOutEverywhere, Duration password) {

    public AuthBudgets {
        if (!positive(refresh) || !positive(signOut) || !positive(signIn) || !positive(signUp)
                || !positive(signOutEverywhere) || !positive(password)) {
            throw new IllegalArgumentException("budgets must be positive");
        }
    }

    private static boolean positive(Duration d) {
        return d != null && !d.isNegative() && !d.isZero();
    }
}
