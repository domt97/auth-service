package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.in.SignOutUseCase;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.core.annotation.UseCase;

import java.time.Clock;

/** Keycloak logout within the sign-out budget (3 s); a session already over counts as signed out. */
@UseCase
public class SignOutService implements SignOutUseCase {

    private final IdentityProvider identityProvider;
    private final AuthMetrics metrics;
    private final AuthBudgets budgets;
    private final Clock clock;

    public SignOutService(IdentityProvider identityProvider, AuthMetrics metrics, AuthBudgets budgets, Clock clock) {
        this.identityProvider = identityProvider;
        this.metrics = metrics;
        this.budgets = budgets;
        this.clock = clock;
    }

    @Override
    public void signOut(RefreshToken refreshToken) {
        Deadline deadline = Deadline.after(clock, budgets.signOut());
        try {
            identityProvider.logout(refreshToken, deadline);
            metrics.signOut(AuthMetrics.Outcome.SUCCESS);
        } catch (IdentityProviderUnavailableException e) {
            metrics.signOut(AuthMetrics.Outcome.UNAVAILABLE);
            throw e;
        }
    }
}
