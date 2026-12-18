package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.port.in.RefreshSessionUseCase;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.core.annotation.UseCase;

import java.time.Clock;

/** One refresh-token grant within the refresh budget (4 s). Keycloak still refreshes a locked account (BR-USR-10). */
@UseCase
public class RefreshSessionService implements RefreshSessionUseCase {

    private final IdentityProvider identityProvider;
    private final AuthMetrics metrics;
    private final AuthBudgets budgets;
    private final Clock clock;

    public RefreshSessionService(IdentityProvider identityProvider, AuthMetrics metrics, AuthBudgets budgets,
                                 Clock clock) {
        this.identityProvider = identityProvider;
        this.metrics = metrics;
        this.budgets = budgets;
        this.clock = clock;
    }

    @Override
    public TokenGrant refresh(RefreshToken refreshToken) {
        Deadline deadline = Deadline.after(clock, budgets.refresh());
        try {
            TokenGrant grant = identityProvider.refresh(refreshToken, deadline);
            metrics.refresh(AuthMetrics.Outcome.SUCCESS);
            return grant;
        } catch (SessionEndedException e) {
            metrics.refresh(AuthMetrics.Outcome.SESSION_ENDED);
            throw e;
        } catch (IdentityProviderUnavailableException e) {
            metrics.refresh(AuthMetrics.Outcome.UNAVAILABLE);
            throw e;
        }
    }
}
