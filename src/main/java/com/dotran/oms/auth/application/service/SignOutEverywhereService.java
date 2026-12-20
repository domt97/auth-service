package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.AccountNotVisibleException;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.in.SignOutEverywhereUseCase;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.SignOutEverywhereOutcome;
import com.dotran.oms.core.domain.id.UserId;
import com.dotran.oms.core.annotation.UseCase;
import lombok.extern.slf4j.Slf4j;

import java.time.Clock;

/**
 * Ends every session of a staff user (BR-USR-11), within its budget (4 s). A user Keycloak does not show us (not in
 * {@code staff}, or deleted) has nothing of ours to end: 204 with a WARN (the gateway's session names a user that is
 * gone). Not sent, refused or unknown → 503 (a retry is harmless).
 */
@Slf4j
@UseCase
public class SignOutEverywhereService implements SignOutEverywhereUseCase {

    private final AccountAdmin accountAdmin;
    private final AuthMetrics metrics;
    private final AuthBudgets budgets;
    private final Clock clock;

    public SignOutEverywhereService(AccountAdmin accountAdmin, AuthMetrics metrics, AuthBudgets budgets, Clock clock) {
        this.accountAdmin = accountAdmin;
        this.metrics = metrics;
        this.budgets = budgets;
        this.clock = clock;
    }

    @Override
    public void signOutEverywhere(UserId userId) {
        Deadline deadline = Deadline.after(clock, budgets.signOutEverywhere());
        try {
            accountAdmin.signOutEverywhere(userId, deadline);
            metrics.signOutEverywhere(SignOutEverywhereOutcome.SUCCESS);
        } catch (AccountNotVisibleException e) {
            log.warn("Sign out everywhere: the user is not visible to oms-auth-admin userId={}", userId.getValue());
            metrics.signOutEverywhere(SignOutEverywhereOutcome.NOT_VISIBLE);
        } catch (IdentityProviderUnavailableException | AdminWriteRefusedException e) {
            metrics.signOutEverywhere(SignOutEverywhereOutcome.UNAVAILABLE);
            throw e;
        }
    }
}
