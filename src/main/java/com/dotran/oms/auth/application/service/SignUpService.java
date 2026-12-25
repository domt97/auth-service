package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.HandleTakenException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.in.SignUpUseCase;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.application.port.out.AuditLog.SignUpReason;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.SignUpOutcome;
import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.NewPassword;
import com.dotran.oms.core.domain.id.UserId;
import com.dotran.oms.core.annotation.UseCase;
import lombok.extern.slf4j.Slf4j;

import java.time.Clock;

/**
 * Sign-up (BR-USR-08; CLAUDE.md *Sign-up*), within the sign-up budget (6 s):
 * <ol>
 *   <li>parse the handle (a new one needs a letter) and the new password (BR-USR-09: 12..128, not the handle in any
 *       ASCII case) → 400 or 422;</li>
 *   <li>no counter here: BR-USR-10's per-address limit is the gateway's (ADR 0009);</li>
 *   <li>create the user in {@code /staff} → its id; taken (409) → 409; policy → 422; not sent,
 *       refused or unknown → 503 (after an unknown create the user may exist: a retry answers HANDLE_TAKEN).</li>
 * </ol>
 * Every refusal here (400, 409, 422) is audited with the address (BR-USR-12); the controller's 400s (a missing or
 * invalid {@code X-Oms-Client-Ip}, a malformed body) are not: there is no address to write. No timing floor: sign-up tells that a handle
 * is taken by rule. No session: the gateway signs in afterwards.
 */
@Slf4j
@UseCase
public class SignUpService implements SignUpUseCase {

    private final AccountAdmin accountAdmin;
    private final AuditLog audit;
    private final AuthMetrics metrics;
    private final AuthBudgets budgets;
    private final Clock clock;

    public SignUpService(AccountAdmin accountAdmin, AuditLog audit, AuthMetrics metrics, AuthBudgets budgets,
                         Clock clock) {
        this.accountAdmin = accountAdmin;
        this.audit = audit;
        this.metrics = metrics;
        this.budgets = budgets;
        this.clock = clock;
    }

    @Override
    public UserId signUp(String username, String password, ClientIp clientIp) {
        Deadline deadline = Deadline.after(clock, budgets.signUp());
        Handle handle;
        NewPassword newPassword;
        try {
            handle = Handle.parseNew(username);
            newPassword = NewPassword.of(password, handle);
        } catch (InvalidInputException e) {
            refused(SignUpReason.INVALID_INPUT, SignUpOutcome.INVALID_INPUT, clientIp);
            throw e;
        } catch (PasswordPolicyException e) {
            refused(SignUpReason.PASSWORD_POLICY, SignUpOutcome.PASSWORD_POLICY, clientIp);
            throw e;
        }
        try {
            UserId userId = accountAdmin.create(handle, newPassword, deadline);
            metrics.signUp(SignUpOutcome.SUCCESS);
            return userId;
        } catch (HandleTakenException e) {
            refused(SignUpReason.HANDLE_TAKEN, SignUpOutcome.HANDLE_TAKEN, clientIp);
            throw e;
        } catch (PasswordPolicyException e) {
            refused(SignUpReason.PASSWORD_POLICY, SignUpOutcome.PASSWORD_POLICY, clientIp);
            throw e;
        } catch (IdentityProviderUnavailableException | AdminWriteRefusedException e) {
            metrics.signUp(SignUpOutcome.UNAVAILABLE);
            throw e;
        }
    }

    private void refused(SignUpReason reason, SignUpOutcome outcome, ClientIp clientIp) {
        log.warn("Sign-up refused: {}", reason);
        audit.signUpRefused(reason, clientIp);
        metrics.signUp(outcome);
    }
}
