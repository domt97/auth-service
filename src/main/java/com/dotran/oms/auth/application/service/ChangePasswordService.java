package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.AccountNotVisibleException;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.CredentialsRefusedException;
import com.dotran.oms.auth.application.exception.CurrentPasswordInvalidException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.PasswordChangeUnknownException;
import com.dotran.oms.auth.application.exception.RateLimitedException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.exception.UnusableGrantException;
import com.dotran.oms.auth.application.port.in.ChangePasswordUseCase;
import com.dotran.oms.auth.application.port.in.PasswordChange;
import com.dotran.oms.auth.application.port.in.PasswordChange.Outcome;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.AccountDirectory.Account;
import com.dotran.oms.auth.application.port.out.AccountDirectory.StaffAccount;
import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.application.port.out.AuditLog.PasswordChangeReason;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.PasswordChangeOutcome;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.application.port.out.SignInLimiter;
import com.dotran.oms.auth.application.port.out.SignInLimiter.LimiterUnavailableException;
import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.NewPassword;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.core.domain.id.UserId;
import lombok.extern.slf4j.Slf4j;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Executor;

/**
 * Change password (BR-USR-09, BR-USR-11; CLAUDE.md <i>Change password</i>), in this order:
 * <ol>
 *   <li>parse (the controller: the user id, the current password, the address);</li>
 *   <li>read the account: not visible or a platform admin → 401 SESSION_ENDED (the gateway drops the session); a
 *       failed read → 503 AUTH_UNAVAILABLE;</li>
 *   <li>the new password (BR-USR-09, the handle read in step 2; equal to the current one is refused too) → 422;</li>
 *   <li>the sign-in counter, same key and limit → 429; a store failure fails open;</li>
 *   <li>verify the current password with a grant: {@code invalid_grant} → 422 CURRENT_PASSWORD_INVALID (also an
 *       account temporarily locked, or a disabled one); not sent → 503 and the attempt given back; any other failure → 503;
 *       success → the counter cleared, the grant's session kept to be ended;</li>
 *   <li>fewer than {@link #BEFORE_RESET} left → 503;</li>
 *   <li>the reset: changed, refused for sure (each "not changed" answer of CLAUDE.md step 7), or unknown;</li>
 *   <li>sign out every session (also after an unknown reset), a second try only when time is left;</li>
 *   <li>unknown → 503 PASSWORD_CHANGE_UNKNOWN; otherwise a grant with the new password → CHANGED, else
 *       CHANGED_SIGNED_OUT.</li>
 * </ol>
 * <b>Once the reset answered 204 or its result is unknown, the only answers are CHANGED, CHANGED_SIGNED_OUT and
 * PASSWORD_CHANGE_UNKNOWN</b>: a catch-all around steps 8 and 9 turns anything unexpected into the last (the
 * gateway's contract: an answer that says "not changed" lets it treat the password as unchanged, so none may follow a
 * reset). The verification session is ended by step 8, or after the answer on {@code sessionEndExecutor} on every other exit after step 5. An {@link Error} still answers
 * 500, which the gateway also reads as "maybe changed".
 */
@Slf4j
public class ChangePasswordService implements ChangePasswordUseCase {

    /** The least time left before the reset: the reset, one sign-out try and the new grant. */
    public static final Duration BEFORE_RESET = Duration.ofSeconds(7);
    private static final Duration UNKNOWN_RETRY_AFTER = Duration.ofSeconds(5);
    private static final Duration UNAVAILABLE_RETRY_AFTER = Duration.ofSeconds(5);

    private final AccountDirectory accounts;
    private final AccountAdmin admin;
    private final IdentityProvider identityProvider;
    private final SignInLimiter limiter;
    private final AuditLog audit;
    private final AuthMetrics metrics;
    private final AuthBudgets budgets;
    private final int maxAttempts;
    /** Kept free at the end of the request for each later call: {@code app.keycloak.minimum-left} + 1 s. */
    private final Duration callReserve;
    private final Executor sessionEndExecutor;
    private final Clock clock;

    public ChangePasswordService(AccountDirectory accounts, AccountAdmin admin, IdentityProvider identityProvider,
                                 SignInLimiter limiter, AuditLog audit, AuthMetrics metrics, AuthBudgets budgets,
                                 int maxAttempts, Duration minimumLeft, Executor sessionEndExecutor, Clock clock) {
        if (maxAttempts < 1) {
            throw new IllegalArgumentException("app.limiter.max-attempts must be at least 1");
        }
        this.accounts = accounts;
        this.admin = admin;
        this.identityProvider = identityProvider;
        this.limiter = limiter;
        this.audit = audit;
        this.metrics = metrics;
        this.budgets = budgets;
        this.maxAttempts = maxAttempts;
        this.callReserve = minimumLeft.plusSeconds(1);
        this.sessionEndExecutor = sessionEndExecutor;
        this.clock = clock;
    }

    @Override
    public PasswordChange changePassword(UserId userId, Password currentPassword, String newPassword,
                                         ClientIp clientIp) {
        Instant end = clock.instant().plus(budgets.password());
        Deadline deadline = Deadline.after(clock, budgets.password());

        // 2. the account: the handle for steps 3 to 5, and staff only
        Handle handle = staffHandle(userId, deadline);

        // 3. the new password
        NewPassword password;
        try {
            password = NewPassword.of(newPassword, handle);
        } catch (InvalidInputException e) {
            metrics.passwordChange(PasswordChangeOutcome.INVALID_INPUT);
            throw new InvalidInputException("newPassword");
        } catch (PasswordPolicyException e) {
            throw policyRefused(clientIp, userId);
        }
        if (password.value().equals(currentPassword.value())) {
            throw policyRefused(clientIp, userId);
        }

        // 4. the counter, before the current password is sent
        boolean counted = countAttempt(handle, clientIp, userId);

        // 5. verify the current password
        RefreshToken verification = verify(userId, handle, currentPassword, clientIp, counted, deadline);

        // 6. enough time for the reset, one sign-out try and the new grant
        if (deadline.remaining().compareTo(BEFORE_RESET) < 0) {
            endSessionLater(verification, userId);
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw new IdentityProviderUnavailableException("NO_TIME_FOR_RESET", UNAVAILABLE_RETRY_AFTER);
        }

        // 7. the reset, ending early enough for one sign-out try and the new grant
        boolean unknown = reset(userId, password, clientIp, verification,
                deadline.endingBy(end.minus(callReserve.multipliedBy(2))));

        // 8 and 9: from here only CHANGED, CHANGED_SIGNED_OUT or PASSWORD_CHANGE_UNKNOWN
        boolean verificationHandled = false;
        try {
            SignOut signOut = signOutEverywhere(userId, deadline, end);
            if (signOut != SignOut.DONE) {
                endSessionLater(verification, userId);
            }
            verificationHandled = true;
            if (unknown) {
                log.error("Password change: the reset's result is unknown userId={}", userId.getValue());
                throw new PasswordChangeUnknownException(UNKNOWN_RETRY_AFTER);
            }
            if (signOut == SignOut.FAILED) {
                log.error("Password changed but other sessions may stay open userId={}", userId.getValue());
                metrics.passwordSignOutFailed();
            }
            if (signOut == SignOut.NOT_VISIBLE) {
                // the user left staff (or became a platform admin) after step 2: never a new session
                log.warn("Password changed but the user is no longer visible to the admin client userId={}",
                        userId.getValue());
                metrics.passwordSignOutFailed();
                metrics.passwordChange(PasswordChangeOutcome.CHANGED_SIGNED_OUT);
                return new PasswordChange(Outcome.CHANGED_SIGNED_OUT, false, null);
            }
            return newSession(userId, handle, password, signOut == SignOut.DONE, deadline);
        } catch (RuntimeException e) {
            if (!verificationHandled) {
                endSessionLater(verification, userId);
            }
            if (!(e instanceof PasswordChangeUnknownException)) {
                quietly(() -> log.error("Password change failed after the reset: {} userId={}",
                        e.getClass().getSimpleName(), userId.getValue()));
            }
            quietly(() -> metrics.passwordChange(PasswordChangeOutcome.UNKNOWN));
            throw e instanceof PasswordChangeUnknownException u ? u
                    : new PasswordChangeUnknownException(UNKNOWN_RETRY_AFTER);
        }
    }

    private enum SignOut { DONE, FAILED, NOT_VISIBLE }

    /** The catch-all's own logging and metric must not turn its answer into a 500. */
    private static void quietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException ignored) {
            // nothing else to do: the answer is already PASSWORD_CHANGE_UNKNOWN
        }
    }

    /** Step 2: the handle of a staff member who is not a platform admin. */
    private Handle staffHandle(UserId userId, Deadline deadline) {
        Account account;
        try {
            account = accounts.read(userId, deadline);
        } catch (RuntimeException e) {
            log.warn("Password change account read failed: {}", e.getClass().getSimpleName());
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw e instanceof IdentityProviderUnavailableException u ? u
                    : new IdentityProviderUnavailableException("ACCOUNT_READ", UNAVAILABLE_RETRY_AFTER);
        }
        if (!(account instanceof StaffAccount staff) || staff.platformAdmin()) {
            log.warn("Password change refused: not a staff member userId={}", userId.getValue());
            metrics.passwordChange(PasswordChangeOutcome.NOT_STAFF);
            throw new SessionEndedException();
        }
        if (staff.handle() == null) {
            log.error("Password change: Keycloak's account answer holds no usable username userId={}",
                    userId.getValue());
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw new IdentityProviderUnavailableException("NO_HANDLE", UNAVAILABLE_RETRY_AFTER);
        }
        return staff.handle();
    }

    private PasswordPolicyException policyRefused(ClientIp clientIp, UserId userId) {
        log.warn("Password change refused: {}", PasswordChangeReason.PASSWORD_POLICY);
        audit.passwordChangeRefused(PasswordChangeReason.PASSWORD_POLICY, clientIp, userId);
        metrics.passwordChange(PasswordChangeOutcome.PASSWORD_POLICY);
        return new PasswordPolicyException();
    }

    /** Step 4. True when the attempt was counted; false when the store failed (fail open). */
    private boolean countAttempt(Handle handle, ClientIp clientIp, UserId userId) {
        SignInLimiter.Attempt attempt;
        try {
            attempt = limiter.count(handle, clientIp);
        } catch (LimiterUnavailableException e) {
            log.warn("Sign-in counter unavailable, going on without it: {}", e.getClass().getSimpleName());
            metrics.limiterUnavailable();
            return false;
        }
        if (attempt.count() > maxAttempts) {
            log.warn("Password change refused: {}", PasswordChangeReason.RATE_LIMITED);
            audit.passwordChangeRefused(PasswordChangeReason.RATE_LIMITED, clientIp, userId);
            metrics.passwordChange(PasswordChangeOutcome.RATE_LIMITED);
            throw new RateLimitedException(attempt.retryAfter());
        }
        return true;
    }

    /** Step 5: the verification grant's session, to be ended later. */
    private RefreshToken verify(UserId userId, Handle handle, Password current, ClientIp clientIp, boolean counted,
                                Deadline deadline) {
        TokenGrant grant;
        try {
            grant = identityProvider.passwordGrant(handle, current, deadline);
        } catch (CredentialsRefusedException e) {
            log.warn("Password change refused: {}", PasswordChangeReason.CURRENT_PASSWORD_INVALID);
            audit.passwordChangeRefused(PasswordChangeReason.CURRENT_PASSWORD_INVALID, clientIp, userId);
            metrics.passwordChange(PasswordChangeOutcome.CURRENT_PASSWORD_INVALID);
            throw new CurrentPasswordInvalidException();
        } catch (GrantNotSentException e) {
            if (counted) { // the password never left the service: the attempt is given back
                releaseAttempt(handle, clientIp);
            }
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw e;
        } catch (UnusableGrantException e) {
            log.error("Password change verification failed: {}", e.getClass().getSimpleName());
            e.openSession().ifPresent(session -> endSessionLater(session, userId));
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw new IdentityProviderUnavailableException("GRANT_UNUSABLE", UNAVAILABLE_RETRY_AFTER);
        } catch (RuntimeException e) {
            log.warn("Password change verification failed: {}", e.getClass().getSimpleName());
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw e instanceof IdentityProviderUnavailableException u ? u
                    : new IdentityProviderUnavailableException("VERIFY", UNAVAILABLE_RETRY_AFTER);
        }
        if (!userId.equals(grant.userId())) {
            // the handle now names another user (renamed between steps 2 and 5): change nothing
            log.error("Password change: the handle signed in as another user userId={}", userId.getValue());
            endSessionLater(grant.refreshToken(), userId);
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw new IdentityProviderUnavailableException("USER_MISMATCH", UNAVAILABLE_RETRY_AFTER);
        }
        resetCounter(handle, clientIp);
        return grant.refreshToken();
    }

    /**
     * Step 7. Returns false when the reset applied, true when its result is unknown; throws the "not changed" answers
     * (and ends the verification session after the answer).
     */
    private boolean reset(UserId userId, NewPassword password, ClientIp clientIp, RefreshToken verification,
                          Deadline resetDeadline) {
        try {
            admin.resetPassword(userId, password, resetDeadline);
            return false;
        } catch (GrantNotSentException | AdminWriteRefusedException e) {
            endSessionLater(verification, userId);
            metrics.passwordChange(PasswordChangeOutcome.UNAVAILABLE);
            throw e;
        } catch (PasswordPolicyException e) {
            endSessionLater(verification, userId);
            throw policyRefused(clientIp, userId); // the history of the last 3 passwords
        } catch (AccountNotVisibleException e) {
            endSessionLater(verification, userId);
            log.warn("Password change refused: the user left staff userId={}", userId.getValue());
            metrics.passwordChange(PasswordChangeOutcome.NOT_STAFF);
            throw new SessionEndedException();
        } catch (RuntimeException e) {
            log.warn("Password reset result unknown: {}", e.getClass().getSimpleName());
            return true; // IdentityProviderUnavailableException, or anything unexpected: it may have applied
        }
    }

    /**
     * Step 8: ends every session of the user (the verification one included). A second try only when the first failed
     * and time is left; both end {@link #callReserve} before the request's end, so step 9's grant keeps its time.
     * Not visible (403/404: the user left staff after step 2): no second try, and step 9 hands out no session.
     */
    private SignOut signOutEverywhere(UserId userId, Deadline deadline, Instant end) {
        for (int attempt = 1; attempt <= 2; attempt++) {
            Deadline tryDeadline = deadline.endingBy(end.minus(callReserve));
            if (attempt == 2 && tryDeadline.remaining().compareTo(callReserve) < 0) {
                return SignOut.FAILED;
            }
            try {
                admin.signOutEverywhere(userId, tryDeadline);
                return SignOut.DONE;
            } catch (AccountNotVisibleException e) {
                return SignOut.NOT_VISIBLE;
            } catch (RuntimeException e) {
                log.warn("Signing out every session after a password change failed (try {}): {}", attempt,
                        e.getClass().getSimpleName());
            }
        }
        return SignOut.FAILED;
    }

    /**
     * Step 9: a session with the new password, or none. A failure after the grant succeeded ends that session later and
     * goes to the catch-all (PASSWORD_CHANGE_UNKNOWN): a session is never left open without being handed out.
     */
    private PasswordChange newSession(UserId userId, Handle handle, NewPassword password, boolean signedOut,
                                      Deadline deadline) {
        TokenGrant grant = null;
        try {
            grant = identityProvider.passwordGrant(handle, Password.of(password.value()), deadline);
        } catch (UnusableGrantException e) {
            e.openSession().ifPresent(session -> endSessionLater(session, userId));
        } catch (RuntimeException e) {
            log.warn("Signing in with the new password failed: {}", e.getClass().getSimpleName());
        }
        if (grant != null && userId.equals(grant.userId())) {
            try {
                PasswordChange changed = new PasswordChange(Outcome.CHANGED, signedOut, new TokenGrant(userId,
                        handle.value(), grant.accessToken(), grant.accessExpiresIn(), grant.refreshToken(),
                        grant.refreshExpiresIn()));
                metrics.passwordChange(PasswordChangeOutcome.CHANGED);
                return changed;
            } catch (RuntimeException e) {
                endSessionLater(grant.refreshToken(), userId);
                throw e;
            }
        }
        if (grant != null) {
            log.error("Password change: the new password signed in as another user userId={}", userId.getValue());
            endSessionLater(grant.refreshToken(), userId);
        }
        metrics.passwordChange(PasswordChangeOutcome.CHANGED_SIGNED_OUT);
        return new PasswordChange(Outcome.CHANGED_SIGNED_OUT, signedOut, null);
    }

    private void releaseAttempt(Handle handle, ClientIp clientIp) {
        try {
            limiter.release(handle, clientIp);
        } catch (LimiterUnavailableException e) {
            log.warn("Sign-in counter release failed: {}", e.getClass().getSimpleName());
            metrics.limiterUnavailable();
        }
    }

    private void resetCounter(Handle handle, ClientIp clientIp) {
        try {
            limiter.reset(handle, clientIp);
        } catch (LimiterUnavailableException e) {
            log.warn("Sign-in counter reset failed: {}", e.getClass().getSimpleName());
            metrics.limiterUnavailable();
        }
    }

    /** Ends a session this change opened, after the answer, outside every breaker, on the sign-out budget. */
    private void endSessionLater(RefreshToken session, UserId userId) {
        try {
            sessionEndExecutor.execute(() -> {
                try {
                    identityProvider.endSession(session, Deadline.after(clock, budgets.signOut()));
                } catch (RuntimeException e) {
                    sessionEndFailed(userId, e);
                }
            });
        } catch (RuntimeException e) {
            sessionEndFailed(userId, e); // the queue is full or the service is stopping
        }
    }

    /** Never throws: it runs on the request thread when the executor refuses, also inside the catch-all. */
    private void sessionEndFailed(UserId userId, RuntimeException e) {
        quietly(() -> log.warn("Ending a password change's session failed: {} userId={}",
                e.getClass().getSimpleName(), userId.getValue()));
        quietly(metrics::sessionEndFailed);
    }
}
