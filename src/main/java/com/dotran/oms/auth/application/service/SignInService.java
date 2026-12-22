package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.CredentialFailureFloor;
import com.dotran.oms.auth.application.SignInBulkhead;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.CredentialsRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.RateLimitedException;
import com.dotran.oms.auth.application.exception.SignInRefusedException;
import com.dotran.oms.auth.application.exception.UnusableGrantException;
import com.dotran.oms.auth.application.port.in.SignInUseCase;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.AccountDirectory.Account;
import com.dotran.oms.auth.application.port.out.AccountDirectory.NotVisible;
import com.dotran.oms.auth.application.port.out.AccountDirectory.StaffAccount;
import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.application.port.out.AuditLog.SignInReason;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.SignInOutcome;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.application.port.out.SignInAvailability;
import com.dotran.oms.auth.application.port.out.SignInLimiter;
import com.dotran.oms.auth.application.port.out.SignInLimiter.LimiterUnavailableException;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.core.domain.id.UserId;
import lombok.extern.slf4j.Slf4j;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.Executor;

/**
 * Staff sign-in (ADR 0009; CLAUDE.md <i>Sign-in</i>), in this order and no other:
 * <ol>
 *   <li>parse (the controller; 400, not counted, not floored);</li>
 *   <li>the bulkhead, then availability, before anything that depends on the handle or the password → 503 +
 *       Retry-After (not counted, not floored): no free permit of {@link SignInBulkhead} → Retry-After 1 s, at once;
 *       the permit is held until the answer, floor included;</li>
 *   <li>the per-(handle, address) counter → 429 above {@code max-attempts} (audited); a store failure fails open;</li>
 *   <li>the password grant: {@code invalid_grant} → refused; a failure <b>before</b> the password was sent (breaker
 *       open or half-open and full, no time left) → 503 and the attempt given back; <b>any failure after it was sent →
 *       the same refusal</b> (a 503 there would tell a correct password from a wrong one); a session an unusable grant
 *       opened is ended after the answer, like step 5's;</li>
 *   <li>the account read, which must end by the end of the floor minus {@code checkMargin}: staff and not a platform
 *       admin → 200 and the counter reset; otherwise (or when the read is cut) refused, the token never returned, and
 *       the session ended <b>after</b> the answer on {@code sessionEndExecutor} (outside every breaker).</li>
 * </ol>
 * Every refusal: one WARN with the reason (no handle, no address), one audit line, the metric, the floor, one 401.
 * Bounding the read and moving the logout off the request keeps a refused correct password at the floor even when the
 * admin API is slow (review of PR 1b, decided 2026-12-19).
 */
@Slf4j
public class SignInService implements SignInUseCase {

    /** The Retry-After of a sign-in refused because the bulkhead is full. */
    static final Duration BUSY_RETRY_AFTER = Duration.ofSeconds(1);

    private final SignInAvailability availability;
    private final SignInLimiter limiter;
    private final IdentityProvider identityProvider;
    private final AccountDirectory accounts;
    private final AuditLog audit;
    private final AuthMetrics metrics;
    private final CredentialFailureFloor floor;
    private final SignInBulkhead bulkhead;
    private final AuthBudgets budgets;
    private final Duration checkMargin;
    private final int maxAttempts;
    private final Executor sessionEndExecutor;
    private final Clock clock;

    public SignInService(SignInAvailability availability, SignInLimiter limiter, IdentityProvider identityProvider,
                         AccountDirectory accounts, AuditLog audit, AuthMetrics metrics, CredentialFailureFloor floor,
                         SignInBulkhead bulkhead, AuthBudgets budgets, Duration checkMargin, int maxAttempts, Executor sessionEndExecutor,
                         Clock clock) {
        if (maxAttempts < 1) {
            throw new IllegalArgumentException("app.limiter.max-attempts must be at least 1");
        }
        if (checkMargin == null || checkMargin.isNegative() || checkMargin.compareTo(floor.floor()) >= 0) {
            throw new IllegalArgumentException("app.auth.sign-in.check-margin must be below the floor");
        }
        this.availability = availability;
        this.limiter = limiter;
        this.identityProvider = identityProvider;
        this.accounts = accounts;
        this.audit = audit;
        this.metrics = metrics;
        this.floor = floor;
        this.bulkhead = bulkhead;
        this.budgets = budgets;
        this.checkMargin = checkMargin;
        this.maxAttempts = maxAttempts;
        this.sessionEndExecutor = sessionEndExecutor;
        this.clock = clock;
    }

    @Override
    public TokenGrant signIn(Handle handle, Password password, ClientIp clientIp) {
        // 2. the bulkhead: no wait, nothing here depends on the handle or the password, not counted, not floored
        if (!bulkhead.tryEnter()) {
            metrics.signIn(SignInOutcome.BUSY);
            throw new IdentityProviderUnavailableException("SIGN_IN_BUSY", BUSY_RETRY_AFTER);
        }
        try {
            return signInWithPermit(handle, password, clientIp);
        } finally {
            // after the answer is decided, the floor included (refuse() waits for it before throwing)
            bulkhead.leave();
        }
    }

    private TokenGrant signInWithPermit(Handle handle, Password password, ClientIp clientIp) {
        Instant started = clock.instant();
        Deadline deadline = Deadline.after(clock, budgets.signIn());

        // 2. availability: nothing here depends on the handle or the password
        Optional<Duration> down = availability.unavailableFor();
        if (down.isPresent()) {
            metrics.signIn(SignInOutcome.UNAVAILABLE);
            throw new IdentityProviderUnavailableException("SIGN_IN_UNAVAILABLE", down.get());
        }

        // 3. the counter, before the password is sent
        boolean counted = countAttempt(handle, clientIp);

        // 4. the password grant
        TokenGrant grant;
        try {
            grant = identityProvider.passwordGrant(handle, password, deadline);
        } catch (GrantNotSentException e) {
            // the password never left the service: an honest 503 tells nothing about it, and costs no attempt
            if (counted) { // an attempt the store did not count must not take back an earlier one
                releaseAttempt(handle, clientIp);
            }
            metrics.signIn(SignInOutcome.UNAVAILABLE);
            throw e;
        } catch (CredentialsRefusedException e) {
            throw refuse(SignInReason.INVALID_CREDENTIALS, SignInOutcome.INVALID, clientIp, null, started);
        } catch (UnusableGrantException e) {
            log.error("Sign-in grant failed: {}", e.getClass().getSimpleName());
            SignInRefusedException refused = refuse(SignInReason.GRANT_UNAVAILABLE, SignInOutcome.GRANT_UNAVAILABLE,
                    clientIp, null, started);
            e.openSession().ifPresent(session -> endSessionLater(session, null));
            throw refused;
        } catch (RuntimeException e) {
            log.error("Sign-in grant failed: {}", e.getClass().getSimpleName());
            throw refuse(SignInReason.GRANT_UNAVAILABLE, SignInOutcome.GRANT_UNAVAILABLE, clientIp, null, started);
        }

        // 5. the account read, cut at the end of the floor; a refusal never returns the token
        UserId userId = grant.userId();
        Deadline check = deadline.endingBy(floor.end(started).minus(checkMargin));
        SignInReason reason;
        SignInOutcome outcome;
        try {
            Account account = accounts.read(userId, check);
            if (account instanceof StaffAccount staff && !staff.platformAdmin()) {
                resetCounter(handle, clientIp);
                metrics.signIn(SignInOutcome.SUCCESS);
                return new TokenGrant(userId, handle.value(), grant.accessToken(), grant.accessExpiresIn(),
                        grant.refreshToken(), grant.refreshExpiresIn());
            }
            if (account instanceof NotVisible) {
                reason = SignInReason.NOT_STAFF;
                outcome = SignInOutcome.NOT_STAFF;
            } else {
                reason = SignInReason.ADMIN_ACCOUNT;
                outcome = SignInOutcome.ADMIN;
            }
        } catch (RuntimeException e) {
            log.error("Sign-in account check failed: {}", e.getClass().getSimpleName());
            reason = SignInReason.CHECK_UNAVAILABLE;
            outcome = SignInOutcome.CHECK_UNAVAILABLE;
        }
        boolean withUser = reason == SignInReason.NOT_STAFF || reason == SignInReason.ADMIN_ACCOUNT;
        SignInRefusedException refused = refuse(reason, outcome, clientIp, withUser ? userId : null, started);
        endSessionLater(grant.refreshToken(), userId);
        throw refused;
    }

    /** True when the attempt was counted; false when the store failed and the sign-in goes on without it. */
    private boolean countAttempt(Handle handle, ClientIp clientIp) {
        SignInLimiter.Attempt attempt;
        try {
            attempt = limiter.count(handle, clientIp);
        } catch (LimiterUnavailableException e) {
            log.warn("Sign-in counter unavailable, going on without it: {}", e.getClass().getSimpleName());
            metrics.limiterUnavailable();
            return false;
        }
        if (attempt.count() > maxAttempts) {
            log.warn("Sign-in refused: {}", SignInReason.RATE_LIMITED);
            audit.signInFailed(SignInReason.RATE_LIMITED, clientIp, null);
            metrics.signIn(SignInOutcome.RATE_LIMITED);
            throw new RateLimitedException(attempt.retryAfter());
        }
        return true;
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

    /**
     * Ends the refused session after the answer, on its own sign-out budget; the refresh token never leaves here.
     * {@code userId} is null when the grant was unusable.
     */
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

    /**
     * A WARN, not an ERROR: anyone with valid non-staff credentials can cause these, so the alert is the metric
     * ({@code auth.session.end.failed}), not the log level.
     */
    private void sessionEndFailed(UserId userId, RuntimeException e) {
        log.warn("Ending a refused sign-in's session failed: {} userId={}", e.getClass().getSimpleName(), userId);
        metrics.sessionEndFailed();
    }

    private SignInRefusedException refuse(SignInReason reason, SignInOutcome outcome, ClientIp clientIp, UserId userId,
                                          Instant started) {
        log.warn("Sign-in refused: {}", reason);
        audit.signInFailed(reason, clientIp, userId);
        metrics.signIn(outcome);
        metrics.refusalWork(outcome, Duration.between(started, clock.instant()));
        floor.await(started);
        return new SignInRefusedException();
    }
}
