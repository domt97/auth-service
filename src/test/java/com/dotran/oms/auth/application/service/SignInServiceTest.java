package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.CredentialFailureFloor;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.SignInBulkhead;
import com.dotran.oms.auth.application.exception.CredentialsRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.RateLimitedException;
import com.dotran.oms.auth.application.exception.SignInRefusedException;
import com.dotran.oms.auth.application.exception.UnusableGrantException;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.AccountDirectory.NotVisible;
import com.dotran.oms.auth.application.port.out.AccountDirectory.StaffAccount;
import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.application.port.out.AuditLog.SignInReason;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.SignInOutcome;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.application.port.out.SignInAvailability;
import com.dotran.oms.auth.application.port.out.SignInLimiter;
import com.dotran.oms.auth.application.port.out.SignInLimiter.Attempt;
import com.dotran.oms.auth.application.port.out.SignInLimiter.LimiterUnavailableException;
import com.dotran.oms.auth.domain.model.AccessToken;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.support.MutableClock;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@DisplayName("SignInService")
class SignInServiceTest {

    private static final UserId USER = UserId.of("6f1c2d3e-0000-4000-8000-0000000000a1");
    private static final Duration FLOOR = Duration.ofSeconds(1);

    private final SignInAvailability availability = mock(SignInAvailability.class);
    private final SignInLimiter limiter = mock(SignInLimiter.class);
    private final IdentityProvider idp = mock(IdentityProvider.class);
    private final AccountDirectory accounts = mock(AccountDirectory.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final AuthMetrics metrics = mock(AuthMetrics.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
    private final List<Duration> slept = new ArrayList<>();
    private final SignInBulkhead bulkhead = new SignInBulkhead(100);
    /** Free permits seen while the floor waits: the permit must still be held then. */
    private final List<Integer> permitsWhileFloored = new ArrayList<>();
    /** Session ends queued by the service; the test runs them, so "after the answer" is visible. */
    private final List<Runnable> afterAnswer = new ArrayList<>();
    private final SignInService service = new SignInService(availability, limiter, idp, accounts, audit, metrics,
            new CredentialFailureFloor(FLOOR, clock, d -> {
                slept.add(d);
                permitsWhileFloored.add(bulkhead.available());
                clock.advance(d);
            }, metrics),
            bulkhead,
            new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5),
                Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12)),
            Duration.ofMillis(100), 5, afterAnswer::add, clock);

    private final Handle handle = Handle.parse("owner");
    private final Password password = Password.of("pw-SECRET");
    private final ClientIp ip = ClientIp.parse("203.0.113.7");
    private final TokenGrant grant = new TokenGrant(USER, null, AccessToken.of("at"), 300, RefreshToken.of("rt"), 2100);

    @BeforeEach
    void up() {
        when(availability.unavailableFor()).thenReturn(Optional.empty());
        when(limiter.count(handle, ip)).thenReturn(new Attempt(1, Duration.ofMinutes(15)));
    }

    private void refusedAs(SignInReason reason, SignInOutcome outcome, UserId auditUser) {
        assertThatThrownBy(() -> service.signIn(handle, password, ip)).isExactlyInstanceOf(SignInRefusedException.class);
        verify(audit).signInFailed(eq(reason), eq(ip), auditUser == null ? isNull() : eq(auditUser));
        verify(metrics).signIn(outcome);
        verify(metrics).refusalWork(eq(outcome), any());
        assertThat(slept).as("floored").containsExactly(FLOOR);
        verify(limiter, never()).reset(any(), any());
    }

    @Test
    @DisplayName("staff, not an admin: the grant with the handle as displayName, counter reset, no floor")
    void success() {
        ArgumentCaptor<Deadline> grantDeadline = ArgumentCaptor.forClass(Deadline.class);
        when(idp.passwordGrant(eq(handle), eq(password), grantDeadline.capture())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new StaffAccount(USER, false));

        TokenGrant result = service.signIn(handle, password, ip);

        assertThat(result.displayName()).isEqualTo("owner");
        assertThat(result.refreshToken()).isEqualTo(grant.refreshToken());
        assertThat(grantDeadline.getValue().remaining()).as("the whole sign-in budget").isEqualTo(Duration.ofSeconds(5));
        InOrder order = inOrder(availability, limiter, idp, accounts);
        order.verify(availability).unavailableFor();
        order.verify(limiter).count(handle, ip);
        order.verify(idp).passwordGrant(any(), any(), any());
        order.verify(accounts).read(eq(USER), any());
        order.verify(limiter).reset(handle, ip);
        verify(metrics).signIn(SignInOutcome.SUCCESS);
        verifyNoInteractions(audit);
        assertThat(slept).isEmpty();
    }

    @Test
    @DisplayName("step 2 unavailable: 503 with its Retry-After, before the counter and the grant, not floored")
    void unavailable() {
        when(availability.unavailableFor()).thenReturn(Optional.of(Duration.ofSeconds(7)));
        assertThatThrownBy(() -> service.signIn(handle, password, ip))
                .isInstanceOfSatisfying(IdentityProviderUnavailableException.class,
                        e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(7)));
        verify(metrics).signIn(SignInOutcome.UNAVAILABLE);
        verifyNoInteractions(limiter, idp, accounts, audit);
        assertThat(slept).isEmpty();
    }

    @Test
    @DisplayName("over the limit: 429 with the window's rest, audited, Keycloak never called, not floored")
    void rateLimited() {
        when(limiter.count(handle, ip)).thenReturn(new Attempt(6, Duration.ofSeconds(840)));
        assertThatThrownBy(() -> service.signIn(handle, password, ip))
                .isInstanceOfSatisfying(RateLimitedException.class,
                        e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(840)));
        verify(audit).signInFailed(SignInReason.RATE_LIMITED, ip, null);
        verify(metrics).signIn(SignInOutcome.RATE_LIMITED);
        verifyNoInteractions(idp, accounts);
        assertThat(slept).isEmpty();
    }

    @Test
    @DisplayName("the 5th attempt still goes to Keycloak")
    void fifthAllowed() {
        when(limiter.count(handle, ip)).thenReturn(new Attempt(5, Duration.ofSeconds(60)));
        when(idp.passwordGrant(any(), any(), any())).thenThrow(new CredentialsRefusedException());
        refusedAs(SignInReason.INVALID_CREDENTIALS, SignInOutcome.INVALID, null);
    }

    @Test
    @DisplayName("counter store down: fails open (counted), the sign-in goes on")
    void failOpen() {
        when(limiter.count(handle, ip)).thenThrow(new LimiterUnavailableException());
        doThrow(new LimiterUnavailableException()).when(limiter).reset(handle, ip);
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new StaffAccount(USER, false));

        assertThat(service.signIn(handle, password, ip).userId()).isEqualTo(USER);
        verify(metrics, org.mockito.Mockito.times(2)).limiterUnavailable();
        verify(metrics).signIn(SignInOutcome.SUCCESS);
    }

    @Test
    @DisplayName("invalid_grant: refused, floored, audited without a user, no session to end")
    void invalidCredentials() {
        when(idp.passwordGrant(any(), any(), any())).thenThrow(new CredentialsRefusedException());
        refusedAs(SignInReason.INVALID_CREDENTIALS, SignInOutcome.INVALID, null);
        verifyNoInteractions(accounts);
        verify(idp, never()).endSession(any(), any());
    }

    @Test
    @DisplayName("a grant that failed before the password was sent: 503 with its Retry-After, not floored, not audited")
    void grantNotSent() {
        when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new GrantNotSentException("BREAKER_OPEN", Duration.ofSeconds(10)));
        assertThatThrownBy(() -> service.signIn(handle, password, ip))
                .isInstanceOfSatisfying(GrantNotSentException.class,
                        e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(10)));
        verify(metrics).signIn(SignInOutcome.UNAVAILABLE);
        verify(limiter).release(handle, ip);
        verifyNoInteractions(audit, accounts);
        assertThat(slept).isEmpty();
    }

    @Test
    @DisplayName("a grant that failed after sending: the attempt is not given back")
    void sentFailureKeepsAttempt() {
        when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new IdentityProviderUnavailableException("UNAVAILABLE", Duration.ofSeconds(5)));
        assertThatThrownBy(() -> service.signIn(handle, password, ip)).isInstanceOf(SignInRefusedException.class);
        verify(limiter, never()).release(any(), any());
    }

    @Test
    @DisplayName("an attempt the store did not count (Redis down) is never given back: it would take back an earlier one")
    void uncountedNotReleased() {
        when(limiter.count(handle, ip)).thenThrow(new LimiterUnavailableException());
        when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new GrantNotSentException("BREAKER_OPEN", Duration.ofSeconds(10)));
        assertThatThrownBy(() -> service.signIn(handle, password, ip)).isInstanceOf(GrantNotSentException.class);
        verify(limiter, never()).release(any(), any());
    }

    @Test
    @DisplayName("giving the attempt back fails: still the 503, counted as limiter unavailable")
    void releaseFails() {
        when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new GrantNotSentException("BREAKER_OPEN", Duration.ofSeconds(10)));
        doThrow(new LimiterUnavailableException()).when(limiter).release(handle, ip);
        assertThatThrownBy(() -> service.signIn(handle, password, ip)).isInstanceOf(GrantNotSentException.class);
        verify(metrics).limiterUnavailable();
    }

    @Test
    @DisplayName("an unusable grant: the same floored 401, its session ended only after the answer")
    void unusableGrant() {
        when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new UnusableGrantException(RefreshToken.of("orphan"), Duration.ofSeconds(5)));
        refusedAs(SignInReason.GRANT_UNAVAILABLE, SignInOutcome.GRANT_UNAVAILABLE, null);
        verify(idp, never()).endSession(any(), any());
        runAfterAnswer();
        verify(idp).endSession(eq(RefreshToken.of("orphan")), any());
        verifyNoInteractions(accounts);
    }

    @Test
    @DisplayName("an unusable grant without a readable session: floored 401, nothing to end")
    void unusableGrantNoSession() {
        when(idp.passwordGrant(any(), any(), any())).thenThrow(new UnusableGrantException(null, Duration.ofSeconds(5)));
        refusedAs(SignInReason.GRANT_UNAVAILABLE, SignInOutcome.GRANT_UNAVAILABLE, null);
        assertThat(afterAnswer).isEmpty();
    }

    @Test
    @DisplayName("any other grant failure: the same 401, never a 503 (the password was sent)")
    void grantFailure() {
        when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new IdentityProviderUnavailableException("UNAVAILABLE", Duration.ofSeconds(5)));
        refusedAs(SignInReason.GRANT_UNAVAILABLE, SignInOutcome.GRANT_UNAVAILABLE, null);
        verifyNoInteractions(accounts);
    }

    @Test
    @DisplayName("not staff: session ended, refused, audited with the user, the token never returned")
    void notStaff() {
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new NotVisible(USER));
        refusedAs(SignInReason.NOT_STAFF, SignInOutcome.NOT_STAFF, USER);
        verify(idp, never()).endSession(any(), any());
        runAfterAnswer();
        verify(idp).endSession(eq(grant.refreshToken()), any());
    }

    private void runAfterAnswer() {
        assertThat(afterAnswer).hasSize(1);
        afterAnswer.remove(0).run();
    }

    @Test
    @DisplayName("platform admin: session ended, refused")
    void admin() {
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new StaffAccount(USER, true));
        refusedAs(SignInReason.ADMIN_ACCOUNT, SignInOutcome.ADMIN, USER);
        runAfterAnswer();
        verify(idp).endSession(eq(grant.refreshToken()), any());
    }

    @Test
    @DisplayName("account read fails (admin 401, outage): session ended, refused, no user in the audit")
    void checkUnavailable() {
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any()))
                .thenThrow(new IdentityProviderUnavailableException("ADMIN_TOKEN_REFUSED", Duration.ofSeconds(5)));
        refusedAs(SignInReason.CHECK_UNAVAILABLE, SignInOutcome.CHECK_UNAVAILABLE, null);
        runAfterAnswer();
        verify(idp).endSession(eq(grant.refreshToken()), any());
    }

    @Test
    @DisplayName("ending the session fails: still the same 401, an ERROR and auth.session.end.failed")
    void sessionEndFails() {
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new NotVisible(USER));
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5))).when(idp).endSession(any(), any());
        refusedAs(SignInReason.NOT_STAFF, SignInOutcome.NOT_STAFF, USER);
        runAfterAnswer();
        verify(metrics).sessionEndFailed();
    }

    @Test
    @DisplayName("the executor refuses the task (queue full): still the 401, ERROR and auth.session.end.failed")
    void sessionEndRejected() {
        SignInService rejecting = new SignInService(availability, limiter, idp, accounts, audit, metrics,
                new CredentialFailureFloor(FLOOR, clock, d -> clock.advance(d), metrics), new SignInBulkhead(100),
                new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5),
                Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12)),
                Duration.ofMillis(100), 5, task -> {
                    throw new java.util.concurrent.RejectedExecutionException();
                }, clock);
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new NotVisible(USER));
        assertThatThrownBy(() -> rejecting.signIn(handle, password, ip)).isInstanceOf(SignInRefusedException.class);
        verify(metrics).sessionEndFailed();
    }

    @Test
    @DisplayName("the account read ends by the floor minus the margin, so a slow admin API cannot delay a refusal")
    void readBoundedByFloor() {
        when(idp.passwordGrant(any(), any(), any())).thenAnswer(a -> {
            clock.advance(Duration.ofMillis(300)); // the grant took 300 ms
            return grant;
        });
        when(accounts.read(eq(USER), any())).thenAnswer(a -> {
            assertThat(a.getArgument(1, Deadline.class).remaining()).as("1 s floor - 300 ms - 100 ms margin")
                    .isEqualTo(Duration.ofMillis(600));
            clock.advance(Duration.ofMillis(600)); // the read used all of it and was cut
            throw new IdentityProviderUnavailableException("BUDGET_SPENT", Duration.ofSeconds(5));
        });
        assertThatThrownBy(() -> service.signIn(handle, password, ip)).isInstanceOf(SignInRefusedException.class);
        assertThat(slept).as("still padded to the floor, no overrun").containsExactly(Duration.ofMillis(100));
        verify(metrics, never()).floorOverrun();
    }

    @Test
    @DisplayName("the session end runs after the answer on its own sign-out budget (3 s)")
    void sessionEndBudget() {
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(eq(USER), any())).thenReturn(new NotVisible(USER));
        assertThatThrownBy(() -> service.signIn(handle, password, ip)).isInstanceOf(SignInRefusedException.class);
        ArgumentCaptor<Deadline> end = ArgumentCaptor.forClass(Deadline.class);
        doAnswer(a -> {
            assertThat(a.getArgument(1, Deadline.class).remaining()).isEqualTo(Duration.ofSeconds(3));
            return null;
        }).when(idp).endSession(any(), end.capture());
        runAfterAnswer();
        verify(idp).endSession(eq(grant.refreshToken()), any());
    }

    @Test
    @DisplayName("bulkhead full: 503 + Retry-After 1 s at once, auth.sign_in{outcome=busy}; not counted, not floored, nothing called")
    void busy() {
        for (int i = 0; i < 100; i++) {
            assertThat(bulkhead.tryEnter()).isTrue();
        }
        assertThatThrownBy(() -> service.signIn(handle, password, ip))
                .isInstanceOfSatisfying(IdentityProviderUnavailableException.class,
                        e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(1)));
        verify(metrics).signIn(SignInOutcome.BUSY);
        verifyNoInteractions(availability, limiter, idp, accounts, audit);
        assertThat(slept).isEmpty();
        bulkhead.leave();
        when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
        when(accounts.read(any(), any())).thenReturn(new StaffAccount(USER, false, handle));
        assertThat(service.signIn(handle, password, ip).userId()).as("a freed permit lets the next one in")
                .isEqualTo(USER);
        assertThat(bulkhead.available()).isEqualTo(1);
    }

    @Test
    @DisplayName("the permit is given back on every path, and held while the floor waits")
    void permitReleasedOnEveryPath() {
        java.util.Map<String, Runnable> paths = new java.util.LinkedHashMap<>();
        paths.put("200", () -> {
            when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
            when(accounts.read(any(), any())).thenReturn(new StaffAccount(USER, false, handle));
        });
        paths.put("401 invalid", () -> when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new CredentialsRefusedException()));
        paths.put("401 not staff", () -> {
            when(idp.passwordGrant(any(), any(), any())).thenReturn(grant);
            when(accounts.read(any(), any())).thenReturn(new NotVisible(USER));
        });
        paths.put("401 grant failed after sending", () -> when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new IllegalStateException("x")));
        paths.put("429", () -> when(limiter.count(handle, ip)).thenReturn(new Attempt(6, Duration.ofMinutes(3))));
        paths.put("503 unavailable", () -> when(availability.unavailableFor())
                .thenReturn(Optional.of(Duration.ofSeconds(7))));
        paths.put("503 grant not sent", () -> when(idp.passwordGrant(any(), any(), any()))
                .thenThrow(new GrantNotSentException("BREAKER_OPEN", Duration.ofSeconds(10))));
        paths.put("an unexpected failure before the grant", () -> when(availability.unavailableFor())
                .thenThrow(new IllegalStateException("x")));
        java.util.Set<String> floored = java.util.Set.of("401 invalid", "401 not staff",
                "401 grant failed after sending");
        for (var path : paths.entrySet()) {
            org.mockito.Mockito.reset(availability, limiter, idp, accounts);
            up();
            permitsWhileFloored.clear();
            slept.clear();
            path.getValue().run();
            try {
                service.signIn(handle, password, ip);
            } catch (RuntimeException expected) {
                // every outcome but the 200 is an exception here
            }
            assertThat(bulkhead.available()).as(path.getKey()).isEqualTo(100);
            if (floored.contains(path.getKey())) {
                assertThat(permitsWhileFloored).as(path.getKey() + ": held during the floor").containsExactly(99);
            } else {
                assertThat(permitsWhileFloored).as(path.getKey() + ": not floored").isEmpty();
            }
        }
        runAfterAnswer();
    }

    @Test
    @DisplayName("100 sign-ins running: the 101st gets a fast 503 without reaching the counter; afterwards all permits are back")
    void request101() throws Exception {
        java.util.concurrent.CountDownLatch inGrant = new java.util.concurrent.CountDownLatch(100);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        SignInBulkhead shared = new SignInBulkhead(100);
        SignInService concurrent = new SignInService(availability, limiter, idp, accounts, audit, metrics,
                new CredentialFailureFloor(FLOOR, java.time.Clock.systemUTC(), d -> { }, metrics), shared,
                new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5),
                        Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12)),
                Duration.ofMillis(100), 5, Runnable::run, java.time.Clock.systemUTC());
        when(idp.passwordGrant(any(), any(), any())).thenAnswer(call -> {
            inGrant.countDown();
            release.await();
            throw new CredentialsRefusedException();
        });
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(100);
        try {
            List<java.util.concurrent.Future<?>> running = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                running.add(pool.submit(() -> concurrent.signIn(handle, password, ip)));
            }
            assertThat(inGrant.await(10, java.util.concurrent.TimeUnit.SECONDS)).as("100 inside the grant").isTrue();
            assertThat(shared.available()).isZero();

            long start = System.nanoTime();
            assertThatThrownBy(() -> concurrent.signIn(handle, password, ip))
                    .isInstanceOfSatisfying(IdentityProviderUnavailableException.class,
                            e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(1)));
            assertThat(Duration.ofNanos(System.nanoTime() - start)).as("at once, no wait")
                    .isLessThan(FLOOR.dividedBy(2));
            verify(limiter, org.mockito.Mockito.times(100)).count(handle, ip);
            verify(metrics).signIn(SignInOutcome.BUSY);

            release.countDown();
            for (var f : running) {
                assertThatThrownBy(() -> f.get(10, java.util.concurrent.TimeUnit.SECONDS))
                        .hasCauseInstanceOf(SignInRefusedException.class);
            }
            assertThat(shared.available()).isEqualTo(100);
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("bad settings stop the startup")
    void settings() {
        AuthBudgets budgets = new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5),
                Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12));
        CredentialFailureFloor f = new CredentialFailureFloor(FLOOR, clock, d -> { }, metrics);
        assertThatThrownBy(() -> new SignInService(availability, limiter, idp, accounts, audit, metrics, f, new SignInBulkhead(100), budgets,
                FLOOR, 5, Runnable::run, clock)).as("margin not below the floor")
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SignInService(availability, limiter, idp, accounts, audit, metrics, f, new SignInBulkhead(100), budgets,
                Duration.ofMillis(100), 0, Runnable::run, clock)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SignInBulkhead(0)).isInstanceOf(IllegalArgumentException.class);
    }
}
