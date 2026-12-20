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
import com.dotran.oms.auth.application.port.in.PasswordChange;
import com.dotran.oms.auth.application.port.in.PasswordChange.Outcome;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.AccountDirectory.NotVisible;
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
import org.mockito.ArgumentMatcher;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@DisplayName("ChangePasswordService (CLAUDE.md *Change password*: the order, the reset table, only CHANGED/CHANGED_SIGNED_OUT/UNKNOWN after the reset)")
class ChangePasswordServiceTest {

    private static final UserId USER = UserId.of("0b5f3c3e-9d4a-4c1b-8f0e-2a7d6e1c9b10");
    private static final Handle HANDLE = Handle.parse("owner.one");
    private static final String CURRENT = "the-current-password";
    private static final String NEW = "a-brand-new-password";
    private static final ClientIp IP = ClientIp.parse("203.0.113.7");
    private static final RefreshToken VERIFY_RT = RefreshToken.of("rt-verify");
    private static final RefreshToken NEW_RT = RefreshToken.of("rt-new");

    private final AccountDirectory accounts = mock(AccountDirectory.class);
    private final AccountAdmin admin = mock(AccountAdmin.class);
    private final IdentityProvider idp = mock(IdentityProvider.class);
    private final SignInLimiter limiter = mock(SignInLimiter.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final AuthMetrics metrics = mock(AuthMetrics.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
    private final AuthBudgets budgets = new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3),
            Duration.ofSeconds(5), Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12));
    private final List<Runnable> later = new ArrayList<>();
    private final ChangePasswordService service = new ChangePasswordService(accounts, admin, idp, limiter, audit,
            metrics, budgets, 5, Duration.ofMillis(200), later::add, clock);

    private static ArgumentMatcher<Password> password(String value) {
        return p -> p != null && p.value().equals(value);
    }

    private static TokenGrant grant(UserId user, RefreshToken rt) {
        return new TokenGrant(user, null, AccessToken.of("at"), 300, rt, 1800);
    }

    @BeforeEach
    void happyPath() {
        when(accounts.read(eq(USER), any())).thenReturn(new StaffAccount(USER, false, HANDLE));
        when(limiter.count(HANDLE, IP)).thenReturn(new SignInLimiter.Attempt(1, Duration.ofMinutes(15)));
        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any())).thenReturn(grant(USER, VERIFY_RT));
        when(idp.passwordGrant(eq(HANDLE), argThat(password(NEW)), any())).thenReturn(grant(USER, NEW_RT));
    }

    private PasswordChange change() {
        return service.changePassword(USER, Password.of(CURRENT), NEW, IP);
    }

    /** Runs the sessions ended after the answer; returns which were ended. */
    private List<RefreshToken> endedLater() {
        later.forEach(Runnable::run);
        ArgumentCaptor<RefreshToken> ended = ArgumentCaptor.forClass(RefreshToken.class);
        verify(idp, org.mockito.Mockito.atLeast(0)).endSession(ended.capture(), any());
        return ended.getAllValues();
    }

    @Test
    @DisplayName("the whole order: read, count, verify, reset (ending 2 × (minimum-left + 1 s) early), sign out everywhere, a new grant → CHANGED with tokens; the counter cleared; nothing ended later")
    void changed() {
        PasswordChange result = change();
        assertThat(result.outcome()).isEqualTo(Outcome.CHANGED);
        assertThat(result.otherSessionsSignedOut()).isTrue();
        assertThat(result.grant().refreshToken()).isEqualTo(NEW_RT);
        assertThat(result.grant().displayName()).isEqualTo("owner.one");
        var order = org.mockito.Mockito.inOrder(accounts, limiter, idp, admin);
        order.verify(accounts).read(eq(USER), any());
        order.verify(limiter).count(HANDLE, IP);
        order.verify(idp).passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any());
        order.verify(limiter).reset(HANDLE, IP);
        ArgumentCaptor<Deadline> resetDeadline = ArgumentCaptor.forClass(Deadline.class);
        order.verify(admin).resetPassword(eq(USER), any(), resetDeadline.capture());
        ArgumentCaptor<Deadline> signOutDeadline = ArgumentCaptor.forClass(Deadline.class);
        order.verify(admin).signOutEverywhere(eq(USER), signOutDeadline.capture());
        order.verify(idp).passwordGrant(eq(HANDLE), argThat(password(NEW)), any());
        assertThat(resetDeadline.getValue().remaining()).isEqualTo(Duration.ofMillis(12_000 - 2 * 1_200));
        assertThat(signOutDeadline.getValue().remaining()).isEqualTo(Duration.ofMillis(12_000 - 1_200));
        assertThat(endedLater()).isEmpty();
        verify(metrics).passwordChange(PasswordChangeOutcome.CHANGED);
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("step 2: not visible or a platform admin → 401 SESSION_ENDED; a failed read or no usable handle → 503; nothing else called")
    void notStaff() {
        when(accounts.read(eq(USER), any())).thenReturn(new NotVisible(USER));
        assertThatThrownBy(this::change).isInstanceOf(SessionEndedException.class);
        when(accounts.read(eq(USER), any())).thenReturn(new StaffAccount(USER, true, HANDLE));
        assertThatThrownBy(this::change).isInstanceOf(SessionEndedException.class);
        when(accounts.read(eq(USER), any())).thenReturn(new StaffAccount(USER, false, null));
        assertThatThrownBy(this::change).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        when(accounts.read(eq(USER), any())).thenThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)));
        assertThatThrownBy(this::change).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        verify(metrics, times(2)).passwordChange(PasswordChangeOutcome.NOT_STAFF);
        verifyNoInteractions(limiter, admin, audit);
        verify(idp, never()).passwordGrant(any(), any(), any());
    }

    @Test
    @DisplayName("step 3: no new password → 400 newPassword; too short, the handle in another case, or equal to the current → 422 audited; not counted, nothing sent")
    void newPasswordRefused() {
        assertThatThrownBy(() -> service.changePassword(USER, Password.of(CURRENT), null, IP))
                .isInstanceOfSatisfying(InvalidInputException.class, e -> assertThat(e.field()).isEqualTo("newPassword"));
        for (String bad : new String[]{"short", "OWNER.ONE-but-no", CURRENT}) {
            String candidate = bad.equals("OWNER.ONE-but-no") ? "OWNER.ONE" : bad;
            assertThatThrownBy(() -> service.changePassword(USER, Password.of(CURRENT), candidate, IP))
                    .as(candidate).isInstanceOf(PasswordPolicyException.class);
        }
        verify(audit, times(3)).passwordChangeRefused(PasswordChangeReason.PASSWORD_POLICY, IP, USER);
        verifyNoInteractions(limiter, admin);
        verify(idp, never()).passwordGrant(any(), any(), any());
    }

    @Test
    @DisplayName("step 4: above the limit → 429 audited, nothing sent; the store failing → goes on (fail open)")
    void counter() {
        when(limiter.count(HANDLE, IP)).thenReturn(new SignInLimiter.Attempt(6, Duration.ofMinutes(3)));
        assertThatThrownBy(this::change).isInstanceOf(RateLimitedException.class);
        verify(audit).passwordChangeRefused(PasswordChangeReason.RATE_LIMITED, IP, USER);
        verify(idp, never()).passwordGrant(any(), any(), any());
        when(limiter.count(HANDLE, IP)).thenThrow(new LimiterUnavailableException());
        assertThat(change().outcome()).isEqualTo(Outcome.CHANGED);
        verify(metrics).limiterUnavailable();
    }

    @Test
    @DisplayName("step 5: invalid_grant (wrong or locked) → 422 CURRENT_PASSWORD_INVALID, audited, the attempt kept; nothing reset")
    void currentInvalid() {
        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any())).thenThrow(new CredentialsRefusedException());
        assertThatThrownBy(this::change).isInstanceOf(CurrentPasswordInvalidException.class);
        verify(audit).passwordChangeRefused(PasswordChangeReason.CURRENT_PASSWORD_INVALID, IP, USER);
        verify(limiter, never()).release(any(), any());
        verify(limiter, never()).reset(any(), any());
        verifyNoInteractions(admin);
    }

    @Test
    @DisplayName("step 5: not sent → 503 and the attempt given back; failed after sending → 503 kept; an unusable 200 → 503 and its session ended later; another user → 503, its session ended")
    void verificationFailures() {
        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any()))
                .thenThrow(new GrantNotSentException("BREAKER_OPEN", Duration.ofSeconds(1)));
        assertThatThrownBy(this::change).isInstanceOf(GrantNotSentException.class);
        verify(limiter).release(HANDLE, IP);

        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any()))
                .thenThrow(new IdentityProviderUnavailableException("UNAVAILABLE", Duration.ofSeconds(5)));
        assertThatThrownBy(this::change).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        verify(limiter, times(1)).release(HANDLE, IP);

        RefreshToken open = RefreshToken.of("rt-unusable");
        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any()))
                .thenThrow(new UnusableGrantException(open, Duration.ofSeconds(5)));
        assertThatThrownBy(this::change).isExactlyInstanceOf(IdentityProviderUnavailableException.class);

        RefreshToken other = RefreshToken.of("rt-other-user");
        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any()))
                .thenReturn(grant(UserId.of("11111111-2222-4333-8444-555555555555"), other));
        assertThatThrownBy(this::change).isExactlyInstanceOf(IdentityProviderUnavailableException.class);

        assertThat(endedLater()).containsExactly(open, other);
        verifyNoInteractions(admin);
    }

    @Test
    @DisplayName("step 6: fewer than 7 s left after the verification → 503 AUTH_UNAVAILABLE, the verification session ended later, no reset")
    void noTimeForReset() {
        when(idp.passwordGrant(eq(HANDLE), argThat(password(CURRENT)), any())).thenAnswer(inv -> {
            clock.advance(Duration.ofMillis(5_001));
            return grant(USER, VERIFY_RT);
        });
        assertThatThrownBy(this::change).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(endedLater()).containsExactly(VERIFY_RT);
        verifyNoInteractions(admin);
    }

    @Test
    @DisplayName("step 7, not changed: not sent or refused → 503 AUTH_UNAVAILABLE; history 400 → 422 audited; 403/404 → 401; each ends the verification session later and never signs out")
    void resetNotChanged() {
        List<Supplier<RuntimeException>> causes = List.of(
                () -> new GrantNotSentException("BREAKER_OPEN", Duration.ofSeconds(1)),
                () -> new AdminWriteRefusedException("MISCONFIGURED", Duration.ofSeconds(5)),
                PasswordPolicyException::new,
                AccountNotVisibleException::new);
        List<Class<?>> answers = List.of(GrantNotSentException.class, AdminWriteRefusedException.class,
                PasswordPolicyException.class, SessionEndedException.class);
        for (int i = 0; i < causes.size(); i++) {
            doThrow(causes.get(i).get()).when(admin).resetPassword(any(), any(), any());
            assertThatThrownBy(this::change).as(answers.get(i).getSimpleName()).isInstanceOf(answers.get(i))
                    .isNotInstanceOf(PasswordChangeUnknownException.class);
        }
        assertThat(endedLater()).hasSize(4).containsOnly(VERIFY_RT);
        verify(admin, never()).signOutEverywhere(any(), any());
        verify(audit).passwordChangeRefused(PasswordChangeReason.PASSWORD_POLICY, IP, USER);
    }

    @Test
    @DisplayName("step 7, unknown (5xx, timeout, anything unexpected): sign out everywhere is still tried, then 503 PASSWORD_CHANGE_UNKNOWN; no new grant")
    void resetUnknown() {
        for (RuntimeException cause : new RuntimeException[]{
                new IdentityProviderUnavailableException("UNAVAILABLE", Duration.ofSeconds(5)),
                new IllegalStateException("boom")}) {
            doThrow(cause).when(admin).resetPassword(any(), any(), any());
            assertThatThrownBy(this::change).isInstanceOf(PasswordChangeUnknownException.class);
        }
        verify(admin, times(2)).signOutEverywhere(eq(USER), any());
        verify(idp, never()).passwordGrant(eq(HANDLE), argThat(password(NEW)), any());
        verify(metrics, times(2)).passwordChange(PasswordChangeOutcome.UNKNOWN);
        assertThat(endedLater()).isEmpty(); // the sign-out ended the verification session
    }

    @Test
    @DisplayName("step 8: the first sign-out fails, the second works → CHANGED, signed out; both fail → CHANGED with otherSessionsSignedOut false, the metric, the verification session ended later")
    void signOutRetries() {
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5))).doNothing()
                .when(admin).signOutEverywhere(any(), any());
        PasswordChange retried = change();
        assertThat(retried.otherSessionsSignedOut()).isTrue();
        verify(admin, times(2)).signOutEverywhere(eq(USER), any());

        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)))
                .when(admin).signOutEverywhere(any(), any());
        PasswordChange failed = change();
        assertThat(failed.outcome()).isEqualTo(Outcome.CHANGED);
        assertThat(failed.otherSessionsSignedOut()).isFalse();
        verify(metrics).passwordSignOutFailed();
        assertThat(endedLater()).containsExactly(VERIFY_RT);
    }

    @Test
    @DisplayName("step 8: no second sign-out try when it would eat step 9's time")
    void noSecondTryWithoutTime() {
        doAnswer(inv -> {
            clock.advance(Duration.ofMillis(10_000)); // 2 s left; a second try ending 1.2 s early gets 0.8 s < 1.2 s
            throw new IdentityProviderUnavailableException("X", Duration.ofSeconds(5));
        }).when(admin).signOutEverywhere(any(), any());
        assertThat(change().otherSessionsSignedOut()).isFalse();
        verify(admin, times(1)).signOutEverywhere(any(), any());
    }

    @Test
    @DisplayName("step 9: the new grant fails (any way) → CHANGED_SIGNED_OUT, carrying otherSessionsSignedOut; an unusable grant's session ended later")
    void changedSignedOut() {
        RefreshToken open = RefreshToken.of("rt-new-unusable");
        for (RuntimeException cause : new RuntimeException[]{new CredentialsRefusedException(),
                new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)),
                new GrantNotSentException("X", Duration.ofSeconds(1)), new UnusableGrantException(open, Duration.ofSeconds(5)),
                new IllegalStateException("boom")}) {
            when(idp.passwordGrant(eq(HANDLE), argThat(password(NEW)), any())).thenThrow(cause);
            PasswordChange result = change();
            assertThat(result.outcome()).as(cause.getClass().getSimpleName()).isEqualTo(Outcome.CHANGED_SIGNED_OUT);
            assertThat(result.grant()).isNull();
            assertThat(result.otherSessionsSignedOut()).isTrue();
        }
        assertThat(endedLater()).containsExactly(open);
    }

    @Test
    @DisplayName("after a reset that applied, anything unexpected → 503 PASSWORD_CHANGE_UNKNOWN (never a 4xx, AUTH_UNAVAILABLE or 500); a new session already granted is ended later")
    void catchAllAfterTheReset() {
        for (RuntimeException cause : new RuntimeException[]{new IllegalStateException("metrics down"),
                new SessionEndedException(), new IdentityProviderUnavailableException("X", Duration.ofSeconds(1))}) {
            doThrow(cause).when(metrics).passwordChange(PasswordChangeOutcome.CHANGED);
            assertThatThrownBy(this::change).as(cause.getClass().getSimpleName())
                    .isExactlyInstanceOf(PasswordChangeUnknownException.class);
        }
        assertThat(endedLater()).hasSize(3).containsOnly(NEW_RT);

        later.clear();
        org.mockito.Mockito.clearInvocations(idp);
        doThrow(new IllegalStateException("x")).when(admin).signOutEverywhere(any(), any());
        doThrow(new IllegalStateException("metrics down")).when(metrics).passwordSignOutFailed();
        doThrow(new IllegalStateException("metrics down")).when(metrics).passwordChange(PasswordChangeOutcome.UNKNOWN);
        assertThatThrownBy(this::change).as("the catch-all's own metric failing").isExactlyInstanceOf(
                PasswordChangeUnknownException.class);
        verify(idp, never()).passwordGrant(eq(HANDLE), argThat(password(NEW)), any());
        assertThat(endedLater()).as("the verification session, ended once").containsExactly(VERIFY_RT);
    }

    @Test
    @DisplayName("step 8: the user is no longer visible (left staff after step 2) → CHANGED_SIGNED_OUT, no second try, no new grant, the verification session ended later")
    void notVisibleAtSignOut() {
        doThrow(new AccountNotVisibleException()).when(admin).signOutEverywhere(any(), any());
        PasswordChange result = change();
        assertThat(result.outcome()).isEqualTo(Outcome.CHANGED_SIGNED_OUT);
        assertThat(result.otherSessionsSignedOut()).isFalse();
        assertThat(result.grant()).isNull();
        verify(admin, times(1)).signOutEverywhere(any(), any());
        verify(idp, never()).passwordGrant(eq(HANDLE), argThat(password(NEW)), any());
        verify(metrics).passwordSignOutFailed();
        verify(metrics).passwordChange(PasswordChangeOutcome.CHANGED_SIGNED_OUT);
        verify(metrics, never()).passwordChange(PasswordChangeOutcome.CHANGED);
        assertThat(endedLater()).containsExactly(VERIFY_RT);
    }

    @Test
    @DisplayName("an unknown reset, then not visible at sign-out → still 503 PASSWORD_CHANGE_UNKNOWN (unknown wins, never 'changed'), the verification session ended once")
    void unknownWinsOverNotVisible() {
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)))
                .when(admin).resetPassword(any(), any(), any());
        doThrow(new AccountNotVisibleException()).when(admin).signOutEverywhere(any(), any());
        assertThatThrownBy(this::change).isExactlyInstanceOf(PasswordChangeUnknownException.class);
        verify(idp, never()).passwordGrant(eq(HANDLE), argThat(password(NEW)), any());
        verify(metrics, never()).passwordChange(PasswordChangeOutcome.CHANGED_SIGNED_OUT);
        assertThat(endedLater()).containsExactly(VERIFY_RT);
    }

    @Test
    @DisplayName("the session-end executor refusing and its metric throwing, inside the catch-all → still 503 PASSWORD_CHANGE_UNKNOWN, never a 500")
    void rejectedEndInsideTheCatchAll() {
        ChangePasswordService rejecting = new ChangePasswordService(accounts, admin, idp, limiter, audit, metrics,
                budgets, 5, Duration.ofMillis(200), task -> {
                    throw new java.util.concurrent.RejectedExecutionException("full");
                }, clock);
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)))
                .when(admin).resetPassword(any(), any(), any());
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)))
                .when(admin).signOutEverywhere(any(), any());
        doThrow(new IllegalStateException("metrics down")).when(metrics).sessionEndFailed();
        assertThatThrownBy(() -> rejecting.changePassword(USER, Password.of(CURRENT), NEW, IP))
                .isExactlyInstanceOf(PasswordChangeUnknownException.class);
    }

    @Test
    @DisplayName("the session-end executor refusing (full queue, stopping) changes no answer: a WARN and the metric")
    void executorRejects() {
        ChangePasswordService rejecting = new ChangePasswordService(accounts, admin, idp, limiter, audit, metrics,
                budgets, 5, Duration.ofMillis(200), task -> {
                    throw new java.util.concurrent.RejectedExecutionException("full");
                }, clock);
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)))
                .when(admin).signOutEverywhere(any(), any());
        PasswordChange result = rejecting.changePassword(USER, Password.of(CURRENT), NEW, IP);
        assertThat(result.outcome()).isEqualTo(Outcome.CHANGED);
        verify(metrics).sessionEndFailed();
    }

    @Test
    @DisplayName("step 9: the new password signs in as another user → CHANGED_SIGNED_OUT, that session ended later")
    void newGrantForAnotherUser() {
        when(idp.passwordGrant(eq(HANDLE), argThat(password(NEW)), any()))
                .thenReturn(grant(UserId.of("11111111-2222-4333-8444-555555555555"), NEW_RT));
        assertThat(change().outcome()).isEqualTo(Outcome.CHANGED_SIGNED_OUT);
        assertThat(endedLater()).containsExactly(NEW_RT);
    }
}
