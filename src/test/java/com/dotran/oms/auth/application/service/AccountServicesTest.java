package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.AccountNotVisibleException;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.HandleTakenException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.application.port.out.AuditLog.SignUpReason;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.SignOutEverywhereOutcome;
import com.dotran.oms.auth.application.port.out.AuthMetrics.SignUpOutcome;
import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.support.MutableClock;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@DisplayName("Sign-up and sign out everywhere")
class AccountServicesTest {

    private static final String ID = "0b5f3c3e-9d4a-4c1b-8f0e-2a7d6e1c9b10";
    private static final String PW = "a-long-enough-password";

    private final AccountAdmin admin = mock(AccountAdmin.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final AuthMetrics metrics = mock(AuthMetrics.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-20T10:00:00Z"));
    private final AuthBudgets budgets = new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3),
            Duration.ofSeconds(5), Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12));
    private final ClientIp ip = ClientIp.parse("203.0.113.7");

    @Nested
    @DisplayName("SignUpService")
    class SignUp {

        private final SignUpService service = new SignUpService(admin, audit, metrics, budgets, clock);

        @Test
        @DisplayName("parses (lower-cases) the handle, creates with the 6 s budget, returns the id; nothing audited")
        void ok() {
            when(admin.create(eq(Handle.parse("new.owner")), any(), any())).thenReturn(UserId.of(ID));
            assertThat(service.signUp("New.Owner", PW, ip)).isEqualTo(UserId.of(ID));
            ArgumentCaptor<Deadline> deadline = ArgumentCaptor.forClass(Deadline.class);
            verify(admin).create(eq(Handle.parse("new.owner")), any(), deadline.capture());
            assertThat(deadline.getValue().remaining()).isEqualTo(Duration.ofSeconds(6));
            verify(metrics).signUp(SignUpOutcome.SUCCESS);
            verifyNoInteractions(audit);
        }

        @Test
        @DisplayName("a bad handle, one without a letter or no password → 400, audited INVALID_INPUT, Keycloak not called")
        void invalidInput() {
            assertThatThrownBy(() -> service.signUp("ow ner", PW, ip)).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> service.signUp("0905550005", PW, ip)).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> service.signUp("owner", null, ip)).isInstanceOf(InvalidInputException.class);
            verify(audit, org.mockito.Mockito.times(3)).signUpRefused(SignUpReason.INVALID_INPUT, ip);
            verify(metrics, org.mockito.Mockito.times(3)).signUp(SignUpOutcome.INVALID_INPUT);
            verifyNoInteractions(admin);
        }

        @Test
        @DisplayName("too short, or the handle in another case → 422, audited PASSWORD_POLICY, Keycloak not called")
        void policyHere() {
            assertThatThrownBy(() -> service.signUp("owner", "short", ip)).isInstanceOf(PasswordPolicyException.class);
            assertThatThrownBy(() -> service.signUp("long.owner.1", "LONG.OWNER.1", ip))
                    .isInstanceOf(PasswordPolicyException.class);
            verify(audit, org.mockito.Mockito.times(2)).signUpRefused(SignUpReason.PASSWORD_POLICY, ip);
            verifyNoInteractions(admin);
        }

        @Test
        @DisplayName("Keycloak: taken → 409 audited HANDLE_TAKEN; policy → 422 audited")
        void refusedByKeycloak() {
            when(admin.create(any(), any(), any())).thenThrow(new HandleTakenException());
            assertThatThrownBy(() -> service.signUp("owner", PW, ip)).isInstanceOf(HandleTakenException.class);
            verify(metrics).signUp(SignUpOutcome.HANDLE_TAKEN);
            verify(audit).signUpRefused(SignUpReason.HANDLE_TAKEN, ip);
            doThrow(new PasswordPolicyException()).when(admin).create(any(), any(), any());
            assertThatThrownBy(() -> service.signUp("owner", PW, ip)).isInstanceOf(PasswordPolicyException.class);
            verify(audit).signUpRefused(SignUpReason.PASSWORD_POLICY, ip);
        }

        @Test
        @DisplayName("not sent, refused or unknown → rethrown (503), counted unavailable, not audited")
        void unavailable() {
            for (RuntimeException e : new RuntimeException[]{new GrantNotSentException("X", Duration.ofSeconds(5)),
                    new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)),
                    new AdminWriteRefusedException("X", Duration.ofSeconds(5))}) {
                doThrow(e).when(admin).create(any(), any(), any());
                assertThatThrownBy(() -> service.signUp("owner", PW, ip)).isSameAs(e);
            }
            verify(metrics, org.mockito.Mockito.times(3)).signUp(SignUpOutcome.UNAVAILABLE);
            verifyNoInteractions(audit);
        }
    }

    @Nested
    @DisplayName("SignOutEverywhereService")
    class SignOutEverywhere {

        private final SignOutEverywhereService service = new SignOutEverywhereService(admin, metrics, budgets, clock);

        @Test
        @DisplayName("ends every session with the 4 s budget")
        void ok() {
            service.signOutEverywhere(UserId.of(ID));
            ArgumentCaptor<Deadline> deadline = ArgumentCaptor.forClass(Deadline.class);
            verify(admin).signOutEverywhere(eq(UserId.of(ID)), deadline.capture());
            assertThat(deadline.getValue().remaining()).isEqualTo(Duration.ofSeconds(4));
            verify(metrics).signOutEverywhere(SignOutEverywhereOutcome.SUCCESS);
        }

        @Test
        @DisplayName("not visible → done (204), counted; unavailable or refused → rethrown")
        void outcomes() {
            doThrow(new AccountNotVisibleException()).when(admin).signOutEverywhere(any(), any());
            service.signOutEverywhere(UserId.of(ID));
            verify(metrics).signOutEverywhere(SignOutEverywhereOutcome.NOT_VISIBLE);
            doThrow(new AdminWriteRefusedException("X", Duration.ofSeconds(5)))
                    .when(admin).signOutEverywhere(any(), any());
            assertThatThrownBy(() -> service.signOutEverywhere(UserId.of(ID)))
                    .isInstanceOf(AdminWriteRefusedException.class);
            doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5)))
                    .when(admin).signOutEverywhere(any(), any());
            assertThatThrownBy(() -> service.signOutEverywhere(UserId.of(ID)))
                    .isInstanceOf(IdentityProviderUnavailableException.class);
            verify(metrics, org.mockito.Mockito.times(2)).signOutEverywhere(SignOutEverywhereOutcome.UNAVAILABLE);
        }
    }
}
