package com.dotran.oms.auth.application.service;

import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.AuthMetrics.Outcome;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.domain.model.AccessToken;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.support.MutableClock;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.DisplayName;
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
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

@DisplayName("RefreshSessionService and SignOutService")
class SessionServicesTest {

    private final IdentityProvider idp = mock(IdentityProvider.class);
    private final AuthMetrics metrics = mock(AuthMetrics.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-18T10:00:00Z"));
    private final AuthBudgets budgets = new AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5),
                Duration.ofSeconds(6), Duration.ofSeconds(4), Duration.ofSeconds(12));
    private final RefreshSessionService refresh = new RefreshSessionService(idp, metrics, budgets, clock);
    private final SignOutService signOut = new SignOutService(idp, metrics, budgets, clock);
    private final RefreshToken token = RefreshToken.of("rt");

    @Test
    @DisplayName("refresh: the grant, a 4 s deadline, outcome success")
    void refreshOk() {
        TokenGrant grant = new TokenGrant(UserId.of("u"), null, AccessToken.of("at"), 300, RefreshToken.of("rt2"), 2100);
        ArgumentCaptor<Deadline> deadline = ArgumentCaptor.forClass(Deadline.class);
        when(idp.refresh(eq(token), deadline.capture())).thenReturn(grant);

        assertThat(refresh.refresh(token)).isSameAs(grant);
        assertThat(deadline.getValue().remaining()).isEqualTo(Duration.ofSeconds(4));
        verify(metrics).refresh(Outcome.SUCCESS);
    }

    @Test
    @DisplayName("refresh: session ended and unavailable pass through, each counted")
    void refreshFailures() {
        when(idp.refresh(any(), any())).thenThrow(new SessionEndedException());
        assertThatThrownBy(() -> refresh.refresh(token)).isInstanceOf(SessionEndedException.class);
        verify(metrics).refresh(Outcome.SESSION_ENDED);

        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5))).when(idp).refresh(any(), any());
        assertThatThrownBy(() -> refresh.refresh(token)).isInstanceOf(IdentityProviderUnavailableException.class);
        verify(metrics).refresh(Outcome.UNAVAILABLE);
    }

    @Test
    @DisplayName("sign-out: a 3 s deadline, success; unavailable passes through")
    void signOut() {
        ArgumentCaptor<Deadline> deadline = ArgumentCaptor.forClass(Deadline.class);
        signOut.signOut(token);
        verify(idp).logout(eq(token), deadline.capture());
        assertThat(deadline.getValue().remaining()).isEqualTo(Duration.ofSeconds(3));
        verify(metrics).signOut(Outcome.SUCCESS);

        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5))).when(idp).logout(any(), any());
        assertThatThrownBy(() -> signOut.signOut(token)).isInstanceOf(IdentityProviderUnavailableException.class);
        verify(metrics).signOut(Outcome.UNAVAILABLE);
        verifyNoMoreInteractions(metrics);
    }
}
