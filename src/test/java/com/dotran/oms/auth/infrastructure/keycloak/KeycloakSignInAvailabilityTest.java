package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.support.MutableClock;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("KeycloakSignInAvailability (sign-in step 2)")
class KeycloakSignInAvailabilityTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
    private final CircuitBreaker token = CircuitBreaker.of("keycloak-token",
            KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
    private final CircuitBreaker admin = CircuitBreaker.of("keycloak-admin",
            KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
    private final AdminTokenHolder holder = mock(AdminTokenHolder.class);
    private final KeycloakSignInAvailability availability = new KeycloakSignInAvailability(token, admin, holder,
            Duration.ofSeconds(10), clock);

    @Test
    @DisplayName("isolation (ADR 0009, account actions never make sign-in answer 503): the shipped wiring reads only keycloak-token and keycloak-admin; keycloak-sign-up and keycloak-account open → sign-in still available")
    void accountBreakersNeverReach() {
        io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry breakers =
                new KeycloakConfig().keycloakBreakers(new io.micrometer.core.instrument.simple.SimpleMeterRegistry());
        breakers.circuitBreaker(KeycloakConfig.SIGN_UP_BREAKER).transitionToOpenState();
        breakers.circuitBreaker(KeycloakConfig.ACCOUNT_BREAKER).transitionToOpenState();
        when(holder.current()).thenReturn(java.util.Optional.of("adm"));
        KeycloakProperties props = new KeycloakProperties();
        com.dotran.oms.auth.application.AuthBudgets budgets = new com.dotran.oms.auth.application.AuthBudgets(
                Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5), Duration.ofSeconds(6),
                Duration.ofSeconds(4), Duration.ofSeconds(12));
        com.dotran.oms.auth.application.port.out.SignInAvailability wired = new KeycloakConfig()
                .keycloakSignInAvailability(props, breakers, holder, java.time.Clock.systemUTC(), budgets,
                        Duration.ofSeconds(1), Duration.ofMillis(100));
        assertThat(wired.unavailableFor()).isEmpty();
        breakers.circuitBreaker(KeycloakConfig.TOKEN_BREAKER).transitionToOpenState();
        assertThat(wired.unavailableFor()).as("the test can tell").isPresent();
    }

    @Test
    @DisplayName("both breakers closed and a token held: available")
    void available() {
        when(holder.current()).thenReturn(Optional.of("t"));
        assertThat(availability.unavailableFor()).isEmpty();
    }

    @Test
    @DisplayName("no admin token held: 5 s")
    void noToken() {
        when(holder.current()).thenReturn(Optional.empty());
        assertThat(availability.unavailableFor()).contains(Duration.ofSeconds(5));
    }

    @Test
    @DisplayName("token breaker open: what is left of its open time, at least 1 s")
    void tokenOpen() {
        when(holder.current()).thenReturn(Optional.of("t"));
        token.transitionToOpenState();
        clock.advance(Duration.ofSeconds(3));
        assertThat(availability.unavailableFor()).contains(Duration.ofSeconds(7));
        clock.advance(Duration.ofSeconds(9));
        assertThat(availability.unavailableFor()).contains(Duration.ofSeconds(1));
    }

    @Test
    @DisplayName("admin breaker forced open (even with a token held): its rest")
    void adminOpen() {
        when(holder.current()).thenReturn(Optional.of("t"));
        admin.transitionToForcedOpenState();
        assertThat(availability.unavailableFor()).contains(Duration.ofSeconds(10));
    }

    @Test
    @DisplayName("the shipped breaker config leaves OPEN by itself after the wait, with no other traffic: available again")
    void recoversWithoutTraffic() {
        CircuitBreaker shortToken = CircuitBreaker.of("t", KeycloakConfig.breakerConfig(Duration.ofMillis(300)));
        CircuitBreaker shortAdmin = CircuitBreaker.of("a", KeycloakConfig.breakerConfig(Duration.ofMillis(300)));
        when(holder.current()).thenReturn(Optional.of("t"));
        KeycloakSignInAvailability a = new KeycloakSignInAvailability(shortToken, shortAdmin, holder,
                Duration.ofMillis(300), clock);
        shortToken.transitionToOpenState();
        shortAdmin.transitionToOpenState();
        assertThat(a.unavailableFor()).isPresent();
        await().atMost(Duration.ofSeconds(5)).until(() -> a.unavailableFor().isEmpty());
        assertThat(shortToken.getState()).isEqualTo(CircuitBreaker.State.HALF_OPEN);
        assertThat(shortAdmin.getState()).isEqualTo(CircuitBreaker.State.HALF_OPEN);
    }

    @Test
    @DisplayName("startup check: the budget holds grant + read; floor minus margin holds a read")
    void budgetCheck() {
        Duration min = Duration.ofMillis(200);
        Duration margin = Duration.ofMillis(100);
        assertThatCode(() -> KeycloakConfig.requireSignInBudget(Duration.ofSeconds(5), Duration.ofSeconds(1), margin,
                min)).doesNotThrowAnyException();
        assertThatThrownBy(() -> KeycloakConfig.requireSignInBudget(Duration.ofMillis(399), Duration.ofSeconds(1),
                margin, min)).isInstanceOf(IllegalStateException.class).hasMessageContaining("app.auth.budget.sign-in");
        assertThatThrownBy(() -> KeycloakConfig.requireSignInBudget(Duration.ofSeconds(5), Duration.ofMillis(299),
                margin, min)).isInstanceOf(IllegalStateException.class).hasMessageContaining("app.auth.sign-in.floor");
    }
}
