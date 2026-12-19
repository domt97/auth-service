package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.CredentialsRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.exception.UnusableGrantException;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.support.Jwts;
import com.dotran.oms.auth.support.StubHttpServer;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("KeycloakIdentityProvider (grant, refresh, logout, session end, keycloak-token breaker)")
class KeycloakIdentityProviderTest {

    private static final String USER = "6f1c2d3e-0000-4000-8000-000000000001";
    private static final String ACCESS = Jwts.withPayload("{\"sub\":\"" + USER + "\"}");
    private static final String OK = "{\"access_token\":\"" + ACCESS + "\",\"expires_in\":300,"
            + "\"refresh_token\":\"new-rt\",\"refresh_expires_in\":2100,\"token_type\":\"Bearer\"}";

    private final StubHttpServer server = new StubHttpServer();
    private final KeycloakProperties props = KeycloakTestSupport.props(server);
    private final KeycloakHttp http = new KeycloakHttp(props);
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final CircuitBreaker breaker = CircuitBreaker.of("keycloak-token", CircuitBreakerConfig.custom()
            .slidingWindowType(CircuitBreakerConfig.SlidingWindowType.COUNT_BASED).slidingWindowSize(20)
            .minimumNumberOfCalls(10).failureRateThreshold(50).waitDurationInOpenState(Duration.ofSeconds(10))
            .permittedNumberOfCallsInHalfOpenState(3).build());
    private final ObjectMapper json = new ObjectMapper();
    private final KeycloakIdentityProvider idp = new KeycloakIdentityProvider(props, http, new KeycloakErrorMapper(json),
            new TokenResponseParser(json), breaker, Duration.ofSeconds(10), new KeycloakCallMetrics(registry));
    private final RefreshToken token = RefreshToken.of("old-rt");

    KeycloakIdentityProviderTest() throws Exception {
    }

    @AfterEach
    void close() {
        http.close();
        server.close();
    }

    private Deadline deadline() {
        return Deadline.after(Clock.systemUTC(), Duration.ofSeconds(4));
    }

    private void tokenAnswers(int status, String body) {
        server.on(KeycloakTestSupport.TOKEN_PATH, (ex, b) -> StubHttpServer.respond(ex, status, body));
    }

    private double misconfigured() {
        var c = registry.find(KeycloakCallMetrics.MISCONFIGURED).counter();
        return c == null ? 0 : c.count();
    }

    @Test
    @DisplayName("refresh: the form names the client and the token; the grant carries the sub of the access token")
    void refreshOk() {
        tokenAnswers(200, OK);
        TokenGrant grant = idp.refresh(token, deadline());
        assertThat(grant.userId().getValue()).isEqualTo(USER);
        assertThat(grant.accessToken().value()).isEqualTo(ACCESS);
        assertThat(grant.refreshToken().value()).isEqualTo("new-rt");
        assertThat(grant.accessExpiresIn()).isEqualTo(300);
        assertThat(grant.refreshExpiresIn()).isEqualTo(2100);
        assertThat(server.requests().get(0).body()).isEqualTo("client_id=oms-auth&client_secret="
                + KeycloakTestSupport.TOKEN_SECRET + "&grant_type=refresh_token&refresh_token=old-rt");
    }

    @Test
    @DisplayName("refresh: invalid_grant → SessionEnded")
    void refreshInvalidGrant() {
        tokenAnswers(400, "{\"error\":\"invalid_grant\",\"error_description\":\"Session not active\"}");
        assertThatThrownBy(() -> idp.refresh(token, deadline())).isInstanceOf(SessionEndedException.class);
    }

    @Test
    @DisplayName("refresh: an unusable 200 (no refresh token, bad sub) and a 401 invalid_client are misconfigurations → 503")
    void refreshMisconfigured() {
        tokenAnswers(200, "{\"access_token\":\"" + ACCESS + "\",\"expires_in\":300}");
        assertThatThrownBy(() -> idp.refresh(token, deadline())).isInstanceOf(IdentityProviderUnavailableException.class);
        tokenAnswers(200, OK.replace(ACCESS, Jwts.withPayload("{\"sub\":\"\"}")));
        assertThatThrownBy(() -> idp.refresh(token, deadline())).isInstanceOf(IdentityProviderUnavailableException.class);
        tokenAnswers(401, "{\"error\":\"invalid_client\"}");
        assertThatThrownBy(() -> idp.refresh(token, deadline())).isInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(misconfigured()).isEqualTo(3);
    }

    @Test
    @DisplayName("logout: 204 and invalid_grant (already ended) both succeed; 500 → 503")
    void logout() {
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 204, ""));
        assertThatCode(() -> idp.logout(token, deadline())).doesNotThrowAnyException();
        assertThat(server.requests().get(0).body()).isEqualTo("client_id=oms-auth&client_secret="
                + KeycloakTestSupport.TOKEN_SECRET + "&refresh_token=old-rt");
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 400,
                "{\"error\":\"invalid_grant\"}"));
        assertThatCode(() -> idp.logout(token, deadline())).doesNotThrowAnyException();
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 500, ""));
        assertThatThrownBy(() -> idp.logout(token, deadline())).isInstanceOf(IdentityProviderUnavailableException.class);
    }

    @Test
    @DisplayName("breaker: invalid_grant never opens it (20 in a row)")
    void invalidGrantNeverOpens() {
        tokenAnswers(400, "{\"error\":\"invalid_grant\"}");
        for (int i = 0; i < 20; i++) {
            assertThatThrownBy(() -> idp.refresh(token, deadline())).isInstanceOf(SessionEndedException.class);
        }
        assertThat(breaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
        assertThat(breaker.getMetrics().getNumberOfFailedCalls()).isZero();
    }

    @Test
    @DisplayName("breaker: 10 outages open it; the next call is 503 with Retry-After 10 s and never reaches Keycloak")
    void outagesOpen() {
        AtomicInteger calls = new AtomicInteger();
        server.on(KeycloakTestSupport.TOKEN_PATH, (ex, b) -> {
            calls.incrementAndGet();
            StubHttpServer.respond(ex, 503, "");
        });
        for (int i = 0; i < 10; i++) {
            assertThatThrownBy(() -> idp.refresh(token, deadline()))
                    .isInstanceOf(IdentityProviderUnavailableException.class);
        }
        assertThat(breaker.getState()).isEqualTo(CircuitBreaker.State.OPEN);
        assertThatThrownBy(() -> idp.refresh(token, deadline()))
                .isInstanceOfSatisfying(IdentityProviderUnavailableException.class,
                        e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(10)));
        assertThat(calls.get()).isEqualTo(10);
    }

    @Test
    @DisplayName("too little time left: 503 without a call, and not recorded in the breaker")
    void noTimeLeftNotRecorded() {
        tokenAnswers(200, OK);
        Deadline almostOver = Deadline.after(Clock.systemUTC(), Duration.ofMillis(100));
        assertThatThrownBy(() -> idp.refresh(token, almostOver))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(server.hits()).isZero();
        assertThat(breaker.getMetrics().getNumberOfBufferedCalls()).isZero();
    }

    @Test
    @DisplayName("breaker: misconfigurations count like outages (an open breaker gives an honest 503)")
    void misconfigurationCounts() {
        tokenAnswers(401, "{\"error\":\"invalid_client\"}");
        for (int i = 0; i < 10; i++) {
            assertThatThrownBy(() -> idp.refresh(token, deadline()))
                    .isInstanceOf(IdentityProviderUnavailableException.class);
        }
        assertThat(breaker.getState()).isEqualTo(CircuitBreaker.State.OPEN);
    }

    @Test
    @DisplayName("password grant: the form (password URL-encoded), the grant with the sub")
    void grantOk() {
        tokenAnswers(200, OK);
        TokenGrant grant = idp.passwordGrant(Handle.parse("owner"), Password.of("p&w =d"), deadline());
        assertThat(grant.userId().getValue()).isEqualTo(USER);
        assertThat(server.requests().get(0).body()).isEqualTo("client_id=oms-auth&client_secret="
                + KeycloakTestSupport.TOKEN_SECRET + "&grant_type=password&username=owner&password=p%26w+%3Dd");
    }

    @Test
    @DisplayName("password grant: invalid_grant → CredentialsRefused (whatever error_description says), not a breaker failure")
    void grantRefused() {
        tokenAnswers(400, "{\"error\":\"invalid_grant\",\"error_description\":\"Account disabled\"}");
        for (int i = 0; i < 20; i++) {
            assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"), deadline()))
                    .isInstanceOf(CredentialsRefusedException.class);
        }
        assertThat(breaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
    }

    @Test
    @DisplayName("password grant: an unusable 200 is a misconfiguration → unavailable, recorded as a failure")
    void grantUnusable() {
        tokenAnswers(200, "{\"access_token\":\"x\"}");
        assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(misconfigured()).isEqualTo(1);
        assertThat(breaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(1);
    }

    @Test
    @DisplayName("session end: calls logout but no breaker sees it (outcomes, and an open breaker)")
    void sessionEndBypassesBreaker() {
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 500, "{}"));
        for (int i = 0; i < 20; i++) {
            assertThatThrownBy(() -> idp.endSession(token, deadline()))
                    .isInstanceOf(IdentityProviderUnavailableException.class);
        }
        assertThat(breaker.getMetrics().getNumberOfBufferedCalls()).isZero();
        assertThat(breaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);

        breaker.transitionToOpenState();
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 204, ""));
        assertThatCode(() -> idp.endSession(token, deadline())).doesNotThrowAnyException();
        assertThat(server.requests().get(server.requests().size() - 1).body()).isEqualTo("client_id=oms-auth"
                + "&client_secret=" + KeycloakTestSupport.TOKEN_SECRET + "&refresh_token=old-rt");
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 400,
                "{\"error\":\"invalid_grant\"}"));
        assertThatCode(() -> idp.endSession(token, deadline())).as("already ended").doesNotThrowAnyException();
    }

    @Test
    @DisplayName("password grant: an unusable 200 hands its session back (no logout here: sign-in ends it after its answer), a breaker failure")
    void grantUnusableHandsSessionBack() {
        tokenAnswers(200, "{\"access_token\":\"not-a-jwt\",\"refresh_token\":\"orphan-rt\"}");
        assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"), deadline()))
                .isInstanceOfSatisfying(UnusableGrantException.class, e -> {
                    assertThat(e.openSession()).contains(RefreshToken.of("orphan-rt"));
                    assertThat(e.getMessage()).isEqualTo("UNUSABLE_GRANT");
                });
        assertThat(server.requests()).noneMatch(r -> r.path().equals(KeycloakTestSupport.LOGOUT_PATH));
        assertThat(breaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(1);
        assertThat(misconfigured()).isEqualTo(1);
    }

    @Test
    @DisplayName("refresh: an unusable 200 with a refresh token gets that session ended here (outside the breaker)")
    void refreshUnusableSessionEnded() {
        tokenAnswers(200, "{\"access_token\":\"not-a-jwt\",\"refresh_token\":\"orphan-rt\"}");
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 204, ""));
        assertThatThrownBy(() -> idp.refresh(token, deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class)
                .isNotInstanceOf(UnusableGrantException.class);
        assertThat(server.requests()).anySatisfy(r -> {
            assertThat(r.path()).isEqualTo(KeycloakTestSupport.LOGOUT_PATH);
            assertThat(r.body()).endsWith("&refresh_token=orphan-rt");
        });
        assertThat(breaker.getMetrics().getNumberOfBufferedCalls()).as("the refresh only").isEqualTo(1);
    }

    @Test
    @DisplayName("password grant: an open breaker, a half-open one with its trial calls in use, or no time left → GrantNotSent, nothing sent")
    void grantNotSent() {
        tokenAnswers(200, OK);
        breaker.transitionToOpenState();
        assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"), deadline()))
                .isInstanceOf(GrantNotSentException.class);
        breaker.transitionToHalfOpenState();
        for (int i = 0; i < 3; i++) {
            assertThat(breaker.tryAcquirePermission()).isTrue(); // the 3 trial calls, still in flight
        }
        assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"), deadline()))
                .isInstanceOfSatisfying(GrantNotSentException.class,
                        e -> assertThat(e.retryAfter()).as("half-open frees up soon").isEqualTo(Duration.ofSeconds(1)));
        breaker.transitionToClosedState();
        assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"),
                Deadline.after(Clock.systemUTC(), Duration.ofMillis(100)))).isInstanceOf(GrantNotSentException.class);
        assertThat(server.requests()).isEmpty();
    }

    @Test
    @DisplayName("password grant: a failure after sending (500) is not GrantNotSent")
    void grantSentFailure() {
        tokenAnswers(500, "{}");
        assertThatThrownBy(() -> idp.passwordGrant(Handle.parse("owner"), Password.of("x"), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class)
                .isNotInstanceOf(GrantNotSentException.class);
    }

    @Test
    @DisplayName("the shipped breaker config does not record GrantNotSent (nothing was sent)")
    void notSentIgnored() {
        CircuitBreaker shipped = CircuitBreaker.of("t", KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
        for (int i = 0; i < 20; i++) {
            assertThatThrownBy(() -> shipped.executeSupplier(() -> {
                throw new GrantNotSentException("NO_TIME_LEFT", Duration.ofSeconds(5));
            })).isInstanceOf(GrantNotSentException.class);
        }
        assertThat(shipped.getMetrics().getNumberOfBufferedCalls()).isZero();
        assertThat(shipped.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
    }
}
