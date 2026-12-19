package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.support.Jwts;
import com.dotran.oms.auth.support.StubHttpServer;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The real adapters against a stub Keycloak: what follows a correct password (the account read failing with an admin
 * 401, a 500 or a timeout, then the session end failing) never changes the state step 2 reads: both breakers, the held
 * admin token. Twenty rounds, more than the breakers' window minimum.
 */
@DisplayName("Sign-in isolation: account read and session end never change what step 2 answers")
class SignInIsolationTest {

    private static final String USER = "6f1c2d3e-0000-4000-8000-000000000001";
    private static final String GRANT = "{\"access_token\":\"" + Jwts.withPayload("{\"sub\":\"" + USER + "\"}")
            + "\",\"expires_in\":300,\"refresh_token\":\"rt\",\"refresh_expires_in\":2100}";

    private final StubHttpServer server = new StubHttpServer();
    private final KeycloakProperties props = KeycloakTestSupport.props(server);
    private final KeycloakHttp http = new KeycloakHttp(props);
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final KeycloakCallMetrics metrics = new KeycloakCallMetrics(registry);
    private final ObjectMapper json = new ObjectMapper();
    private final CircuitBreaker tokenBreaker = CircuitBreaker.of("keycloak-token",
            KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
    private final CircuitBreaker adminBreaker = CircuitBreaker.of("keycloak-admin",
            KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
    private final AdminTokenHolder holder = new AdminTokenHolder(props, http, new KeycloakErrorMapper(json),
            new TokenResponseParser(json), adminBreaker, metrics, Clock.systemUTC());
    private final KeycloakIdentityProvider idp = new KeycloakIdentityProvider(props, http, new KeycloakErrorMapper(json),
            new TokenResponseParser(json), tokenBreaker, Duration.ofSeconds(10), metrics);
    private final KeycloakAccountDirectory accounts = new KeycloakAccountDirectory(props, http,
            new KeycloakErrorMapper(json), holder, metrics, json);
    private final KeycloakSignInAvailability availability = new KeycloakSignInAvailability(tokenBreaker, adminBreaker,
            holder, Duration.ofSeconds(10), Clock.systemUTC());

    SignInIsolationTest() throws Exception {
    }

    @AfterEach
    void close() {
        http.close();
        server.close();
    }

    @Test
    @DisplayName("20 x (grant ok; admin 401, 500 or a stall; logout 500): breakers, held token and step 2 unchanged")
    void unchanged() {
        server.on(KeycloakTestSupport.TOKEN_PATH, (ex, body) -> StubHttpServer.respond(ex, 200,
                body.contains("client_credentials") ? "{\"access_token\":\"adm-1\",\"expires_in\":300}" : GRANT));
        holder.tick();
        assertThat(holder.current()).contains("adm-1");
        long adminCalls = adminBreaker.getMetrics().getNumberOfBufferedCalls();

        AtomicInteger round = new AtomicInteger();
        server.on("/admin/realms/oms/users/" + USER, (ex, b) -> {
            switch (round.get() % 3) {
                case 0 -> StubHttpServer.respond(ex, 401, "{}");
                case 1 -> StubHttpServer.respond(ex, 500, "{}");
                default -> {
                    try {
                        Thread.sleep(1500); // past the read's deadline
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    StubHttpServer.respond(ex, 200, "{}");
                }
            }
        });
        server.on(KeycloakTestSupport.LOGOUT_PATH, (ex, b) -> StubHttpServer.respond(ex, 500, "{}"));

        for (int i = 0; i < 20; i++) {
            round.set(i);
            TokenGrant grant = idp.passwordGrant(Handle.parse("owner"), Password.of("pw"),
                    Deadline.after(Clock.systemUTC(), Duration.ofSeconds(4)));
            assertThatThrownBy(() -> accounts.read(grant.userId(), Deadline.after(Clock.systemUTC(),
                    Duration.ofMillis(600)))).isInstanceOf(IdentityProviderUnavailableException.class);
            assertThatThrownBy(() -> idp.endSession(grant.refreshToken(), Deadline.after(Clock.systemUTC(),
                    Duration.ofSeconds(1)))).isInstanceOf(IdentityProviderUnavailableException.class);
        }

        assertThat(tokenBreaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
        assertThat(tokenBreaker.getMetrics().getNumberOfFailedCalls()).as("only the 20 grants, all ok").isZero();
        assertThat(tokenBreaker.getMetrics().getNumberOfBufferedCalls()).isEqualTo(20);
        assertThat(adminBreaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
        assertThat(adminBreaker.getMetrics().getNumberOfBufferedCalls()).isEqualTo(adminCalls);
        assertThat(holder.current()).as("an admin 401 never drops the held token").contains("adm-1");
        assertThat(availability.unavailableFor()).isEmpty();
    }
}
