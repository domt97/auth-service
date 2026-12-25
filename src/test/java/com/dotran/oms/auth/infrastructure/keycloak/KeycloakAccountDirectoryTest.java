package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.out.AccountDirectory.NotVisible;
import com.dotran.oms.auth.application.port.out.AccountDirectory.StaffAccount;
import com.dotran.oms.auth.support.MutableClock;
import com.dotran.oms.auth.support.StubHttpServer;
import com.dotran.oms.core.domain.id.UserId;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("KeycloakAccountDirectory (account read with the held admin token)")
class KeycloakAccountDirectoryTest {

    private static final String ID = "6f1c2d3e-0000-4000-8000-000000000001";
    private static final String USER_PATH = "/admin/realms/oms/users/" + ID;
    private static final String ROLES_PATH = USER_PATH + "/role-mappings/realm/composite";

    private final StubHttpServer server = new StubHttpServer();
    private final KeycloakProperties props = KeycloakTestSupport.props(server);
    private final KeycloakHttp http = new KeycloakHttp(props);
    private final ObjectMapper json = new ObjectMapper();
    private final CircuitBreaker adminBreaker = CircuitBreaker.ofDefaults("keycloak-admin");
    private final AdminTokenHolder holder = new AdminTokenHolder(props, http, new KeycloakErrorMapper(json),
            new TokenResponseParser(json), adminBreaker, new KeycloakCallMetrics(new SimpleMeterRegistry()),
            new MutableClock(Instant.now()));
    private final KeycloakAccountDirectory directory = new KeycloakAccountDirectory(props, http,
            new KeycloakErrorMapper(json), holder, new KeycloakCallMetrics(new SimpleMeterRegistry()), json);
    private final AtomicInteger tokenFetches = new AtomicInteger();

    KeycloakAccountDirectoryTest() throws Exception {
        server.on(KeycloakTestSupport.TOKEN_PATH, (ex, b) -> {
            tokenFetches.incrementAndGet();
            StubHttpServer.respond(ex, 200, "{\"access_token\":\"adm\",\"expires_in\":300}");
        });
    }

    @AfterEach
    void close() {
        http.close();
        server.close();
    }

    private Deadline deadline() {
        return Deadline.after(Clock.systemUTC(), Duration.ofSeconds(3));
    }

    private void user(int status) {
        server.on(USER_PATH, (ex, b) -> StubHttpServer.respond(ex, status, "{\"id\":\"" + ID + "\"}"));
    }

    private void roles(int status, String body) {
        server.on(ROLES_PATH, (ex, b) -> StubHttpServer.respond(ex, status, body));
    }

    @Test
    @DisplayName("no admin token held → unavailable, and no call is made (the token is never fetched here)")
    void noToken() {
        assertThatThrownBy(() -> directory.read(UserId.of(ID), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(server.hits()).isZero();
    }

    @Test
    @DisplayName("a staff member: both reads with the bearer token; platform-admin in the composite roles is reported")
    void staff() {
        holder.tick();
        user(200);
        roles(200, "[{\"name\":\"default-roles-oms\"}]");
        assertThat(directory.read(UserId.of(ID), deadline())).isEqualTo(new StaffAccount(UserId.of(ID), false));
        assertThat(server.requests().get(1).authorization()).isEqualTo("Bearer adm");
        roles(200, "[{\"name\":\"platform-admin\"}]");
        assertThat(directory.read(UserId.of(ID), deadline())).isEqualTo(new StaffAccount(UserId.of(ID), true));
    }

    @Test
    @DisplayName("the username becomes the handle; none, not text or not a valid handle → null (never an error)")
    void handle() {
        holder.tick();
        roles(200, "[]");
        for (String[] c : new String[][]{{"\"username\":\"owner.one\"", "owner.one"}, {"\"username\":\"Owner\"", "owner"},
                {"\"username\":\"123456\"", "123456"},
                {"\"username\":7", null}, {"\"username\":\"bad name\"", null}, {"\"x\":1", null}}) {
            server.on(USER_PATH, (ex, b) -> StubHttpServer.respond(ex, 200, "{\"id\":\"" + ID + "\"," + c[0] + "}"));
            StaffAccount account = (StaffAccount) directory.read(UserId.of(ID), deadline());
            assertThat(account.handle() == null ? null : account.handle().value()).as(c[0]).isEqualTo(c[1]);
        }
    }

    @Test
    @DisplayName("403 or 404 → not visible (outside staff)")
    void notVisible() {
        holder.tick();
        user(403);
        assertThat(directory.read(UserId.of(ID), deadline())).isEqualTo(new NotVisible(UserId.of(ID)));
        user(404);
        assertThat(directory.read(UserId.of(ID), deadline())).isEqualTo(new NotVisible(UserId.of(ID)));
    }

    @Test
    @DisplayName("an admin 401 → unavailable; the held token is kept and only an early fetch is asked for")
    void adminTokenRefused() {
        holder.tick();
        user(401);
        assertThatThrownBy(() -> directory.read(UserId.of(ID), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(holder.current()).contains("adm");
        assertThat(tokenFetches.get()).isEqualTo(1);
        holder.tick();
        assertThat(tokenFetches.get()).isEqualTo(2);
    }

    @Test
    @DisplayName("500, an unreadable role list, an id that is not a Keycloak id → unavailable; no breaker is fed")
    void failures() {
        holder.tick();
        long adminCalls = adminBreaker.getMetrics().getNumberOfBufferedCalls();
        user(500);
        assertThatThrownBy(() -> directory.read(UserId.of(ID), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        user(200);
        roles(200, "{}");
        assertThatThrownBy(() -> directory.read(UserId.of(ID), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        int hits = server.hits();
        assertThatThrownBy(() -> directory.read(UserId.of("../users"), deadline()))
                .isInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(server.hits()).isEqualTo(hits);
        assertThat(adminBreaker.getMetrics().getNumberOfBufferedCalls()).isEqualTo(adminCalls);
    }
}
