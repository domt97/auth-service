package com.dotran.oms.auth.infrastructure.keycloak;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.AccountNotVisibleException;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.exception.HandleTakenException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.NewPassword;
import com.dotran.oms.auth.support.MutableClock;
import com.dotran.oms.auth.support.StubHttpServer;
import com.dotran.oms.core.domain.id.UserId;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("KeycloakAccountAdmin (admin writes, their breakers recorded by hand)")
class KeycloakAccountAdminTest {

    private static final String ID = "6f1c2d3e-0000-4000-8000-000000000001";
    private static final String USERS = "/admin/realms/oms/users";
    private static final String LOGOUT = USERS + "/" + ID + "/logout";
    private static final String PW = "a-new-PASSWORD-4711";

    private final StubHttpServer server = new StubHttpServer();
    private final KeycloakProperties props = KeycloakTestSupport.props(server);
    private final KeycloakHttp http = new KeycloakHttp(props);
    private final ObjectMapper json = new ObjectMapper();
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final AdminTokenHolder holder = new AdminTokenHolder(props, http, new KeycloakErrorMapper(json),
            new TokenResponseParser(json), CircuitBreaker.ofDefaults("keycloak-admin"),
            new KeycloakCallMetrics(registry), new MutableClock(Instant.now()));
    private final CircuitBreaker signUpBreaker =
            CircuitBreaker.of("keycloak-sign-up", KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
    private final CircuitBreaker accountBreaker =
            CircuitBreaker.of("keycloak-account", KeycloakConfig.breakerConfig(Duration.ofSeconds(10)));
    private final KeycloakAccountAdmin admin = new KeycloakAccountAdmin(props, http, new KeycloakErrorMapper(json),
            holder, signUpBreaker, accountBreaker, Duration.ofSeconds(10), new KeycloakCallMetrics(registry), json);
    private int tokenFetches;

    KeycloakAccountAdminTest() throws Exception {
        server.on(KeycloakTestSupport.TOKEN_PATH, (ex, b) -> {
            tokenFetches++;
            StubHttpServer.respond(ex, 200, "{\"access_token\":\"adm\",\"expires_in\":300}");
        });
    }

    @AfterEach
    void close() {
        http.close();
        server.close();
    }

    private static Deadline deadline() {
        return Deadline.after(Clock.systemUTC(), Duration.ofSeconds(3));
    }

    private void created(String location) {
        server.on(USERS, (ex, b) -> {
            if (location != null) {
                ex.getResponseHeaders().set("Location", location);
            }
            StubHttpServer.respond(ex, 201, "");
        });
    }

    private void createAnswers(int status, String body) {
        server.on(USERS, (ex, b) -> StubHttpServer.respond(ex, status, body));
    }

    private UserId create() {
        return admin.create(Handle.parse("new.owner"), NewPassword.of(PW, Handle.parse("new.owner")), deadline());
    }

    private StubHttpServer.Recorded last(String path) {
        List<StubHttpServer.Recorded> hits = server.requests().stream().filter(r -> r.path().equals(path)).toList();
        return hits.get(hits.size() - 1);
    }

    @Test
    @DisplayName("create: the fixed body (username, enabled, /staff, one non-temporary password, nothing else), the bearer, the id from Location")
    void createOk() throws Exception {
        holder.tick();
        created(server.uri() + USERS + "/" + ID);
        assertThat(create()).isEqualTo(UserId.of(ID));
        StubHttpServer.Recorded request = last(USERS);
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.authorization()).isEqualTo("Bearer adm");
        assertThat(request.contentType()).isEqualTo("application/json");
        JsonNode body = json.readTree(request.body());
        assertThat(body.fieldNames()).toIterable().containsExactlyInAnyOrder("username", "enabled", "groups",
                "credentials");
        assertThat(body.get("username").asText()).isEqualTo("new.owner");
        assertThat(body.get("enabled").asBoolean()).isTrue();
        assertThat(body.get("groups").toString()).isEqualTo("[\"/staff\"]");
        assertThat(body.get("credentials").size()).isEqualTo(1);
        JsonNode credential = body.get("credentials").get(0);
        assertThat(credential.fieldNames()).toIterable().containsExactlyInAnyOrder("type", "value", "temporary");
        assertThat(credential.get("type").asText()).isEqualTo("password");
        assertThat(credential.get("value").asText()).isEqualTo(PW);
        assertThat(credential.get("temporary").asBoolean()).isFalse();
        assertThat(signUpBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(1);
        assertThat(accountBreaker.getMetrics().getNumberOfBufferedCalls()).as("the other breaker").isZero();
    }

    @Test
    @DisplayName("create: a 201 without a usable Location (none, another realm, not a lower-case UUID, more path) → sent and applied, so 'unknown' (never 'refused'), one breaker failure each, misconfigured counted")
    void createBadLocation() {
        holder.tick();
        String[] bad = {null, server.uri() + "/admin/realms/other/users/" + ID,
                server.uri() + USERS + "/" + ID.toUpperCase(), server.uri() + USERS + "/" + ID + "/x",
                server.uri() + "/x/" + USERS + "/" + ID, "::bad"};
        for (String location : bad) {
            created(location);
            assertThatThrownBy(this::create).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        }
        assertThat(signUpBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(bad.length);
        assertThat(signUpBreaker.getMetrics().getNumberOfSuccessfulCalls()).isZero();
        assertThat(registry.get("auth.keycloak.misconfigured").counter().count()).isEqualTo(bad.length);
    }

    @Test
    @DisplayName("create: Location behind a proxy path (Keycloak's own hostname settings) → only the realm/users tail is matched")
    void createLocationBehindProxy() {
        holder.tick();
        created("https://sso.example.test/auth" + USERS + "/" + ID);
        assertThat(create()).isEqualTo(UserId.of(ID));
    }

    @Test
    @DisplayName("create: 409 → taken; policy 400 → PasswordPolicyException; both breaker successes")
    void createAnswersAboutTheUser() {
        holder.tick();
        createAnswers(409, "{\"errorMessage\":\"User exists with same username\"}");
        assertThatThrownBy(this::create).isInstanceOf(HandleTakenException.class);
        createAnswers(400, "{\"error\":\"invalidPasswordHistoryMessage\",\"error_description\":\"x\"}");
        assertThatThrownBy(this::create).isInstanceOf(PasswordPolicyException.class);
        assertThat(signUpBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(2);
        assertThat(signUpBreaker.getMetrics().getNumberOfFailedCalls()).isZero();
    }

    @Test
    @DisplayName("create: 403 or 404 (the body is fixed: only a broken staff permission causes them) → refused, a breaker failure, misconfigured; never 'taken'")
    void createForbiddenIsMisconfigured() {
        holder.tick();
        createAnswers(403, "{}");
        assertThatThrownBy(this::create).isInstanceOf(AdminWriteRefusedException.class);
        createAnswers(404, "{}");
        assertThatThrownBy(this::create).isInstanceOf(AdminWriteRefusedException.class);
        assertThat(signUpBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(2);
        assertThat(registry.get("auth.keycloak.misconfigured").counter().count()).isEqualTo(2);
    }

    @Test
    @DisplayName("create: 5xx and 429 → unavailable (sent, outcome unknown), breaker failures; another 400 → refused, a breaker failure")
    void createFailures() {
        holder.tick();
        createAnswers(503, "{}");
        assertThatThrownBy(this::create).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        createAnswers(429, "{}");
        assertThatThrownBy(this::create).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        createAnswers(400, "{\"error\":\"error-user-attribute-required\"}");
        assertThatThrownBy(this::create).isInstanceOf(AdminWriteRefusedException.class);
        assertThat(signUpBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(3);
        assertThat(registry.get("auth.keycloak.misconfigured").counter().count()).isEqualTo(1);
    }

    @Test
    @DisplayName("admin 401 → refused, an early token fetch requested, not recorded by the breaker")
    void adminTokenRefused() {
        holder.tick();
        createAnswers(401, "{}");
        assertThatThrownBy(this::create).isInstanceOf(AdminWriteRefusedException.class);
        assertThat(signUpBreaker.getMetrics().getNumberOfBufferedCalls()).isZero();
        int before = tokenFetches;
        holder.tick();
        assertThat(tokenFetches).as("the early fetch on the next tick").isEqualTo(before + 1);
    }

    @Test
    @DisplayName("not sent: no admin token held, no time left, the breaker open → GrantNotSent, no request, nothing recorded")
    void notSent() {
        assertThatThrownBy(this::create).isInstanceOf(GrantNotSentException.class);
        holder.tick();
        assertThatThrownBy(() -> admin.create(Handle.parse("new.owner"),
                NewPassword.of(PW, Handle.parse("new.owner")), Deadline.after(Clock.systemUTC(), Duration.ofMillis(50))))
                .isInstanceOf(GrantNotSentException.class);
        signUpBreaker.transitionToOpenState();
        assertThatThrownBy(this::create).isInstanceOfSatisfying(GrantNotSentException.class,
                e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(10)));
        assertThat(server.requests()).noneMatch(r -> r.path().equals(USERS));
        assertThat(signUpBreaker.getMetrics().getNumberOfBufferedCalls()).isZero();
    }

    @Test
    @DisplayName("time runs out after the breaker's permission was taken → GrantNotSent and the permission given back (half-open keeps its 3 trial calls)")
    void permissionReleasedWhenNotSent() throws Exception {
        holder.tick();
        KeycloakHttp late = spy(http);
        doReturn(true).when(late).hasTimeFor(any());
        doThrow(new KeycloakCallException(KeycloakCallException.Reason.NO_TIME_LEFT)).when(late)
                .postJson(any(), any(), any(), any());
        KeycloakAccountAdmin lateAdmin = new KeycloakAccountAdmin(props, late, new KeycloakErrorMapper(json), holder,
                signUpBreaker, accountBreaker, Duration.ofSeconds(10), new KeycloakCallMetrics(registry), json);
        signUpBreaker.transitionToOpenState();
        signUpBreaker.transitionToHalfOpenState();
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> lateAdmin.create(Handle.parse("new.owner"),
                    NewPassword.of(PW, Handle.parse("new.owner")), deadline())).isInstanceOf(GrantNotSentException.class);
        }
        assertThat(signUpBreaker.getMetrics().getNumberOfBufferedCalls()).isZero();
        for (int i = 0; i < 3; i++) {
            assertThat(signUpBreaker.tryAcquirePermission()).as("trial permit " + i).isTrue();
        }
    }

    @Test
    @DisplayName("sign out everywhere: 403 → not visible (a success); admin 401 → refused, early fetch, not recorded; 409 or another 400 → refused, a failure, misconfigured")
    void signOutEverywhereOtherAnswers() {
        holder.tick();
        server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, 403, "{}"));
        assertThatThrownBy(() -> admin.signOutEverywhere(UserId.of(ID), deadline()))
                .isInstanceOf(AccountNotVisibleException.class);
        assertThat(accountBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(1);
        server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, 401, "{}"));
        int before = tokenFetches;
        assertThatThrownBy(() -> admin.signOutEverywhere(UserId.of(ID), deadline()))
                .isInstanceOf(AdminWriteRefusedException.class);
        assertThat(accountBreaker.getMetrics().getNumberOfBufferedCalls()).isEqualTo(1);
        holder.tick();
        assertThat(tokenFetches).isEqualTo(before + 1);
        for (String answer : new String[]{"409|{}", "400|{\"error\":\"invalidPasswordMinLengthMessage\"}",
                "400|{\"error\":\"unknown\"}"}) {
            String[] parts = answer.split("\\|", 2);
            server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, Integer.parseInt(parts[0]), parts[1]));
            assertThatThrownBy(() -> admin.signOutEverywhere(UserId.of(ID), deadline()))
                    .isInstanceOf(AdminWriteRefusedException.class);
        }
        assertThat(accountBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(3);
        assertThat(accountBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(1);
        assertThat(registry.get("auth.keycloak.misconfigured").counter().count()).isEqualTo(3);
    }

    @Test
    @DisplayName("sign out everywhere: POST users/{id}/logout with the bearer; 204 → ok; 403/404 → not visible (a breaker success); 5xx → unavailable on keycloak-account only")
    void signOutEverywhere() {
        holder.tick();
        server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, 204, ""));
        admin.signOutEverywhere(UserId.of(ID), deadline());
        StubHttpServer.Recorded request = last(LOGOUT);
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.authorization()).isEqualTo("Bearer adm");
        server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, 404, "{}"));
        assertThatThrownBy(() -> admin.signOutEverywhere(UserId.of(ID), deadline()))
                .isInstanceOf(AccountNotVisibleException.class);
        server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, 502, "{}"));
        assertThatThrownBy(() -> admin.signOutEverywhere(UserId.of(ID), deadline()))
                .isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        assertThat(accountBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(2);
        assertThat(accountBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(1);
        assertThat(signUpBreaker.getMetrics().getNumberOfBufferedCalls()).isZero();
    }

    private static final String RESET = USERS + "/" + ID + "/reset-password";

    private void resetAnswers(int status, String body) {
        server.on(RESET, (ex, b) -> StubHttpServer.respond(ex, status, body));
    }

    private void reset() {
        admin.resetPassword(UserId.of(ID), NewPassword.of(PW, Handle.parse("new.owner")), deadline());
    }

    @Test
    @DisplayName("reset: PUT users/{id}/reset-password with the bearer and exactly {type, value, temporary:false}; 204 → done, a success on keycloak-account")
    void resetOk() throws Exception {
        holder.tick();
        resetAnswers(204, "");
        reset();
        StubHttpServer.Recorded request = last(RESET);
        assertThat(request.method()).isEqualTo("PUT");
        assertThat(request.authorization()).isEqualTo("Bearer adm");
        JsonNode body = json.readTree(request.body());
        assertThat(body.fieldNames()).toIterable().containsExactlyInAnyOrder("type", "value", "temporary");
        assertThat(body.get("type").asText()).isEqualTo("password");
        assertThat(body.get("value").asText()).isEqualTo(PW);
        assertThat(body.get("temporary").asBoolean()).isFalse();
        assertThat(accountBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(1);
        assertThat(signUpBreaker.getMetrics().getNumberOfBufferedCalls()).isZero();
    }

    @Test
    @DisplayName("reset: a policy or history 400 → PasswordPolicyException; 403/404 → not visible; both breaker successes")
    void resetAboutTheUser() {
        holder.tick();
        resetAnswers(400, "{\"error\":\"invalidPasswordHistoryMessage\",\"error_description\":\"x\"}");
        assertThatThrownBy(this::reset).isInstanceOf(PasswordPolicyException.class);
        resetAnswers(403, "{}");
        assertThatThrownBy(this::reset).isInstanceOf(AccountNotVisibleException.class);
        resetAnswers(404, "{}");
        assertThatThrownBy(this::reset).isInstanceOf(AccountNotVisibleException.class);
        assertThat(accountBreaker.getMetrics().getNumberOfSuccessfulCalls()).isEqualTo(3);
        assertThat(accountBreaker.getMetrics().getNumberOfFailedCalls()).isZero();
    }

    @Test
    @DisplayName("reset (CLAUDE.md *Change password* step 7): 5xx/429 → unknown (IdentityProviderUnavailable); 409, another 400 → refused (misconfigured); admin 401 → refused, early fetch, not recorded; not sent → GrantNotSent")
    void resetOtherAnswers() {
        holder.tick();
        resetAnswers(502, "{}");
        assertThatThrownBy(this::reset).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        resetAnswers(429, "{}");
        assertThatThrownBy(this::reset).isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        resetAnswers(409, "{}");
        assertThatThrownBy(this::reset).isInstanceOf(AdminWriteRefusedException.class);
        resetAnswers(400, "{\"error\":\"unknown\"}");
        assertThatThrownBy(this::reset).isInstanceOf(AdminWriteRefusedException.class);
        assertThat(accountBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(4);
        resetAnswers(401, "{}");
        int before = tokenFetches;
        assertThatThrownBy(this::reset).isInstanceOf(AdminWriteRefusedException.class);
        assertThat(accountBreaker.getMetrics().getNumberOfBufferedCalls()).isEqualTo(4);
        holder.tick();
        assertThat(tokenFetches).isEqualTo(before + 1);
        accountBreaker.transitionToOpenState();
        assertThatThrownBy(this::reset).isInstanceOf(GrantNotSentException.class);
        assertThatThrownBy(() -> admin.resetPassword(UserId.of("../x"), NewPassword.of(PW, Handle.parse("new.owner")),
                deadline())).isInstanceOf(AccountNotVisibleException.class);
    }

    @Test
    @DisplayName("startup: a sign-up or sign-out-everywhere budget below minimum-left, a password budget below 3 × minimum-left + 7 s, or minimum-left above (7 s − 2 s) / 3 stops the startup")
    void budgetsChecked() {
        Duration min = Duration.ofMillis(200);
        KeycloakConfig.requireAccountBudgets(budgets(Duration.ofSeconds(6), Duration.ofSeconds(4)), min);
        assertThatThrownBy(() -> KeycloakConfig.requireAccountBudgets(budgets(Duration.ofMillis(199),
                Duration.ofSeconds(4)), min)).hasMessageContaining("app.auth.budget.sign-up");
        assertThatThrownBy(() -> KeycloakConfig.requireAccountBudgets(budgets(Duration.ofSeconds(6),
                Duration.ofMillis(199)), min)).hasMessageContaining("app.auth.budget.sign-out-everywhere");
        com.dotran.oms.auth.application.AuthBudgets shortPassword = new com.dotran.oms.auth.application.AuthBudgets(
                Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5), Duration.ofSeconds(6),
                Duration.ofSeconds(4), Duration.ofMillis(7399));
        assertThatThrownBy(() -> KeycloakConfig.requireAccountBudgets(shortPassword, min))
                .hasMessageContaining("app.auth.budget.password");
        // 3 × minimum-left + 7 s: the read (two GETs) and the grant, then BEFORE_RESET
        KeycloakConfig.requireAccountBudgets(new com.dotran.oms.auth.application.AuthBudgets(Duration.ofSeconds(4),
                Duration.ofSeconds(3), Duration.ofSeconds(5), Duration.ofSeconds(6), Duration.ofSeconds(4),
                Duration.ofMillis(7600)), min);
        assertThatThrownBy(() -> KeycloakConfig.requireAccountBudgets(new com.dotran.oms.auth.application.AuthBudgets(
                Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5), Duration.ofSeconds(6),
                Duration.ofSeconds(4), Duration.ofMillis(7599)), min)).hasMessageContaining("app.auth.budget.password");
        // BEFORE_RESET (7 s) must hold 3 × minimum-left + 2 s
        assertThatThrownBy(() -> KeycloakConfig.requireAccountBudgets(new com.dotran.oms.auth.application.AuthBudgets(
                Duration.ofSeconds(4), Duration.ofSeconds(3), Duration.ofSeconds(5), Duration.ofSeconds(6),
                Duration.ofSeconds(4), Duration.ofSeconds(60)), Duration.ofMillis(1700)))
                .hasMessageContaining("app.keycloak.minimum-left");
    }

    @Test
    @DisplayName("reset: a timeout, an I/O error or an answer over the cap after sending → unknown (IdentityProviderUnavailable, never GrantNotSent), a breaker failure")
    void resetUnknownAfterSending() throws Exception {
        holder.tick();
        for (KeycloakCallException.Reason reason : new KeycloakCallException.Reason[]{
                KeycloakCallException.Reason.TIMEOUT, KeycloakCallException.Reason.IO,
                KeycloakCallException.Reason.TOO_LARGE, KeycloakCallException.Reason.BUDGET_SPENT}) {
            KeycloakHttp failing = spy(http);
            doReturn(true).when(failing).hasTimeFor(any());
            doThrow(new KeycloakCallException(reason)).when(failing).putJson(any(), any(), any(), any());
            KeycloakAccountAdmin failingAdmin = new KeycloakAccountAdmin(props, failing, new KeycloakErrorMapper(json),
                    holder, signUpBreaker, accountBreaker, Duration.ofSeconds(10), new KeycloakCallMetrics(registry),
                    json);
            assertThatThrownBy(() -> failingAdmin.resetPassword(UserId.of(ID),
                    NewPassword.of(PW, Handle.parse("new.owner")), deadline())).as(reason.name())
                    .isExactlyInstanceOf(IdentityProviderUnavailableException.class);
        }
        assertThat(accountBreaker.getMetrics().getNumberOfFailedCalls()).isEqualTo(4);
    }

    private static com.dotran.oms.auth.application.AuthBudgets budgets(Duration signUp, Duration everywhere) {
        return new com.dotran.oms.auth.application.AuthBudgets(Duration.ofSeconds(4), Duration.ofSeconds(3),
                Duration.ofSeconds(5), signUp, everywhere, Duration.ofSeconds(12));
    }

    @Test
    @DisplayName("sign out everywhere: an id that is not a lower-case UUID never reaches a URL")
    void signOutEverywhereBadId() {
        holder.tick();
        assertThatThrownBy(() -> admin.signOutEverywhere(UserId.of("../../clients"), deadline()))
                .isInstanceOf(AccountNotVisibleException.class);
        assertThat(server.requests()).noneMatch(r -> r.path().startsWith(USERS));
    }

    @Test
    @DisplayName("isolation: sign-ups failing open keycloak-sign-up; sign out everywhere still runs on keycloak-account")
    void isolation() {
        holder.tick();
        createAnswers(500, "{}");
        for (int i = 0; i < 10; i++) {
            assertThatThrownBy(this::create).isInstanceOf(IdentityProviderUnavailableException.class);
        }
        assertThat(signUpBreaker.getState()).isEqualTo(CircuitBreaker.State.OPEN);
        server.on(LOGOUT, (ex, b) -> StubHttpServer.respond(ex, 204, ""));
        admin.signOutEverywhere(UserId.of(ID), deadline());
        assertThat(accountBreaker.getState()).isEqualTo(CircuitBreaker.State.CLOSED);
    }
}
