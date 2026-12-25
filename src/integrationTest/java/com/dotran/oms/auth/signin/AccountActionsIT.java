package com.dotran.oms.auth.signin;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;

import static com.dotran.oms.auth.signin.SignInContainers.HTTP;
import static com.dotran.oms.auth.signin.SignInContainers.JSON;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sign-up and sign out everywhere through the service against a real Keycloak 26.8.2 (the realm of the development
 * repo): a new user lands in {@code staff} and can sign in; a taken handle, the platform admin's handle and the loser
 * of two simultaneous sign-ups get 409; the realm's password policy answers the 400 shape the adapter reads, and
 * leaves no user, as does a password on the common-password list (also on change password); sign out everywhere ends every session; a platform admin's is a 204 that changes nothing. Change
 * password: the old password and every old session stop working, the history answers 422, a wrong current password
 * 422 until the counter answers 429, a platform admin's id 401. A handle without a letter: no new one, older ones work.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "management.server.port=0")
@DisplayName("Sign-up, sign out everywhere and change password against a real Keycloak")
class AccountActionsIT {

    private static final String PW = "it-sign-up-password-1";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        SignInContainers.properties(registry);
    }

    @LocalServerPort
    int port;
    private String gateway;

    @BeforeEach
    void ready() throws Exception {
        gateway = SignInContainers.gatewayToken();
        SignInContainers.awaitReady(port, gateway);
    }

    private static String handle() {
        return "it.su." + UUID.randomUUID().toString().substring(0, 8);
    }

    private HttpResponse<String> post(String path, String json, boolean withIp) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Authorization", "Bearer " + gateway).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json));
        if (withIp) {
            b.header("X-Oms-Client-Ip", "198.51.100.200");
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> signUp(String handle, String password) throws Exception {
        return post("/internal/v1/auth/users", "{\"username\":\"" + handle + "\",\"password\":\"" + password + "\"}",
                true);
    }

    private HttpResponse<String> signIn(String handle, String password) throws Exception {
        return post("/internal/v1/auth/sign-ins", "{\"username\":\"" + handle + "\",\"password\":\"" + password
                + "\"}", true);
    }

    private HttpResponse<String> signOutEverywhere(String userId) throws Exception {
        return post("/internal/v1/auth/users/" + userId + "/sessions/sign-out", "{}", false);
    }

    private HttpResponse<String> changePassword(String userId, String current, String next) throws Exception {
        return post("/internal/v1/auth/users/" + userId + "/password", "{\"currentPassword\":\"" + current
                + "\",\"newPassword\":\"" + next + "\"}", true);
    }

    private HttpResponse<String> refresh(String refreshToken) throws Exception {
        return post("/internal/v1/auth/refreshes", "{\"refreshToken\":\"" + refreshToken + "\"}", false);
    }

    @Test
    @DisplayName("sign-up: 201 with the Keycloak id; the user is enabled, in /staff only, and signs in")
    void signUpThenSignIn() throws Exception {
        String handle = handle();
        HttpResponse<String> created = signUp(handle.toUpperCase(), PW);
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        String id = JSON.readTree(created.body()).get("userId").asText();
        assertThat(id).isEqualTo(SignInContainers.id(handle));
        JsonNode groups = JSON.readTree(SignInContainers.admin("GET", "/users/" + id + "/groups", null).body());
        assertThat(groups.size()).isEqualTo(1);
        assertThat(groups.get(0).get("path").asText()).isEqualTo("/staff");
        assertThat(JSON.readTree(SignInContainers.admin("GET", "/users/" + id, null).body()).get("enabled")
                .asBoolean()).isTrue();
        HttpResponse<String> signedIn = signIn(handle, PW);
        assertThat(signedIn.statusCode()).as(signedIn.body()).isEqualTo(200);
        assertThat(JSON.readTree(signedIn.body()).get("userId").asText()).isEqualTo(id);
    }

    @Test
    @DisplayName("a taken handle, and the platform admin's handle (pinned: never 403), → 409 HANDLE_TAKEN")
    void taken() throws Exception {
        String handle = handle();
        assertThat(signUp(handle, PW).statusCode()).isEqualTo(201);
        HttpResponse<String> again = signUp(handle, PW + "x");
        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(JSON.readTree(again.body()).get("code").asText()).isEqualTo("HANDLE_TAKEN");
        String adminHandle = JSON.readTree(SignInContainers.admin("GET", "/users/" + SignInContainers.ADMIN_ID, null)
                .body()).get("username").asText();
        assertThat(signUp(adminHandle, PW).statusCode()).isEqualTo(409);
    }

    /** Digits only and new in every run: the Keycloak container is shared. */
    private static String digits() {
        return String.valueOf(java.util.concurrent.ThreadLocalRandom.current().nextLong(1_000_000_000_000L,
                9_999_999_999_999L));
    }

    @Test
    @DisplayName("sign-up without a letter → 400 VALIDATION and no user (BR-USR-08)")
    void noLetterOnSignUp() throws Exception {
        String handle = digits();
        HttpResponse<String> refused = signUp(handle, PW);
        assertThat(refused.statusCode()).as(refused.body()).isEqualTo(400);
        assertThat(JSON.readTree(refused.body()).get("code").asText()).isEqualTo("VALIDATION");
        assertThat(JSON.readTree(SignInContainers.admin("GET", "/users?exact=true&username=" + handle, null).body())
                .size()).as("no user").isZero();
    }

    @Test
    @DisplayName("an account from before the rule, digits only, signs in and changes its password (BR-USR-08)")
    void noLetterFromBefore() throws Exception {
        String handle = digits();
        String id = SignInContainers.user(handle, true, true, null);
        assertThat(signIn(handle, SignInContainers.PASSWORD).statusCode()).isEqualTo(200);
        HttpResponse<String> changed = changePassword(id, SignInContainers.PASSWORD, PW);
        assertThat(changed.statusCode()).as(changed.body()).isEqualTo(200);
        assertThat(JSON.readTree(changed.body()).get("outcome").asText()).isEqualTo("CHANGED");
        assertThat(signIn(handle, PW).statusCode()).isEqualTo(200);
        assertThat(signIn(handle, SignInContainers.PASSWORD).statusCode()).isEqualTo(401);
    }

    @Test
    @DisplayName("two sign-ups of one handle at once: one 201, one 409, one user")
    void concurrent() throws Exception {
        String handle = handle();
        CountDownLatch start = new CountDownLatch(1);
        List<CompletableFuture<Integer>> calls = List.of(1, 2).stream().map(n -> CompletableFuture.supplyAsync(() -> {
            try {
                start.await();
                return signUp(handle, PW + n).statusCode();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        })).toList();
        start.countDown();
        assertThat(calls.stream().map(CompletableFuture::join).toList()).containsExactlyInAnyOrder(201, 409);
        assertThat(SignInContainers.id(handle)).isNotBlank();
    }

    @Test
    @DisplayName("the realm's policy: the handle in another case and a short password → 422 here; Keycloak's own 400 is the shape the adapter reads, and leaves no user")
    void policy() throws Exception {
        String handle = handle() + "xyz";
        HttpResponse<String> sameAsHandle = signUp(handle, handle.toUpperCase());
        assertThat(sameAsHandle.statusCode()).isEqualTo(422);
        assertThat(JSON.readTree(sameAsHandle.body()).get("code").asText()).isEqualTo("PASSWORD_POLICY");
        assertThat(signUp(handle, "short-pw").statusCode()).isEqualTo(422);
        // the service refuses these first; pin what Keycloak itself answers to oms-auth-admin for the same passwords
        String adminToken = adminClientToken();
        for (String password : List.of("short-pw", handle.toUpperCase())) {
            HttpResponse<String> direct = HTTP.send(HttpRequest.newBuilder(URI.create(SignInContainers.keycloak()
                            + "/admin/realms/oms/users")).header("Authorization", "Bearer " + adminToken)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + handle + "\",\"enabled\":true,"
                            + "\"groups\":[\"/staff\"],\"credentials\":[{\"type\":\"password\",\"value\":\""
                            + password + "\",\"temporary\":false}]}")).build(), HttpResponse.BodyHandlers.ofString());
            assertThat(direct.statusCode()).as(direct.body()).isEqualTo(400);
            assertThat(JSON.readTree(direct.body()).get("error").asText()).startsWith("invalidPassword");
        }
        assertThat(JSON.readTree(SignInContainers.admin("GET", "/users?exact=true&username=" + handle, null).body())
                .size()).as("no user left behind").isZero();
    }

    /** On development's common-password list (BR-USR-09); long enough and unlike any handle, so only the list refuses it. */
    private static final String LISTED = "password1234";

    @Test
    @DisplayName("sign-up with a listed password → 422 PASSWORD_POLICY and no user; Keycloak's own answer is the 400 invalidPasswordBlacklistedMessage (pinned)")
    void listedPasswordOnSignUp() throws Exception {
        String handle = handle();
        HttpResponse<String> refused = signUp(handle, LISTED);
        assertThat(refused.statusCode()).as(refused.body()).isEqualTo(422);
        assertThat(JSON.readTree(refused.body()).get("code").asText()).isEqualTo("PASSWORD_POLICY");
        assertThat(refused.body()).doesNotContain(LISTED);
        HttpResponse<String> direct = HTTP.send(HttpRequest.newBuilder(URI.create(SignInContainers.keycloak()
                        + "/admin/realms/oms/users")).header("Authorization", "Bearer " + adminClientToken())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + handle + "\",\"enabled\":true,"
                        + "\"groups\":[\"/staff\"],\"credentials\":[{\"type\":\"password\",\"value\":\""
                        + LISTED.toUpperCase() + "\",\"temporary\":false}]}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(direct.statusCode()).as(direct.body()).isEqualTo(400);
        assertThat(JSON.readTree(direct.body()).get("error").asText()).isEqualTo("invalidPasswordBlacklistedMessage");
        assertThat(JSON.readTree(SignInContainers.admin("GET", "/users?exact=true&username=" + handle, null).body())
                .size()).as("no user left behind").isZero();
    }

    @Test
    @DisplayName("change password to a listed password (any case) → 422 PASSWORD_POLICY from Keycloak's 400 invalidPasswordBlacklistedMessage (pinned): the old password still signs in, the session is kept")
    void listedPasswordOnChange() throws Exception {
        String handle = handle();
        String id = JSON.readTree(signUp(handle, PW).body()).get("userId").asText();
        String kept = JSON.readTree(signIn(handle, PW).body()).get("refreshToken").asText();
        for (String listed : List.of(LISTED, LISTED.toUpperCase())) {
            HttpResponse<String> refused = changePassword(id, PW, listed);
            assertThat(refused.statusCode()).as(refused.body()).isEqualTo(422);
            assertThat(JSON.readTree(refused.body()).get("code").asText()).isEqualTo("PASSWORD_POLICY");
        }
        // the service's 422 comes from Keycloak's reset (the local NewPassword check accepts it): pin that answer
        HttpResponse<String> reset = HTTP.send(HttpRequest.newBuilder(URI.create(SignInContainers.keycloak()
                        + "/admin/realms/oms/users/" + id + "/reset-password"))
                .header("Authorization", "Bearer " + adminClientToken()).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"type\":\"password\",\"value\":\"" + LISTED
                        + "\",\"temporary\":false}")).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(reset.statusCode()).as(reset.body()).isEqualTo(400);
        assertThat(JSON.readTree(reset.body()).get("error").asText()).isEqualTo("invalidPasswordBlacklistedMessage");
        HttpResponse<String> refreshed = refresh(kept);
        assertThat(refreshed.statusCode()).as("the session was kept").isEqualTo(200);
        assertThat(signIn(handle, PW).statusCode()).as("the password did not change").isEqualTo(200);
        assertThat(signIn(handle, LISTED).statusCode()).isEqualTo(401);
    }

    @Test
    @DisplayName("sign out everywhere: two sessions, 204, both refresh tokens refused")
    void signOutEverywhereEndsAll() throws Exception {
        String handle = handle();
        String id = JSON.readTree(signUp(handle, PW).body()).get("userId").asText();
        String first = JSON.readTree(signIn(handle, PW).body()).get("refreshToken").asText();
        String second = JSON.readTree(signIn(handle, PW).body()).get("refreshToken").asText();
        assertThat(SignInContainers.sessions(id)).isEqualTo(2);
        assertThat(signOutEverywhere(id).statusCode()).isEqualTo(204);
        assertThat(SignInContainers.sessions(id)).isZero();
        assertThat(refresh(first).statusCode()).isEqualTo(401);
        assertThat(refresh(second).statusCode()).isEqualTo(401);
    }

    @Test
    @DisplayName("a platform admin's or an unknown id: Keycloak answers oms-auth-admin 403 / 404 (pinned), the service 204, nothing ended")
    void notVisible() throws Exception {
        String adminToken = adminClientToken();
        assertThat(adminLogout(adminToken, SignInContainers.ADMIN_ID)).as("platform admin").isIn(403, 404);
        assertThat(adminLogout(adminToken, UUID.randomUUID().toString())).as("unknown id").isIn(403, 404);
        int before = SignInContainers.sessions(SignInContainers.ADMIN_ID);
        try {
            assertThat(SignInContainers.directGrant(adminHandle(), SignInContainers.PASSWORD)).isEqualTo(200);
            assertThat(signOutEverywhere(SignInContainers.ADMIN_ID).statusCode()).isEqualTo(204);
            assertThat(SignInContainers.sessions(SignInContainers.ADMIN_ID)).isEqualTo(before + 1);
        } finally {
            // the containers are shared: SignInIT expects the platform admin to hold no session
            SignInContainers.admin("POST", "/users/" + SignInContainers.ADMIN_ID + "/logout", null);
        }
        assertThat(signOutEverywhere(UUID.randomUUID().toString()).statusCode()).isEqualTo(204);
    }

    private static String adminClientToken() throws Exception {
        return JSON.readTree(SignInContainers.form(SignInContainers.keycloak()
                        + "/realms/oms/protocol/openid-connect/token", Map.of("grant_type", "client_credentials",
                        "client_id", "oms-auth-admin", "client_secret", "local-oms-auth-admin-secret")).body())
                .get("access_token").asText();
    }

    private static int adminLogout(String token, String userId) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create(SignInContainers.keycloak() + "/admin/realms/oms/users/"
                        + userId + "/logout")).header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString()).statusCode();
    }

    private static String adminHandle() throws Exception {
        return JSON.readTree(SignInContainers.admin("GET", "/users/" + SignInContainers.ADMIN_ID, null).body())
                .get("username").asText();
    }

    @Test
    @DisplayName("change password: 200 CHANGED with a working session; the old password and both old sessions refused; one session left; the new password signs in")
    void changePasswordEndsTheRest() throws Exception {
        String handle = handle();
        String id = JSON.readTree(signUp(handle, PW).body()).get("userId").asText();
        String first = JSON.readTree(signIn(handle, PW).body()).get("refreshToken").asText();
        String second = JSON.readTree(signIn(handle, PW).body()).get("refreshToken").asText();
        String next = "it-changed-password-2";
        HttpResponse<String> changed = changePassword(id, PW, next);
        assertThat(changed.statusCode()).as(changed.body()).isEqualTo(200);
        JsonNode body = JSON.readTree(changed.body());
        assertThat(body.get("outcome").asText()).isEqualTo("CHANGED");
        assertThat(body.get("otherSessionsSignedOut").asBoolean()).isTrue();
        assertThat(SignInContainers.sessions(id)).as("only the new session").isEqualTo(1);
        assertThat(refresh(first).statusCode()).isEqualTo(401);
        assertThat(refresh(second).statusCode()).isEqualTo(401);
        assertThat(refresh(body.get("refreshToken").asText()).statusCode()).isEqualTo(200);
        assertThat(signIn(handle, PW).statusCode()).isEqualTo(401);
        assertThat(signIn(handle, next).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("change password back to a recent one: Keycloak's history answer (pinned) → 422 PASSWORD_POLICY, nothing changed, sessions kept")
    void history() throws Exception {
        String handle = handle();
        String id = JSON.readTree(signUp(handle, PW).body()).get("userId").asText();
        String next = "it-history-password-3";
        HttpResponse<String> first = changePassword(id, PW, next);
        assertThat(first.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(first.body()).get("outcome").asText()).isEqualTo("CHANGED");
        String kept = JSON.readTree(first.body()).get("refreshToken").asText();
        HttpResponse<String> back = changePassword(id, next, PW);
        assertThat(back.statusCode()).as(back.body()).isEqualTo(422);
        assertThat(JSON.readTree(back.body()).get("code").asText()).isEqualTo("PASSWORD_POLICY");
        assertThat(refresh(kept).statusCode()).as("the session from the first change was kept").isEqualTo(200);
        assertThat(signIn(handle, next).statusCode()).as("the password did not change").isEqualTo(200);
    }

    @Test
    @DisplayName("a wrong current password: 422 CURRENT_PASSWORD_INVALID five times, then 429 from the sign-in counter; a platform admin's id → 401 SESSION_ENDED")
    void wrongCurrentAndNotStaff() throws Exception {
        String handle = handle();
        String id = JSON.readTree(signUp(handle, PW).body()).get("userId").asText();
        for (int i = 1; i <= 5; i++) {
            HttpResponse<String> wrong = changePassword(id, "not-the-password-" + i, "it-never-applied-9");
            assertThat(wrong.statusCode()).as(wrong.body()).isEqualTo(422);
            assertThat(JSON.readTree(wrong.body()).get("code").asText()).isEqualTo("CURRENT_PASSWORD_INVALID");
        }
        HttpResponse<String> limited = changePassword(id, PW, "it-never-applied-9");
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).isPresent();
        HttpResponse<String> admin = changePassword(SignInContainers.ADMIN_ID, PW, "it-never-applied-9");
        assertThat(admin.statusCode()).isEqualTo(401);
        assertThat(JSON.readTree(admin.body()).get("code").asText()).isEqualTo("SESSION_ENDED");
        assertThat(SignInContainers.sessions(SignInContainers.ADMIN_ID)).isZero();
    }
}
