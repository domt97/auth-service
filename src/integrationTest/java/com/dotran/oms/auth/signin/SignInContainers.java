package com.dotran.oms.auth.signin;

import com.dotran.oms.auth.support.KeycloakContainers;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * One Keycloak ({@link KeycloakContainers}: the development realm and its password list) and one Redis 7 for the sign-in ITs, started once per
 * JVM (Testcontainers' reaper removes them). Users the realm does not have (disabled, pending action, one-time code,
 * outside {@code staff}, a user to lock) are created through the master realm's bootstrap admin.
 */
final class SignInContainers {

    static final String PASSWORD = KeycloakContainers.USER_PASSWORD;
    static final String OWNER_ID = "00000000-0000-4000-a000-000000000002";
    static final String ADMIN_ID = "00000000-0000-4000-a000-000000000001";
    static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5)).build();
    static final ObjectMapper JSON = new ObjectMapper();

    static final GenericContainer<?> KEYCLOAK = KeycloakContainers.create();

    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7").withExposedPorts(6379)
            .waitingFor(Wait.forLogMessage(".*Ready to accept connections.*", 1));

    static {
        KEYCLOAK.start();
        REDIS.start();
    }

    private SignInContainers() {
    }

    static String keycloak() {
        return KeycloakContainers.url(KEYCLOAK);
    }

    static void properties(DynamicPropertyRegistry registry) {
        registry.add("app.keycloak.base-url", SignInContainers::keycloak);
        registry.add("app.keycloak.token-client.secret", () -> "local-oms-auth-secret");
        registry.add("app.keycloak.admin-client.secret", () -> "local-oms-auth-admin-secret");
        registry.add("app.limiter.key-secret", () -> "it-limiter-key-0123456789abcdefghijkl");
        registry.add("oms.security.issuer-uri", () -> keycloak() + "/realms/oms");
        registry.add("oms.security.jwk-set-uri", () -> keycloak() + "/realms/oms/protocol/openid-connect/certs");
        registry.add("spring.data.redis.host", REDIS::getHost);
        registry.add("spring.data.redis.port", () -> REDIS.getMappedPort(6379));
    }

    static HttpResponse<String> form(String url, Map<String, String> form) throws Exception {
        String body = form.entrySet().stream().map(e -> e.getKey() + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
        return HTTP.send(HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    static String gatewayToken() throws Exception {
        HttpResponse<String> r = form(keycloak() + "/realms/oms/protocol/openid-connect/token", Map.of(
                "grant_type", "client_credentials", "client_id", "oms-gateway",
                "client_secret", "local-oms-gateway-secret"));
        assertThat(r.statusCode()).isEqualTo(200);
        return JSON.readTree(r.body()).get("access_token").asText();
    }

    /** A direct password grant on oms-auth (what a sign-in sends), for locking an account. */
    static int directGrant(String handle, String password) throws Exception {
        return form(keycloak() + "/realms/oms/protocol/openid-connect/token", Map.of("grant_type", "password",
                "client_id", "oms-auth", "client_secret", "local-oms-auth-secret", "username", handle,
                "password", password)).statusCode();
    }

    private static String masterToken() throws Exception {
        HttpResponse<String> r = form(keycloak() + "/realms/master/protocol/openid-connect/token", Map.of(
                "grant_type", "password", "client_id", "admin-cli", "username", "admin", "password", "local-admin"));
        assertThat(r.statusCode()).as("master admin token").isEqualTo(200);
        return JSON.readTree(r.body()).get("access_token").asText();
    }

    static HttpResponse<String> admin(String method, String path, String json) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(keycloak() + "/admin/realms/oms" + path))
                .header("Authorization", "Bearer " + masterToken()).header("Content-Type", "application/json");
        b.method(method, json == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(json));
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Creates a user (idempotent: 409 when it exists) and returns its id. */
    static synchronized String user(String handle, boolean enabled, boolean staff, String requiredAction)
            throws Exception {
        String json = "{\"username\":\"" + handle + "\",\"enabled\":" + enabled + ",\"email\":\"" + handle
                + "@oms.test\",\"emailVerified\":true,\"firstName\":\"It\",\"lastName\":\"User\","
                + "\"credentials\":[{\"type\":\"password\",\"value\":\"" + PASSWORD + "\",\"temporary\":false}]"
                + (staff ? ",\"groups\":[\"/staff\"]" : "")
                + (requiredAction == null ? "" : ",\"requiredActions\":[\"" + requiredAction + "\"]") + "}";
        HttpResponse<String> created = admin("POST", "/users", json);
        assertThat(created.statusCode()).as("create " + handle + ": " + created.body()).isIn(201, 409);
        return id(handle);
    }

    /** A staff user with a password and a one-time code (TOTP), imported (the admin API cannot add an OTP credential). */
    static synchronized String otpUser(String handle) throws Exception {
        String json = "{\"ifResourceExists\":\"SKIP\",\"users\":[{\"username\":\"" + handle + "\",\"enabled\":true,"
                + "\"email\":\"" + handle + "@oms.test\",\"emailVerified\":true,\"firstName\":\"It\",\"lastName\":\"Otp\","
                + "\"groups\":[\"/staff\"],\"credentials\":["
                + "{\"type\":\"password\",\"value\":\"" + PASSWORD + "\",\"temporary\":false},"
                + "{\"type\":\"otp\",\"userLabel\":\"it\",\"secretData\":\"{\\\"value\\\":\\\"JBSWY3DPEHPK3PXP\\\"}\","
                + "\"credentialData\":\"{\\\"subType\\\":\\\"totp\\\",\\\"digits\\\":6,\\\"counter\\\":0,\\\"period\\\":30,"
                + "\\\"algorithm\\\":\\\"HmacSHA1\\\"}\"}]}]}";
        HttpResponse<String> imported = admin("POST", "/partialImport", json);
        assertThat(imported.statusCode()).as("import " + handle + ": " + imported.body()).isEqualTo(200);
        return id(handle);
    }

    static String id(String handle) throws Exception {
        HttpResponse<String> found = admin("GET", "/users?exact=true&username=" + handle, null);
        JsonNode list = JSON.readTree(found.body());
        assertThat(list.size()).as("user " + handle).isEqualTo(1);
        return list.get(0).get("id").asText();
    }

    /**
     * Waits until the service holds its admin token (the scheduler fetches it after startup; until then sign-in and
     * the admin writes answer 503). Probes with sign out everywhere on the platform admin: it touches neither the
     * {@code keycloak-token} breaker nor a sign-in counter, and ends nothing (the admin client cannot see that user).
     */
    static void awaitReady(int port, String gateway) throws Exception {
        for (int i = 0; i < 100; i++) {
            int status = HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                            + "/internal/v1/auth/users/" + ADMIN_ID + "/sessions/sign-out"))
                    .header("Authorization", "Bearer " + gateway).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.discarding())
                    .statusCode();
            if (status != 503) {
                return;
            }
            Thread.sleep(200);
        }
        throw new AssertionError("admin writes kept answering 503 (no admin token, or misconfigured)");
    }

    static int sessions(String userId) throws Exception {
        return JSON.readTree(admin("GET", "/users/" + userId + "/sessions", null).body()).size();
    }
}
