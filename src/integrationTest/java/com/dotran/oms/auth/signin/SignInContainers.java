package com.dotran.oms.auth.signin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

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
 * One Keycloak 26.8.2 (the development realm, byte-equal copy) and one Redis 7 for the sign-in ITs, started once per
 * JVM (Testcontainers' reaper removes them). Users the realm does not have (disabled, pending action, one-time code,
 * outside {@code staff}, a user to lock) are created through the master realm's bootstrap admin.
 */
final class SignInContainers {

    static final String PASSWORD = "local-password";
    static final String OWNER_ID = "00000000-0000-4000-a000-000000000002";
    static final String ADMIN_ID = "00000000-0000-4000-a000-000000000001";
    static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5)).build();
    static final ObjectMapper JSON = new ObjectMapper();

    static final GenericContainer<?> KEYCLOAK = new GenericContainer<>("quay.io/keycloak/keycloak:26.8.2")
            .withExposedPorts(8080)
            .withEnv(Map.of(
                    "KC_BOOTSTRAP_ADMIN_USERNAME", "admin",
                    "KC_BOOTSTRAP_ADMIN_PASSWORD", "local-admin",
                    "OMS_GATEWAY_CLIENT_SECRET", "local-oms-gateway-secret",
                    "ORDER_SERVICE_CLIENT_SECRET", "local-order-service-secret",
                    "OPS_CLIENT_SECRET", "local-ops-secret",
                    "OMS_LOCAL_USER_PASSWORD", PASSWORD,
                    "OMS_AUTH_CLIENT_SECRET", "local-oms-auth-secret",
                    "OMS_AUTH_ADMIN_CLIENT_SECRET", "local-oms-auth-admin-secret"))
            .withCopyFileToContainer(MountableFile.forClasspathResource("keycloak/realm-oms.json"),
                    "/opt/keycloak/data/import/realm-oms.json")
            .withCommand("start-dev", "--import-realm")
            // 127.0.0.1 only (see KeycloakSessionIT): otherwise the realm (sslRequired: external) answers 403
            .withCreateContainerCmdModifier(cmd -> cmd.getHostConfig().withPortBindings(
                    new PortBinding(Ports.Binding.bindIp("127.0.0.1"), ExposedPort.tcp(8080))))
            .waitingFor(Wait.forLogMessage(".*Listening on: http://0\\.0\\.0\\.0:8080.*", 1)
                    .withStartupTimeout(Duration.ofMinutes(3)));

    static final GenericContainer<?> REDIS = new GenericContainer<>("redis:7").withExposedPorts(6379)
            .waitingFor(Wait.forLogMessage(".*Ready to accept connections.*", 1));

    static {
        KEYCLOAK.start();
        REDIS.start();
    }

    private SignInContainers() {
    }

    static String keycloak() {
        return "http://127.0.0.1:" + KEYCLOAK.getMappedPort(8080);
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

    static int sessions(String userId) throws Exception {
        return JSON.readTree(admin("GET", "/users/" + userId + "/sessions", null).body()).size();
    }
}
