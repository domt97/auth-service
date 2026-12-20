package com.dotran.oms.auth.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.AccountDirectory.NotVisible;
import com.dotran.oms.auth.application.port.out.AccountDirectory.StaffAccount;
import com.dotran.oms.core.domain.id.UserId;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * auth-service against a real Keycloak 26.8.2 importing the development realm (byte-equal copy, RealmCopyDriftIT),
 * with real tokens: the gateway's client-credentials token passes; order-service's service token and a user's access
 * token do not. Refresh, sign-out (twice), refresh after sign-out; the account read of the staff-group permission
 * (owner visible, platform.admin not). The secrets are the development repo's local-only values. "Refresh while locked
 * is 200" is checked by the development repo's smoke.sh (locking needs 30 failed sign-ins).
 */
@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "management.server.port=0")
@DisplayName("Sessions against a real Keycloak")
class KeycloakSessionIT {

    static final String OWNER_ID = "00000000-0000-4000-a000-000000000002";
    static final String ADMIN_ID = "00000000-0000-4000-a000-000000000001";
    static final String PASSWORD = "local-password";

    @Container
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
            // Published on 127.0.0.1 only, as in the development compose: published on every interface, Docker Desktop
            // shows Keycloak a non-private source address and the realm (sslRequired: external) answers 403.
            .withCreateContainerCmdModifier(cmd -> cmd.getHostConfig().withPortBindings(
                    new PortBinding(Ports.Binding.bindIp("127.0.0.1"), ExposedPort.tcp(8080))))
            .waitingFor(Wait.forLogMessage(".*Listening on: http://0\\.0\\.0\\.0:8080.*", 1)
                    .withStartupTimeout(Duration.ofMinutes(3)));

    /** 127.0.0.1, where the port is published. */
    static String keycloak() {
        return "http://127.0.0.1:" + KEYCLOAK.getMappedPort(8080);
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("app.keycloak.base-url", KeycloakSessionIT::keycloak);
        registry.add("app.keycloak.token-client.secret", () -> "local-oms-auth-secret");
        registry.add("app.keycloak.admin-client.secret", () -> "local-oms-auth-admin-secret");
        registry.add("app.limiter.key-secret", () -> "it-limiter-key-0123456789abcdefghijkl");
        registry.add("oms.security.issuer-uri", () -> keycloak() + "/realms/oms");
        registry.add("oms.security.jwk-set-uri", () -> keycloak() + "/realms/oms/protocol/openid-connect/certs");
    }

    @LocalServerPort
    int port;
    @Autowired
    AccountDirectory accounts;

    private static final HttpClient HTTP = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5)).build();
    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode tokenEndpoint(Map<String, String> form) throws Exception {
        String body = form.entrySet().stream().map(e -> e.getKey() + "="
                + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
        HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(
                        URI.create(keycloak() + "/realms/oms/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(r.statusCode()).as("Keycloak token endpoint").isEqualTo(200);
        return JSON.readTree(r.body());
    }

    private static String serviceToken(String client, String secret) throws Exception {
        return tokenEndpoint(Map.of("grant_type", "client_credentials", "client_id", client, "client_secret", secret))
                .get("access_token").asText();
    }

    /** What auth-service's sign-in will do (PR 1b): the password grant on oms-auth. */
    private static JsonNode signIn(String user) throws Exception {
        return tokenEndpoint(Map.of("grant_type", "password", "client_id", "oms-auth",
                "client_secret", "local-oms-auth-secret", "username", user, "password", PASSWORD));
    }

    private HttpResponse<String> post(String path, String bearer, String json) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/" + path))
                .header("Authorization", "Bearer " + bearer).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String body(String refreshToken) {
        return "{\"refreshToken\":\"" + refreshToken + "\"}";
    }

    @Test
    @DisplayName("refresh: 200 with the user's id and new tokens; sign-out 204 twice; refresh after sign-out 401 SESSION_ENDED")
    void refreshAndSignOut() throws Exception {
        String gateway = serviceToken("oms-gateway", "local-oms-gateway-secret");
        JsonNode session = signIn("owner");

        HttpResponse<String> refreshed = post("refreshes", gateway, body(session.get("refresh_token").asText()));
        assertThat(refreshed.statusCode()).isEqualTo(200);
        assertThat(refreshed.headers().firstValue("Cache-Control")).contains("no-store");
        JsonNode grant = JSON.readTree(refreshed.body());
        assertThat(grant.get("userId").asText()).isEqualTo(OWNER_ID);
        assertThat(grant.get("accessExpiresIn").asLong()).isPositive();
        assertThat(grant.get("refreshExpiresIn").asLong()).isPositive();
        String newRefresh = grant.get("refreshToken").asText();

        assertThat(post("sign-outs", gateway, body(newRefresh)).statusCode()).isEqualTo(204);
        assertThat(post("sign-outs", gateway, body(newRefresh)).statusCode()).isEqualTo(204);
        HttpResponse<String> after = post("refreshes", gateway, body(newRefresh));
        assertThat(after.statusCode()).isEqualTo(401);
        assertThat(JSON.readTree(after.body()).get("code").asText()).isEqualTo("SESSION_ENDED");
    }

    @Test
    @DisplayName("only the gateway's token: order-service's service token 401 (audience), a user's access token 401, none 401")
    void onlyTheGateway() throws Exception {
        String refresh = signIn("manager").get("refresh_token").asText();
        assertThat(post("refreshes", serviceToken("order-service", "local-order-service-secret"), body(refresh))
                .statusCode()).isEqualTo(401);
        assertThat(post("refreshes", signIn("staff").get("access_token").asText(), body(refresh)).statusCode())
                .isEqualTo(401);
        assertThat(HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                                + "/internal/v1/auth/refreshes")).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(body(refresh))).build(),
                HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(401);
    }

    @Test
    @DisplayName("account read with the scheduled admin token: a staff member is visible, a platform admin is not (403)")
    void accountRead() {
        await().atMost(Duration.ofSeconds(20)).untilAsserted(() ->
                assertThat(accounts.read(UserId.of(OWNER_ID), Deadline.after(Clock.systemUTC(), Duration.ofSeconds(3))))
                        .isEqualTo(new StaffAccount(UserId.of(OWNER_ID), false,
                                com.dotran.oms.auth.domain.model.Handle.parse("owner"))));
        assertThat(accounts.read(UserId.of(ADMIN_ID), Deadline.after(Clock.systemUTC(), Duration.ofSeconds(3))))
                .isEqualTo(new NotVisible(UserId.of(ADMIN_ID)));
    }
}
