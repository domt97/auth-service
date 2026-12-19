package com.dotran.oms.auth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The real two-port wiring, which MockMvc cannot build (a deliberate departure from sa-testing-strategy rule 8: random
 * ports): the whole application on a random main port and a random management port. Spring Boot applies the parent's
 * security filter chain to the management context, so on the management port an unknown path is 401 (not 404), a
 * garbage bearer token 401, health and metrics 200 and any other actuator endpoint 401. On the main port actuator is
 * 401, and /internal and /v1 need a token. The issuer and JWK URIs are dummies: no well-formed token is sent (it would
 * make the service fetch keys, a 503), so nothing is fetched.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "management.server.port=0",
        "app.keycloak.base-url=http://127.0.0.1:9",
        "app.keycloak.token-client.secret=test-token-secret",
        "app.keycloak.admin-client.secret=test-admin-secret",
        "app.limiter.key-secret=test-limiter-key-0123456789abcdefghij",
        "oms.security.issuer-uri=http://idp.invalid/realms/oms",
        "oms.security.jwk-set-uri=http://idp.invalid/realms/oms/certs"
})
@DisplayName("Management port (real servers)")
class ManagementPortIT {

    @LocalServerPort
    private int serverPort;
    @LocalManagementPort
    private int managementPort;

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private int status(int port, String method, String path, String authorization) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .timeout(Duration.ofSeconds(10)).method(method, HttpRequest.BodyPublishers.noBody());
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        if ("POST".equals(method)) {
            request.header("Content-Type", "application/json"); // else the request guard answers 415 first
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    @Test
    @DisplayName("management port: health and metrics 200; /nope 401 (the chain runs here); garbage bearer 401; /actuator/env 401")
    void managementPort() throws Exception {
        assertThat(managementPort).isNotEqualTo(serverPort);
        assertThat(status(managementPort, "GET", "/actuator/health", null)).isEqualTo(200);
        assertThat(status(managementPort, "GET", "/actuator/metrics", null)).isEqualTo(200);
        // The listener and the gauge are wired to the registry of the full context (SecurityConfig drops them without one).
        assertThat(status(managementPort, "GET", "/actuator/metrics/security.jwks.fetch.failures", null)).isEqualTo(200);
        assertThat(status(serverPort, "POST", "/internal/v1/auth/refreshes", null)).isEqualTo(401);
        assertThat(status(managementPort, "GET", "/actuator/metrics/auth.security.denied", null)).isEqualTo(200);
        assertThat(status(managementPort, "GET", "/nope", null)).isEqualTo(401);
        assertThat(status(managementPort, "GET", "/actuator/health", "Bearer garbage")).isEqualTo(401);
        assertThat(status(managementPort, "GET", "/actuator/env", null)).isEqualTo(401);
    }

    @Test
    @DisplayName("main port: actuator 401; /internal and /v1 401 without a token")
    void mainPort() throws Exception {
        assertThat(status(serverPort, "GET", "/actuator/health", null)).isEqualTo(401);
        assertThat(status(serverPort, "GET", "/actuator/metrics", null)).isEqualTo(401);
        assertThat(status(serverPort, "POST", "/internal/v1/auth/refreshes", null)).isEqualTo(401);
        assertThat(status(serverPort, "POST", "/v1/auth/sign-ins", null)).isEqualTo(401);
    }
}
