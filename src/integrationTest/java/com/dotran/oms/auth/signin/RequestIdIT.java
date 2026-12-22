package com.dotran.oms.auth.signin;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;

import static com.dotran.oms.auth.signin.SignInContainers.HTTP;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@code X-Request-Id} (oms-core's {@code RequestIdFilter}, before security and the request guard): a valid id the
 * gateway sends comes back on every answer, also those given before the controller; an invalid one is replaced by a
 * new UUID. The gateway logs its calls to auth-service under its own request's id. A 403 (a token with this service's
 * audience from another client) cannot be made with real tokens, as only {@code oms-gateway} gets that audience: the
 * filter runs before security either way, and {@code AuthControllerSliceTest} pins that 403.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "management.server.port=0")
@DisplayName("X-Request-Id echo")
class RequestIdIT {

    private static final String ID = "gw-req.4711_ab";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        SignInContainers.properties(registry);
    }

    @LocalServerPort
    int port;

    private HttpResponse<String> post(String path, String contentType, String body, String bearer, String requestId)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/"
                        + path)).header("Content-Type", contentType).header("X-Request-Id", requestId)
                .header("X-Oms-Client-Ip", "198.51.100.220").POST(HttpRequest.BodyPublishers.ofString(body));
        if (bearer != null) {
            b.header("Authorization", "Bearer " + bearer);
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    @DisplayName("a valid id comes back on 200, 400 VALIDATION, 401 (no token; another audience), 413 (body over 4 KB) and 415 (not JSON)")
    void echoed() throws Exception {
        String gateway = SignInContainers.gatewayToken();
        SignInContainers.awaitReady(port, gateway);
        String handle = "it.rid." + UUID.randomUUID().toString().substring(0, 8);
        SignInContainers.user(handle, true, true, null);
        String signIn = "{\"username\":\"" + handle + "\",\"password\":\"" + SignInContainers.PASSWORD + "\"}";

        HttpResponse<String> ok = post("sign-ins", "application/json", signIn, gateway, ID);
        assertThat(ok.statusCode()).as(ok.body()).isEqualTo(200);
        assertThat(ok.headers().firstValue("X-Request-Id")).contains(ID);

        HttpResponse<String> invalid = post("refreshes", "application/json", "{}", gateway, ID);
        assertThat(invalid.statusCode()).isEqualTo(400);
        assertThat(invalid.headers().firstValue("X-Request-Id")).contains(ID);

        HttpResponse<String> noToken = post("refreshes", "application/json", "{\"refreshToken\":\"x\"}", null, ID);
        assertThat(noToken.statusCode()).isEqualTo(401);
        assertThat(noToken.headers().firstValue("X-Request-Id")).contains(ID);

        String ops = SignInContainers.JSON.readTree(SignInContainers.form(SignInContainers.keycloak()
                        + "/realms/oms/protocol/openid-connect/token", java.util.Map.of("grant_type",
                        "client_credentials", "client_id", "ops", "client_secret", "local-ops-secret")).body())
                .get("access_token").asText();
        HttpResponse<String> otherAudience = post("refreshes", "application/json", "{\"refreshToken\":\"x\"}", ops,
                ID);
        assertThat(otherAudience.statusCode()).isEqualTo(401);
        assertThat(otherAudience.headers().firstValue("X-Request-Id")).contains(ID);

        HttpResponse<String> tooLarge = post("refreshes", "application/json", "{\"refreshToken\":\""
                + "x".repeat(5000) + "\"}", gateway, ID);
        assertThat(tooLarge.statusCode()).isEqualTo(413);
        assertThat(tooLarge.headers().firstValue("X-Request-Id")).contains(ID);

        HttpResponse<String> notJson = post("refreshes", "application/x-www-form-urlencoded", "refreshToken=x",
                gateway, ID);
        assertThat(notJson.statusCode()).isEqualTo(415);
        assertThat(notJson.headers().firstValue("X-Request-Id")).contains(ID);
    }

    @Test
    @DisplayName("an id of 64 characters is kept; an invalid one (outside ^[A-Za-z0-9._-]{1,64}$) is replaced by a new UUID")
    void replaced() throws Exception {
        String longest = "a".repeat(64);
        assertThat(post("refreshes", "application/json", "{}", SignInContainers.gatewayToken(), longest).headers()
                .firstValue("X-Request-Id")).contains(longest);
        for (String bad : new String[] {"bad id!", "x".repeat(65)}) {
            HttpResponse<String> r = post("refreshes", "application/json", "{}", SignInContainers.gatewayToken(), bad);
            String echoed = r.headers().firstValue("X-Request-Id").orElseThrow();
            assertThat(echoed).isNotEqualTo(bad);
            assertThat(UUID.fromString(echoed).toString()).isEqualTo(echoed);
        }
    }
}
