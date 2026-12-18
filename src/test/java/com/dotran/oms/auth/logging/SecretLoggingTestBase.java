package com.dotran.oms.auth.logging;

import com.dotran.oms.auth.support.StubHttpServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The shipped configuration (application.yaml, logback-spring.xml) on real ports, with the root logger turned down to
 * DEBUG or TRACE by the subclass, against a stub Keycloak. Real requests go through the real chain (a service token
 * signed by the stub's keys), then no secret may appear in any line of the whole run, startup included: refresh and
 * access tokens, client secrets, the admin token, the gateway's Authorization value. A release blocker (ADR 0009,
 * Consequences); runs in {@code ./gradlew test}.
 */
@ExtendWith(OutputCaptureExtension.class)
abstract class SecretLoggingTestBase {

    static final String USER = "6f1c2d3e-0000-4000-8000-0000000000a1";
    static final String TOKEN_SECRET = "TOKENCLIENTSECRET-q8w7e6";
    static final String ADMIN_SECRET = "ADMINCLIENTSECRET-z5x4c3";
    static final String ADMIN_TOKEN = "ADMINACCESSTOKEN-p0o9i8";
    static final String RT_OK = "RTOK-SECRET-1a2b3c";
    static final String RT_ENDED = "RTENDED-SECRET-4d5e6f";
    static final String RT_FAIL = "RTFAIL-SECRET-7g8h9i";
    static final String RT_NEW = "RTNEW-SECRET-0j1k2l";
    static final String RT_MALFORMED = "RTMALFORMED-SECRET-3m4n";
    static final String RT_CHUNKED = "RTCHUNKED-SECRET-5o6p";
    static final String RT_SIGN_OUT = "RTSIGNOUT-SECRET-7q8r";

    static final StubHttpServer KEYCLOAK;
    static final RSAKey KEY;
    static final String ACCESS_TOKEN;
    static final String GATEWAY_TOKEN;
    static final String WRONG_AZP_TOKEN;

    static {
        try {
            KEY = new RSAKeyGenerator(2048).keyID("k1").generate();
            KEYCLOAK = new StubHttpServer();
            String issuer = KEYCLOAK.uri() + "/realms/oms";
            ACCESS_TOKEN = sign(issuer, "oms-auth", USER, "oms-api");
            GATEWAY_TOKEN = sign(issuer, "oms-gateway", UUID.randomUUID().toString(), "oms-auth-internal");
            WRONG_AZP_TOKEN = sign(issuer, "oms-auth", UUID.randomUUID().toString(), "oms-auth-internal");
            String jwks = new JWKSet(KEY.toPublicJWK()).toString();
            KEYCLOAK.on("/realms/oms/protocol/openid-connect/certs", (ex, b) -> StubHttpServer.respond(ex, 200, jwks));
            KEYCLOAK.on("/realms/oms/protocol/openid-connect/token", (ex, body) -> {
                if (body.contains("grant_type=client_credentials")) {
                    StubHttpServer.respond(ex, 200, "{\"access_token\":\"" + ADMIN_TOKEN + "\",\"expires_in\":300}");
                } else if (body.contains(RT_OK)) {
                    StubHttpServer.respond(ex, 200, "{\"access_token\":\"" + ACCESS_TOKEN + "\",\"expires_in\":300,"
                            + "\"refresh_token\":\"" + RT_NEW + "\",\"refresh_expires_in\":2100}");
                } else if (body.contains(RT_ENDED)) {
                    StubHttpServer.respond(ex, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"Token is not"
                            + " active " + RT_ENDED + "\"}");
                } else {
                    StubHttpServer.respond(ex, 500, "{\"error\":\"server_error " + RT_FAIL + "\"}");
                }
            });
            KEYCLOAK.on("/realms/oms/protocol/openid-connect/logout", (ex, b) -> StubHttpServer.respond(ex, 204, ""));
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private static String sign(String issuer, String azp, String sub, String aud) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(issuer).subject(sub).audience(List.of(aud))
                .claim("azp", azp).issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(600)))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY.getKeyID()).build(), claims);
        jwt.sign(new RSASSASigner(KEY));
        return jwt.serialize();
    }

    @DynamicPropertySource
    static void keycloak(DynamicPropertyRegistry registry) {
        registry.add("app.keycloak.base-url", () -> KEYCLOAK.uri().toString());
        registry.add("app.keycloak.token-client.secret", () -> TOKEN_SECRET);
        registry.add("app.keycloak.admin-client.secret", () -> ADMIN_SECRET);
        registry.add("oms.security.issuer-uri", () -> KEYCLOAK.uri() + "/realms/oms");
        registry.add("oms.security.jwk-set-uri", () -> KEYCLOAK.uri() + "/realms/oms/protocol/openid-connect/certs");
    }

    @LocalServerPort
    int port;

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(5)).build();

    private HttpResponse<String> post(String path, String token, String contentType, HttpRequest.BodyPublisher body)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .timeout(Duration.ofSeconds(10)).header("Content-Type", contentType).POST(body);
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> refresh(String token, String json) throws Exception {
        return post("/internal/v1/auth/refreshes", token, "application/json", HttpRequest.BodyPublishers.ofString(json));
    }

    private static String body(String rt) {
        return "{\"refreshToken\":\"" + rt + "\"}";
    }

    @Test
    @DisplayName("real traffic (ok, ended, Keycloak 500, wrong azp, no token, malformed, form, chunked over 4 KB, sign-out): no secret in any line of the run, startup included")
    void noSecretInAnyLine(CapturedOutput output) throws Exception {
        traffic();
        String all = output.getAll();
        assertThat(all).as("the run was captured").contains("POST /internal/v1/auth/refreshes 200")
                .contains("POST /internal/v1/auth/refreshes 413").contains("POST /internal/v1/auth/sign-outs 204");
        String accessPayload = ACCESS_TOKEN.split("\\.")[1];
        String gatewaySignature = GATEWAY_TOKEN.substring(GATEWAY_TOKEN.lastIndexOf('.') + 1);
        for (String secret : List.of(TOKEN_SECRET, ADMIN_SECRET, ADMIN_TOKEN, RT_OK, RT_ENDED, RT_FAIL, RT_NEW,
                RT_MALFORMED, RT_CHUNKED, RT_SIGN_OUT, ACCESS_TOKEN, accessPayload, GATEWAY_TOKEN, gatewaySignature,
                WRONG_AZP_TOKEN, Base64.getEncoder().encodeToString(TOKEN_SECRET.getBytes(StandardCharsets.UTF_8)))) {
            assertThat(all).as("a secret in the log").doesNotContain(secret);
        }
    }

    private void traffic() throws Exception {
        assertThat(refresh(GATEWAY_TOKEN, body(RT_OK)).statusCode()).isEqualTo(200);
        assertThat(refresh(GATEWAY_TOKEN, body(RT_ENDED)).statusCode()).isEqualTo(401);
        HttpResponse<String> failed = refresh(GATEWAY_TOKEN, body(RT_FAIL));
        assertThat(failed.statusCode()).isEqualTo(503);
        assertThat(failed.headers().firstValue("Retry-After")).isPresent();
        assertThat(refresh(WRONG_AZP_TOKEN, body(RT_OK)).statusCode()).isEqualTo(403);
        assertThat(refresh(null, body(RT_OK)).statusCode()).isEqualTo(401);
        assertThat(refresh(GATEWAY_TOKEN, "{\"refreshToken\":\"" + RT_MALFORMED).statusCode()).isEqualTo(400);
        assertThat(refresh(GATEWAY_TOKEN, "{\"refreshToken\":" + RT_MALFORMED + "}").statusCode()).isEqualTo(400);
        assertThat(post("/internal/v1/auth/refreshes", GATEWAY_TOKEN, "application/x-www-form-urlencoded",
                HttpRequest.BodyPublishers.ofString("refreshToken=" + RT_MALFORMED)).statusCode()).isEqualTo(415);
        String big = "{\"refreshToken\":\"" + RT_CHUNKED + "x".repeat(5000) + "\"}";
        HttpResponse<String> chunked = post("/internal/v1/auth/refreshes", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofInputStream(
                        () -> new ByteArrayInputStream(big.getBytes(StandardCharsets.UTF_8))));
        assertThat(chunked.statusCode()).isEqualTo(413);
        assertThat(post("/internal/v1/auth/sign-outs", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString(body(RT_SIGN_OUT))).statusCode()).isEqualTo(204);
    }
}
