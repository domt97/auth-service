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
    static final String RT_QUERY = "RTQUERY-SECRET-1u2v";
    static final String RT_SIGN_OUT = "RTSIGNOUT-SECRET-7q8r";
    static final String RT_NOT_STAFF = "RTNOTSTAFF-SECRET-9s0t";
    static final String LIMITER_KEY = "LIMITERKEYSECRET-0123456789abcdefghij";
    static final String USER_NOT_STAFF = "6f1c2d3e-0000-4000-8000-0000000000b2";
    static final String H_OK = "slhandle.ok7";
    static final String H_WRONG = "slhandle.wrong7";
    static final String H_FAIL = "slhandle.fail7";
    static final String H_NOT_STAFF = "slhandle.outside7";
    static final String PW_OK = "PWOK-SECRET-a1s2";
    static final String PW_WRONG = "PWWRONG-SECRET-d3f4";
    static final String PW_FAIL = "PWFAIL-SECRET-g5h6";
    static final String PW_NOT_STAFF = "PWNOTSTAFF-SECRET-j7k8";
    static final String PW_MALFORMED = "PWMALFORMED-SECRET-l9z0";
    static final String CLIENT_IP = "198.51.100.173";
    static final String USER_NEW = "6f1c2d3e-0000-4000-8000-0000000000c3";
    static final String USER_SOE_FAIL = "6f1c2d3e-0000-4000-8000-0000000000d4";
    static final String H_SU_OK = "suhandle.ok7";
    static final String H_SU_TAKEN = "suhandle.taken7";
    static final String H_SU_POLICY = "suhandle.policy7";
    static final String H_SU_FAIL = "suhandle.fail7";
    static final String PW_SU_OK = "PWSUOK-SECRET-q1w2e3";
    static final String PW_SU_TAKEN = "PWSUTAKEN-SECRET-r4t5";
    static final String PW_SU_POLICY = "PWSUPOLICY-SECRET-y6u7";
    static final String PW_SU_FAIL = "PWSUFAIL-SECRET-i8o9";
    static final String PW_SU_SHORT = "PWSHORT-x1";
    static final String PW_CP_NEW = "PWCPNEW-SECRET-z1x2c3";
    static final String PW_CP_HISTORY = "PWCPHIST-SECRET-v4b5n6";
    static final String PW_CP_UNKNOWN = "PWCPUNK-SECRET-m7m8m9";

    static final StubHttpServer KEYCLOAK;
    static final RSAKey KEY;
    static final String ACCESS_TOKEN;
    static final String ACCESS_NOT_STAFF;
    static final String GATEWAY_TOKEN;
    static final String WRONG_AZP_TOKEN;

    static {
        try {
            KEY = new RSAKeyGenerator(2048).keyID("k1").generate();
            KEYCLOAK = new StubHttpServer();
            String issuer = KEYCLOAK.uri() + "/realms/oms";
            ACCESS_TOKEN = sign(issuer, "oms-auth", USER, "oms-api");
            ACCESS_NOT_STAFF = sign(issuer, "oms-auth", USER_NOT_STAFF, "oms-api");
            String grantOk = "{\"access_token\":\"" + ACCESS_TOKEN + "\",\"expires_in\":300,"
                    + "\"refresh_token\":\"" + RT_NEW + "\",\"refresh_expires_in\":2100}";
            String grantNotStaff = "{\"access_token\":\"" + ACCESS_NOT_STAFF + "\",\"expires_in\":300,"
                    + "\"refresh_token\":\"" + RT_NOT_STAFF + "\",\"refresh_expires_in\":2100}";
            GATEWAY_TOKEN = sign(issuer, "oms-gateway", UUID.randomUUID().toString(), "oms-auth-internal");
            WRONG_AZP_TOKEN = sign(issuer, "oms-auth", UUID.randomUUID().toString(), "oms-auth-internal");
            String jwks = new JWKSet(KEY.toPublicJWK()).toString();
            KEYCLOAK.on("/realms/oms/protocol/openid-connect/certs", (ex, b) -> StubHttpServer.respond(ex, 200, jwks));
            KEYCLOAK.on("/realms/oms/protocol/openid-connect/token", (ex, body) -> {
                if (body.contains("grant_type=password")) {
                    if (body.contains(PW_OK) || body.contains(PW_CP_NEW)) {
                        StubHttpServer.respond(ex, 200, grantOk);
                    } else if (body.contains(PW_NOT_STAFF)) {
                        StubHttpServer.respond(ex, 200, grantNotStaff);
                    } else if (body.contains(PW_FAIL)) {
                        StubHttpServer.respond(ex, 500, "{\"error\":\"unknown_error " + H_FAIL + "\"}");
                    } else {
                        StubHttpServer.respond(ex, 400, "{\"error\":\"invalid_grant\",\"error_description\":"
                                + "\"Invalid user credentials " + H_WRONG + "\"}");
                    }
                } else if (body.contains("grant_type=client_credentials")) {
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
            KEYCLOAK.on("/admin/realms/oms/users/" + USER, (ex, b) -> StubHttpServer.respond(ex, 200,
                    "{\"id\":\"" + USER + "\",\"username\":\"" + H_OK + "\"}"));
            KEYCLOAK.on("/admin/realms/oms/users/" + USER + "/role-mappings/realm/composite",
                    (ex, b) -> StubHttpServer.respond(ex, 200, "[{\"name\":\"default-roles-oms\"}]"));
            // sign-up: Keycloak's answers echo what was sent, so a log line quoting them would show
            KEYCLOAK.on("/admin/realms/oms/users", (ex, body) -> {
                if (body.contains(H_SU_OK)) {
                    ex.getResponseHeaders().set("Location", KEYCLOAK.uri() + "/admin/realms/oms/users/" + USER_NEW);
                    StubHttpServer.respond(ex, 201, "");
                } else if (body.contains(H_SU_TAKEN)) {
                    StubHttpServer.respond(ex, 409, "{\"errorMessage\":\"User exists " + H_SU_TAKEN + "\"}");
                } else if (body.contains(H_SU_POLICY)) {
                    StubHttpServer.respond(ex, 400, "{\"error\":\"invalidPasswordHistoryMessage\","
                            + "\"error_description\":\"Invalid password " + PW_SU_POLICY + "\"}");
                } else {
                    StubHttpServer.respond(ex, 500, "{\"error\":\"unknown_error " + body + "\"}");
                }
            });
            KEYCLOAK.on("/admin/realms/oms/users/" + USER + "/logout", (ex, b) -> StubHttpServer.respond(ex, 204, ""));
            // change password: the answers echo the password sent
            KEYCLOAK.on("/admin/realms/oms/users/" + USER + "/reset-password", (ex, body) -> {
                if (body.contains(PW_CP_NEW)) {
                    StubHttpServer.respond(ex, 204, "");
                } else if (body.contains(PW_CP_HISTORY)) {
                    StubHttpServer.respond(ex, 400, "{\"error\":\"invalidPasswordHistoryMessage\","
                            + "\"error_description\":\"Invalid password " + PW_CP_HISTORY + "\"}");
                } else {
                    StubHttpServer.respond(ex, 500, "{\"error\":\"unknown_error " + PW_CP_UNKNOWN + "\"}");
                }
            });
            KEYCLOAK.on("/admin/realms/oms/users/" + USER_SOE_FAIL + "/logout",
                    (ex, b) -> StubHttpServer.respond(ex, 502, "{\"error\":\"bad gateway\"}"));
            KEYCLOAK.on("/admin/realms/oms/users/" + USER_NOT_STAFF, (ex, b) -> StubHttpServer.respond(ex, 403,
                    "{\"error\":\"HTTP 403 Forbidden\"}"));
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
        registry.add("app.limiter.key-secret", () -> LIMITER_KEY);
        // Nothing listens on port 1: the counter fails open (its WARN is part of the run)
        registry.add("spring.data.redis.port", () -> "1");
        registry.add("app.auth.sign-in.floor", () -> "PT0.4S");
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

    private HttpResponse<String> signIn(String handle, String password, String ip) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/sign-ins"))
                .timeout(Duration.ofSeconds(10)).header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + GATEWAY_TOKEN)
                .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + handle + "\",\"password\":\""
                        + password + "\"}"));
        if (ip != null) {
            b.header("X-Oms-Client-Ip", ip);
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
    @DisplayName("real traffic (sign-in ok, wrong, Keycloak 500, not staff, no address, malformed; refresh ok, ended, Keycloak 500, wrong azp, no token, malformed, form, chunked over 4 KB; sign-out): no secret, handle or password in any line, the address only in audit lines")
    void noSecretInAnyLine(CapturedOutput output) throws Exception {
        traffic();
        String all = output.getAll();
        assertThat(all).as("the run was captured").contains("POST /internal/v1/auth/refreshes 200")
                .contains("POST /internal/v1/auth/refreshes 413").contains("POST /internal/v1/auth/sign-outs 204")
                .contains("POST /internal/v1/auth/sign-ins 200").contains("POST /internal/v1/auth/sign-ins 401")
                .contains("event=SIGN_IN_FAILED reason=NOT_STAFF")
                .contains("POST /internal/v1/auth/users 201").contains("POST /internal/v1/auth/users 409")
                .contains("POST /internal/v1/auth/users 422").contains("POST /internal/v1/auth/users 503")
                .contains("event=SIGN_UP_REFUSED reason=HANDLE_TAKEN")
                .contains("/sessions/sign-out 204").contains("/sessions/sign-out 503")
                .contains("/password 200").contains("/password 422").contains("/password 503")
                .contains("event=PASSWORD_CHANGE_REFUSED reason=CURRENT_PASSWORD_INVALID")
                .contains("event=PASSWORD_CHANGE_REFUSED reason=PASSWORD_POLICY");
        String accessPayload = ACCESS_TOKEN.split("\\.")[1];
        String gatewaySignature = GATEWAY_TOKEN.substring(GATEWAY_TOKEN.lastIndexOf('.') + 1);
        for (String secret : List.of(TOKEN_SECRET, ADMIN_SECRET, ADMIN_TOKEN, RT_OK, RT_ENDED, RT_FAIL, RT_NEW,
                RT_MALFORMED, RT_CHUNKED, RT_QUERY, RT_SIGN_OUT, ACCESS_TOKEN, accessPayload, GATEWAY_TOKEN, gatewaySignature,
                WRONG_AZP_TOKEN, Base64.getEncoder().encodeToString(TOKEN_SECRET.getBytes(StandardCharsets.UTF_8)),
                RT_NOT_STAFF, ACCESS_NOT_STAFF, LIMITER_KEY, H_OK, H_WRONG, H_FAIL, H_NOT_STAFF, PW_OK,
                PW_WRONG, PW_FAIL, PW_NOT_STAFF, PW_MALFORMED, H_SU_OK, H_SU_TAKEN, H_SU_POLICY, H_SU_FAIL, PW_SU_OK,
                PW_SU_TAKEN, PW_SU_POLICY, PW_SU_FAIL, PW_SU_SHORT, PW_CP_NEW, PW_CP_HISTORY, PW_CP_UNKNOWN)) {
            assertThat(all).as("a secret in the log").doesNotContain(secret);
        }
        for (String line : all.split("\\R")) {
            if (line.contains(CLIENT_IP)) {
                assertThat(line).as("the client address outside the audit log").contains(" oms.auth.audit ");
            }
        }
    }

    private void traffic() throws Exception {
        // the scheduler fetches the admin token right after startup (503 until then), and a cold first request at DEBUG
        // can overrun the short test floor's account-check window (401 check_unavailable): retry until warm
        HttpResponse<String> ok = signIn(H_OK, PW_OK, CLIENT_IP);
        for (int i = 0; i < 50 && ok.statusCode() != 200; i++) {
            Thread.sleep(100);
            ok = signIn(H_OK, PW_OK, CLIENT_IP);
        }
        assertThat(ok.statusCode()).isEqualTo(200);
        assertThat(signIn(H_WRONG, PW_WRONG, CLIENT_IP).statusCode()).isEqualTo(401);
        assertThat(signIn(H_FAIL, PW_FAIL, CLIENT_IP).statusCode()).isEqualTo(401);
        assertThat(signIn(H_NOT_STAFF, PW_NOT_STAFF, CLIENT_IP).statusCode()).isEqualTo(401);
        assertThat(signIn(H_OK, PW_OK, null).statusCode()).isEqualTo(400);
        assertThat(post("/internal/v1/auth/sign-ins", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString("{\"username\":\"" + H_OK + "\",\"password\":\"" + PW_MALFORMED))
                .statusCode()).isEqualTo(400);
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
        // an error handler that cannot answer in HTML would leave the raw parse error to the log
        assertThat(http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/refreshes"))
                .timeout(Duration.ofSeconds(10)).header("Content-Type", "application/json").header("Accept", "text/html")
                .header("Authorization", "Bearer " + GATEWAY_TOKEN)
                .POST(HttpRequest.BodyPublishers.ofString("{\"refreshToken\":" + RT_MALFORMED + "}")).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(400);
        assertThat(post("/internal/v1/auth/refreshes?refreshToken=" + RT_QUERY, GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString("{}")).statusCode()).isEqualTo(400);
        String big = "{\"refreshToken\":\"" + RT_CHUNKED + "x".repeat(5000) + "\"}";
        HttpResponse<String> chunked = post("/internal/v1/auth/refreshes", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofInputStream(
                        () -> new ByteArrayInputStream(big.getBytes(StandardCharsets.UTF_8))));
        assertThat(chunked.statusCode()).isEqualTo(413);
        assertThat(post("/internal/v1/auth/sign-outs", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString(body(RT_SIGN_OUT))).statusCode()).isEqualTo(204);
        assertThat(signUp(H_SU_OK, PW_SU_OK).statusCode()).isEqualTo(201);
        assertThat(signUp(H_SU_TAKEN, PW_SU_TAKEN).statusCode()).isEqualTo(409);
        assertThat(signUp(H_SU_POLICY, PW_SU_POLICY).statusCode()).isEqualTo(422);
        assertThat(signUp(H_SU_OK, PW_SU_SHORT).statusCode()).isEqualTo(422);
        assertThat(signUp(H_SU_FAIL, PW_SU_FAIL).statusCode()).isEqualTo(503);
        assertThat(signUp("bad " + H_SU_FAIL, PW_SU_FAIL).statusCode()).isEqualTo(400);
        assertThat(post("/internal/v1/auth/users", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString("{\"username\":\"" + H_SU_OK + "\",\"password\":\"" + PW_SU_OK))
                .statusCode()).isEqualTo(400);
        assertThat(post("/internal/v1/auth/users/" + USER + "/sessions/sign-out", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString("{}")).statusCode()).isEqualTo(204);
        assertThat(post("/internal/v1/auth/users/" + USER_SOE_FAIL + "/sessions/sign-out", GATEWAY_TOKEN,
                "application/json", HttpRequest.BodyPublishers.ofString("{}")).statusCode()).isEqualTo(503);
        HttpResponse<String> changed = changePassword(PW_OK, PW_CP_NEW);
        assertThat(changed.statusCode()).isEqualTo(200);
        assertThat(changed.body()).contains("\"outcome\":\"CHANGED\"");
        assertThat(changePassword(PW_WRONG, PW_CP_NEW).statusCode()).isEqualTo(422);
        assertThat(changePassword(PW_OK, PW_CP_HISTORY).statusCode()).isEqualTo(422);
        assertThat(changePassword(PW_OK, PW_SU_SHORT).statusCode()).isEqualTo(422);
        HttpResponse<String> unknown = changePassword(PW_OK, PW_CP_UNKNOWN);
        assertThat(unknown.statusCode()).isEqualTo(503);
        assertThat(unknown.body()).contains("PASSWORD_CHANGE_UNKNOWN");
        assertThat(post("/internal/v1/auth/users/" + USER + "/password", GATEWAY_TOKEN, "application/json",
                HttpRequest.BodyPublishers.ofString("{\"currentPassword\":\"" + PW_OK + "\",\"newPassword\":\""
                        + PW_CP_NEW)).statusCode()).isEqualTo(400);
    }

    private HttpResponse<String> changePassword(String current, String next) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(
                        URI.create("http://localhost:" + port + "/internal/v1/auth/users/" + USER + "/password"))
                .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + GATEWAY_TOKEN).header("X-Oms-Client-Ip", CLIENT_IP)
                .POST(HttpRequest.BodyPublishers.ofString("{\"currentPassword\":\"" + current
                        + "\",\"newPassword\":\"" + next + "\"}")).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> signUp(String username, String password) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/users"))
                .timeout(Duration.ofSeconds(10)).header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + GATEWAY_TOKEN).header("X-Oms-Client-Ip", CLIENT_IP)
                .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + username + "\",\"password\":\""
                        + password + "\"}")).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }
}
