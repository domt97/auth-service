package com.dotran.oms.auth.signin;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.Container;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static com.dotran.oms.auth.signin.SignInContainers.ADMIN_ID;
import static com.dotran.oms.auth.signin.SignInContainers.HTTP;
import static com.dotran.oms.auth.signin.SignInContainers.JSON;
import static com.dotran.oms.auth.signin.SignInContainers.OWNER_ID;
import static com.dotran.oms.auth.signin.SignInContainers.PASSWORD;
import static com.dotran.oms.auth.signin.SignInContainers.REDIS;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sign-in through the service against a real Keycloak and Redis, with the shipped floor (1 s): a staff member signs
 * in; every refusal (wrong, unknown, disabled, pending action, one-time code, locked, platform admin, outside staff) is
 * the same 401 body after at least the floor, and a refused correct password leaves no session; the counter (5, then
 * 429 for that handle and address only, reset by a success, keys without the handle or address); Redis paused → the
 * sign-in still works (fail open).
 */
@ExtendWith(OutputCaptureExtension.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "management.server.port=0")
@DisplayName("Sign-in against a real Keycloak and Redis")
class SignInIT {

    private static final Duration FLOOR = Duration.ofSeconds(1);
    /** Each test signs in from its own addresses, so the counters never meet. */
    private static final AtomicInteger NEXT_IP = new AtomicInteger(10);

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        SignInContainers.properties(registry);
    }

    @LocalServerPort
    int port;
    @Autowired
    MeterRegistry meters;
    @Autowired
    com.dotran.oms.auth.application.port.out.SignInLimiter limiter;

    private double grantCalls() {
        return meters.find("auth.keycloak.call").tag("op", "grant").counters().stream()
                .mapToDouble(Counter::count).sum();
    }
    private String gateway;

    @BeforeEach
    void ready() throws Exception {
        gateway = SignInContainers.gatewayToken();
        // the admin token is fetched by the scheduler after startup; until then sign-in answers 503
        for (int i = 0; i < 100; i++) {
            if (signIn("readiness-probe", "x", ip()).statusCode() != 503) {
                return;
            }
            Thread.sleep(200);
        }
        throw new AssertionError("sign-in never became available");
    }

    private static String ip() {
        return "198.51.100." + NEXT_IP.getAndIncrement();
    }

    private HttpResponse<String> signIn(String handle, String password, String ip) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/sign-ins"))
                .header("Authorization", "Bearer " + gateway).header("Content-Type", "application/json")
                .header("X-Oms-Client-Ip", ip)
                .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + handle + "\",\"password\":\""
                        + password + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** The body without its timestamp, and the time the call took. */
    private record Timed(int status, String body, Duration took) {
    }

    private Timed timed(String handle, String password, String ip) throws Exception {
        long start = System.nanoTime();
        HttpResponse<String> r = signIn(handle, password, ip);
        Duration took = Duration.ofNanos(System.nanoTime() - start);
        JsonNode body = JSON.readTree(r.body());
        if (body.isObject()) {
            ((com.fasterxml.jackson.databind.node.ObjectNode) body).remove("timestamp");
        }
        return new Timed(r.statusCode(), body.toString(), took);
    }

    @Test
    @DisplayName("owner signs in: 200, its id, the handle as displayName, tokens that refresh")
    void ok() throws Exception {
        HttpResponse<String> r = signIn("Owner", PASSWORD, ip());
        assertThat(r.statusCode()).isEqualTo(200);
        assertThat(r.headers().firstValue("Cache-Control")).contains("no-store");
        JsonNode grant = JSON.readTree(r.body());
        assertThat(grant.get("userId").asText()).isEqualTo(OWNER_ID);
        assertThat(grant.get("displayName").asText()).isEqualTo("owner");
        HttpResponse<String> refreshed = HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                        + "/internal/v1/auth/refreshes")).header("Authorization", "Bearer " + gateway)
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(
                        "{\"refreshToken\":\"" + grant.get("refreshToken").asText() + "\"}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(refreshed.statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("wrong, unknown, disabled, pending action, one-time code, locked, platform admin, outside staff: one 401 body, each >= the floor")
    void oneAnswer() throws Exception {
        SignInContainers.user("it.disabled", false, true, null);
        SignInContainers.user("it.pending", true, true, "UPDATE_PASSWORD");
        SignInContainers.otpUser("it.otp");
        SignInContainers.user("it.locked", true, true, null);
        SignInContainers.user("it.outside", true, false, null);
        // lock it.locked in Keycloak (failureFactor 30), around the service and its counter
        for (int i = 0; i < 31; i++) {
            SignInContainers.directGrant("it.locked", "wrong-password-" + i);
        }

        List<Timed> refused = new ArrayList<>();
        refused.add(timed("owner", "wrong-password", ip()));
        refused.add(timed("nobody.here", PASSWORD, ip()));
        refused.add(timed("it.disabled", PASSWORD, ip()));
        refused.add(timed("it.pending", PASSWORD, ip()));
        refused.add(timed("it.otp", PASSWORD, ip()));
        refused.add(timed("it.locked", PASSWORD, ip()));
        refused.add(timed("platform.admin", PASSWORD, ip()));
        refused.add(timed("it.outside", PASSWORD, ip()));

        String first = refused.get(0).body();
        assertThat(first).contains("\"code\":\"INVALID_CREDENTIALS\"").contains("\"status\":401");
        for (Timed t : refused) {
            assertThat(t.status()).isEqualTo(401);
            assertThat(t.body()).isEqualTo(first);
            assertThat(t.took()).isGreaterThanOrEqualTo(FLOOR);
        }
    }

    @Test
    @DisplayName("a refused correct password leaves no session (ended after the answer): platform admin, a user outside staff")
    void refusedSessionsEnded() throws Exception {
        String outside = SignInContainers.user("it.outside2", true, false, null);
        assertThat(signIn("platform.admin", PASSWORD, ip()).statusCode()).isEqualTo(401);
        assertThat(signIn("it.outside2", PASSWORD, ip()).statusCode()).isEqualTo(401);
        // ended right after the answer, on the session-end executor
        org.awaitility.Awaitility.await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> {
            assertThat(SignInContainers.sessions(ADMIN_ID)).isZero();
            assertThat(SignInContainers.sessions(outside)).isZero();
        });
    }

    @Test
    @DisplayName("counter: 5 wrong, then the right password → 429 (Retry-After <= 900) without Keycloak; another address passes; a success resets; keys hide the handle and address")
    void counter() throws Exception {
        SignInContainers.user("it.counter", true, true, null);
        String ip = ip();
        for (int i = 0; i < 5; i++) {
            assertThat(signIn("it.counter", "wrong-" + i, ip).statusCode()).isEqualTo(401);
        }
        double grantsBefore = grantCalls();
        HttpResponse<String> limited = signIn("it.counter", PASSWORD, ip);
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(grantCalls()).as("Keycloak not called for the 429").isEqualTo(grantsBefore);
        assertThat(JSON.readTree(limited.body()).get("code").asText()).isEqualTo("RATE_LIMITED");
        long retryAfter = Long.parseLong(limited.headers().firstValue("Retry-After").orElseThrow());
        assertThat(retryAfter).isBetween(1L, 900L);

        assertThat(signIn("it.counter", PASSWORD, ip()).statusCode()).as("another address").isEqualTo(200);

        Container.ExecResult keys = REDIS.execInContainer("redis-cli", "--scan", "--pattern", "oms:auth:signin:*");
        assertThat(keys.getStdout()).contains("oms:auth:signin:").doesNotContain("it.counter")
                .doesNotContain("198.51.100");

        String ip2 = ip();
        for (int i = 0; i < 4; i++) {
            signIn("it.counter", "wrong-" + i, ip2);
        }
        assertThat(signIn("it.counter", PASSWORD, ip2).statusCode()).isEqualTo(200);
        assertThat(signIn("it.counter", "wrong-again", ip2).statusCode()).as("reset: counts from 1 again")
                .isEqualTo(401);
        assertThat(signIn("it.counter", PASSWORD, ip2).statusCode()).isEqualTo(200);
    }

    @Test
    @DisplayName("release on the real Redis: one attempt back, never below zero, never creates a key, expiry kept")
    void release() throws Exception {
        var handle = com.dotran.oms.auth.domain.model.Handle.parse("it.release");
        var address = com.dotran.oms.auth.domain.model.ClientIp.parse(ip());
        String key = ((com.dotran.oms.auth.infrastructure.limiter.RedisSignInLimiter) limiter).key(handle, address);

        limiter.release(handle, address);
        assertThat(redis("EXISTS", key)).as("no key created").isEqualTo("0");
        limiter.count(handle, address);
        var second = limiter.count(handle, address);
        limiter.release(handle, address);
        assertThat(redis("GET", key)).isEqualTo("1");
        assertThat(Long.parseLong(redis("PTTL", key))).as("the release keeps the expiry").isPositive()
                .isLessThanOrEqualTo(second.retryAfter().toMillis());
        assertThat(limiter.count(handle, address).count()).as("2 counted, 1 given back, 1 more").isEqualTo(2);
        limiter.release(handle, address);
        limiter.release(handle, address);
        limiter.release(handle, address);
        assertThat(redis("GET", key)).as("never below zero").isEqualTo("0");
    }

    private static String redis(String... command) throws Exception {
        String[] full = new String[command.length + 1];
        full[0] = "redis-cli";
        System.arraycopy(command, 0, full, 1, command.length);
        return REDIS.execInContainer(full).getStdout().trim();
    }

    @Test
    @DisplayName("Redis paused: sign-in still works, with a WARN (fail open)")
    void redisDown(CapturedOutput output) throws Exception {
        REDIS.getDockerClient().pauseContainerCmd(REDIS.getContainerId()).exec();
        try {
            assertThat(signIn("manager", PASSWORD, ip()).statusCode()).isEqualTo(200);
        } finally {
            REDIS.getDockerClient().unpauseContainerCmd(REDIS.getContainerId()).exec();
        }
        assertThat(output.getAll()).contains("Sign-in counter unavailable");
    }
}
