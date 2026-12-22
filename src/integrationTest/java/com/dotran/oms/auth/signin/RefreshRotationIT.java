package com.dotran.oms.auth.signin;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.circuitbreaker.event.CircuitBreakerEvent;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.dotran.oms.auth.signin.SignInContainers.HTTP;
import static com.dotran.oms.auth.signin.SignInContainers.JSON;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Refresh-token rotation (the realm: {@code revokeRefreshToken}, no reuse) through the service, as development's
 * smoke K2–K4 check it on Keycloak directly. Each refresh answers a new refresh token; a rotated-out one answers 401
 * SESSION_ENDED, and that reuse kills the whole chain (the newest one too) but leaves the Keycloak session open. A
 * sign-out with a refused token (the reused one, K3; the newest, K3b; one rotated out by an ordinary refresh, K4; one
 * of a session already over) is a 204 and a success of the {@code keycloak-token} breaker, and ends the session when
 * one is still open: the gateway's clean-up after a refused refresh relies on all of it (ADR 0009).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "management.server.port=0")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("Refresh-token rotation against a real Keycloak")
class RefreshRotationIT {

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        SignInContainers.properties(registry);
    }

    @LocalServerPort
    int port;
    @Autowired
    CircuitBreakerRegistry breakers;
    private String gateway;
    private final List<CircuitBreakerEvent.Type> tokenBreaker = new CopyOnWriteArrayList<>();

    /**
     * One listener for the class. The Spring context (and so the breaker) belongs to this class alone: its own
     * {@code @DynamicPropertySource} is part of the context cache key, tests run one at a time, and resilience4j
     * publishes on the calling thread before the answer is written; the admin-token fetch and the session-end
     * executor never use {@code keycloak-token}. So between {@code clear()} and the assertion only the call under test
     * records events. Events, not the breaker's counts: those stop moving once its 20-call window is full.
     */
    @BeforeAll
    void listen() throws Exception {
        CircuitBreaker breaker = breakers.circuitBreaker("keycloak-token");
        breaker.getEventPublisher().onEvent(e -> tokenBreaker.add(e.getEventType()));
        SignInContainers.awaitReady(port, SignInContainers.gatewayToken());
    }

    @BeforeEach
    void ready() throws Exception {
        gateway = SignInContainers.gatewayToken();
    }

    private HttpResponse<String> post(String path, String json) throws Exception {
        return HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/internal/v1/auth/" + path))
                .header("Authorization", "Bearer " + gateway).header("Content-Type", "application/json")
                .header("X-Oms-Client-Ip", "198.51.100.210")
                .POST(HttpRequest.BodyPublishers.ofString(json)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String token(String refreshToken) {
        return "{\"refreshToken\":\"" + refreshToken + "\"}";
    }

    private HttpResponse<String> refresh(String refreshToken) throws Exception {
        return post("refreshes", token(refreshToken));
    }

    private HttpResponse<String> signOut(String refreshToken) throws Exception {
        return post("sign-outs", token(refreshToken));
    }

    /** A new staff user signed in once: its id and its first refresh token. */
    private String[] signedIn() throws Exception {
        String handle = "it.rot." + UUID.randomUUID().toString().substring(0, 8);
        String id = SignInContainers.user(handle, true, true, null);
        HttpResponse<String> signIn = post("sign-ins", "{\"username\":\"" + handle + "\",\"password\":\""
                + SignInContainers.PASSWORD + "\"}");
        assertThat(signIn.statusCode()).as(signIn.body()).isEqualTo(200);
        return new String[] {id, JSON.readTree(signIn.body()).get("refreshToken").asText()};
    }

    /** Refreshes once: 200 and a refresh token unlike the one sent. */
    private String rotate(String refreshToken) throws Exception {
        HttpResponse<String> refreshed = refresh(refreshToken);
        assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
        String next = JSON.readTree(refreshed.body()).get("refreshToken").asText();
        assertThat(next).isNotEqualTo(refreshToken);
        return next;
    }

    /** A refused refresh: 401 SESSION_ENDED, and Keycloak's invalid_grant is a breaker success, not an error. */
    private void sessionEnded(String refreshToken) throws Exception {
        tokenBreaker.clear();
        HttpResponse<String> answer = refresh(refreshToken);
        assertThat(answer.statusCode()).as(answer.body()).isEqualTo(401);
        assertThat(JSON.readTree(answer.body()).get("code").asText()).isEqualTo("SESSION_ENDED");
        assertThat(tokenBreaker).as("keycloak-token breaker events").containsExactly(CircuitBreakerEvent.Type.SUCCESS);
    }

    /** A sign-out: 204 and exactly one success of the token breaker, no error. */
    private void signedOut(String refreshToken) throws Exception {
        tokenBreaker.clear();
        assertThat(signOut(refreshToken).statusCode()).isEqualTo(204);
        assertThat(tokenBreaker).as("keycloak-token breaker events").containsExactly(CircuitBreakerEvent.Type.SUCCESS);
    }

    @Test
    @DisplayName("K3: a rotated-out token → 401 SESSION_ENDED and the newest is refused too; the session stays until a sign-out with the reused token (204) ends it")
    void reuseKillsTheChain() throws Exception {
        String[] user = signedIn();
        String first = user[1];
        String newest = rotate(rotate(first));
        sessionEnded(first);
        sessionEnded(newest);
        assertThat(SignInContainers.sessions(user[0])).as("the dead chain leaves the session open").isEqualTo(1);
        signedOut(first);
        assertThat(SignInContainers.sessions(user[0])).isZero();
    }

    @Test
    @DisplayName("K3b: after a reuse, a sign-out with the newest (refused) token → 204 and ends the session")
    void signOutWithTheNewestAfterReuse() throws Exception {
        String[] user = signedIn();
        String first = user[1];
        String newest = rotate(rotate(first));
        sessionEnded(first);
        sessionEnded(newest);
        assertThat(SignInContainers.sessions(user[0])).isEqualTo(1);
        signedOut(newest);
        assertThat(SignInContainers.sessions(user[0])).isZero();
    }

    @Test
    @DisplayName("K4: a sign-out with a token rotated out by an ordinary refresh → 204 and ends the session; with the token of a session already over → 204; both breaker successes")
    void signOutWithARotatedOutToken() throws Exception {
        String[] user = signedIn();
        String first = user[1];
        String newest = rotate(first);
        signedOut(first);
        assertThat(SignInContainers.sessions(user[0])).isZero();
        sessionEnded(newest);
        signedOut(newest);
    }
}
