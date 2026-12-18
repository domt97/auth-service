package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.infrastructure.keycloak.KeycloakCallException.Reason;
import com.dotran.oms.auth.support.StubHttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.time.Clock;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

@DisplayName("KeycloakHttp (against a JDK HTTP server)")
class KeycloakHttpTest {

    private final StubHttpServer server = new StubHttpServer();
    private final KeycloakProperties props = KeycloakTestSupport.props(server);
    private final KeycloakHttp http = new KeycloakHttp(props);

    KeycloakHttpTest() throws Exception {
    }

    @AfterEach
    void close() {
        http.close();
        server.close();
    }

    private Deadline deadline(Duration d) {
        return Deadline.after(Clock.systemUTC(), d);
    }

    @Test
    @DisplayName("a form POST: urlencoded body and content type; the status and body come back")
    void form() throws Exception {
        server.on("/t", (ex, body) -> StubHttpServer.respond(ex, 200, "{\"ok\":true}"));
        KeycloakResponse r = http.postForm(server.uri().resolve("/t"),
                new HttpForm().with("a", "x y").with("b", "1&2"), deadline(Duration.ofSeconds(2)));
        assertThat(r.status()).isEqualTo(200);
        assertThat(new String(r.body())).isEqualTo("{\"ok\":true}");
        assertThat(server.requests().get(0).contentType()).isEqualTo("application/x-www-form-urlencoded");
        assertThat(server.requests().get(0).body()).isEqualTo("a=x+y&b=1%262");
    }

    @Test
    @DisplayName("an error status still returns its body; a redirect is not followed")
    void errorAndRedirect() throws Exception {
        server.on("/e", (ex, body) -> StubHttpServer.respond(ex, 400, "{\"error\":\"invalid_grant\"}"));
        server.on("/r", (ex, body) -> {
            ex.getResponseHeaders().set("Location", server.uri() + "/e");
            ex.sendResponseHeaders(302, -1);
        });
        assertThat(new String(http.get(server.uri().resolve("/e"), null, deadline(Duration.ofSeconds(2))).body()))
                .contains("invalid_grant");
        assertThat(http.get(server.uri().resolve("/r"), null, deadline(Duration.ofSeconds(2))).status()).isEqualTo(302);
        assertThat(server.hits()).isEqualTo(2);
    }

    @Test
    @DisplayName("a GET with a bearer token sends it in Authorization")
    void bearer() throws Exception {
        server.on("/g", (ex, body) -> StubHttpServer.respond(ex, 200, "[]"));
        http.get(server.uri().resolve("/g"), "adm", deadline(Duration.ofSeconds(2)));
        assertThat(server.requests().get(0).authorization()).isEqualTo("Bearer adm");
    }

    @Test
    @DisplayName("a server slower than the read timeout → TIMEOUT")
    void readTimeout() {
        server.on("/slow", (ex, body) -> {
            sleep(1500);
            StubHttpServer.respond(ex, 200, "{}");
        });
        KeycloakCallException e = catchThrowableOfType(
                () -> http.get(server.uri().resolve("/slow"), null, deadline(Duration.ofSeconds(3))),
                KeycloakCallException.class);
        assertThat(e.reason()).isEqualTo(Reason.TIMEOUT);
    }

    @Test
    @DisplayName("a body that drips in (each read under the read timeout) is cut at the deadline → BUDGET_SPENT")
    void drippingBody() {
        server.on("/drip", (ex, body) -> {
            ex.sendResponseHeaders(200, 0);
            try (OutputStream out = ex.getResponseBody()) {
                for (int i = 0; i < 40; i++) {
                    out.write('x');
                    out.flush();
                    sleep(100);
                }
            }
        });
        long start = System.nanoTime();
        KeycloakCallException e = catchThrowableOfType(
                () -> http.get(server.uri().resolve("/drip"), null, deadline(Duration.ofMillis(1200))),
                KeycloakCallException.class);
        long tookMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(e.reason()).isEqualTo(Reason.BUDGET_SPENT);
        assertThat(tookMs).isLessThan(2500);
    }

    @Test
    @DisplayName("an answer above the size cap → TOO_LARGE")
    void tooLarge() {
        server.on("/big", (ex, body) -> StubHttpServer.respond(ex, 200, "x".repeat(64 * 1024 + 1)));
        KeycloakCallException e = catchThrowableOfType(
                () -> http.get(server.uri().resolve("/big"), null, deadline(Duration.ofSeconds(2))),
                KeycloakCallException.class);
        assertThat(e.reason()).isEqualTo(Reason.TOO_LARGE);
    }

    @Test
    @DisplayName("less than the minimum left → NO_TIME_LEFT and no request at all")
    void noTimeLeft() {
        assertThatThrownBy(() -> http.get(server.uri().resolve("/x"), null, deadline(Duration.ofMillis(150))))
                .isInstanceOf(KeycloakCallException.class)
                .satisfies(t -> assertThat(((KeycloakCallException) t).reason()).isEqualTo(Reason.NO_TIME_LEFT));
        assertThat(server.hits()).isZero();
    }

    @Test
    @DisplayName("nothing listening → IO")
    void refused() throws Exception {
        StubHttpServer gone = new StubHttpServer();
        gone.close();
        KeycloakCallException e = catchThrowableOfType(
                () -> http.get(gone.uri().resolve("/x"), null, deadline(Duration.ofSeconds(2))),
                KeycloakCallException.class);
        assertThat(e.reason()).isIn(Reason.IO, Reason.TIMEOUT);
    }

    @Test
    @DisplayName("the JDK client's own logging switched on (system properties) stops the startup")
    void jdkClientLoggingRefused() {
        for (String property : new String[]{"jdk.httpclient.HttpClient.log", "jdk.internal.httpclient.debug"}) {
            java.util.Properties system = new java.util.Properties();
            system.setProperty(property, "all");
            assertThatThrownBy(() -> KeycloakHttp.requireNoJdkClientLogging(system))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining(property);
        }
        KeycloakHttp.requireNoJdkClientLogging(new java.util.Properties());
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
