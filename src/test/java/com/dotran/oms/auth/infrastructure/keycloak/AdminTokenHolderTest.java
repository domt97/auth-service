package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.support.MutableClock;
import com.dotran.oms.auth.support.StubHttpServer;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The admin token is fetched only by the scheduler (tick), kept until its own expiry when a fetch fails, and an early
 * fetch (asked for by an admin 401 on a sign-in) keeps the held token and is not recorded in the breaker. The
 * MutableClock drives the holder's view of time; the HTTP calls use real time inside a 3 s budget.
 */
@DisplayName("AdminTokenHolder")
class AdminTokenHolderTest {

    private final StubHttpServer server = new StubHttpServer();
    private final KeycloakProperties props = KeycloakTestSupport.props(server);
    private final KeycloakHttp http = new KeycloakHttp(props);
    private final MutableClock clock = new MutableClock(Instant.now());
    private final CircuitBreaker breaker = CircuitBreaker.ofDefaults("keycloak-admin");
    private final ObjectMapper json = new ObjectMapper();
    private final AdminTokenHolder holder = new AdminTokenHolder(props, http, new KeycloakErrorMapper(json),
            new TokenResponseParser(json), breaker, new KeycloakCallMetrics(new SimpleMeterRegistry()), clock);
    private final AtomicInteger fetches = new AtomicInteger();
    private final AtomicReference<String> next = new AtomicReference<>("adm-1");
    private final AtomicInteger status = new AtomicInteger(200);

    AdminTokenHolderTest() throws Exception {
        server.on(KeycloakTestSupport.TOKEN_PATH, (ex, body) -> {
            fetches.incrementAndGet();
            if (status.get() == 200) {
                StubHttpServer.respond(ex, 200, "{\"access_token\":\"" + next.get() + "\",\"expires_in\":300}");
            } else {
                StubHttpServer.respond(ex, status.get(), "");
            }
        });
    }

    @AfterEach
    void close() {
        http.close();
        server.close();
    }

    @Test
    @DisplayName("none held → the first tick fetches (client credentials of oms-auth-admin)")
    void firstTick() {
        assertThat(holder.current()).isEmpty();
        holder.tick();
        assertThat(holder.current()).contains("adm-1");
        assertThat(server.requests().get(0).body()).isEqualTo("grant_type=client_credentials&client_id=oms-auth-admin"
                + "&client_secret=" + KeycloakTestSupport.ADMIN_SECRET);
        assertThat(holder.validGauge()).isEqualTo(1);
    }

    @Test
    @DisplayName("a held token counts as expiring 10 s early and is not fetched again until 30 s before that")
    void refreshAhead() {
        holder.tick();
        clock.advance(Duration.ofSeconds(250));
        holder.tick();
        assertThat(fetches.get()).isEqualTo(1);
        next.set("adm-2");
        clock.advance(Duration.ofSeconds(10)); // 260 s: 30 s left of the skewed 290 s
        holder.tick();
        assertThat(fetches.get()).isEqualTo(2);
        assertThat(holder.current()).contains("adm-2");
    }

    @Test
    @DisplayName("a failed fetch is not cached and keeps the held token until its own expiry; the next tick retries")
    void failedFetch() {
        holder.tick();
        clock.advance(Duration.ofSeconds(280));
        status.set(503);
        holder.tick();
        assertThat(holder.current()).contains("adm-1");
        holder.tick();
        assertThat(fetches.get()).isEqualTo(3);
        clock.advance(Duration.ofSeconds(25)); // past expiry
        assertThat(holder.current()).isEmpty();
        assertThat(holder.validGauge()).isZero();
        status.set(200);
        next.set("adm-2");
        holder.tick();
        assertThat(holder.current()).contains("adm-2");
    }

    @Test
    @DisplayName("an early fetch keeps the held token until the next tick, at most one per tick, not recorded in the breaker")
    void earlyFetch() {
        holder.tick();
        long breakerCalls = breaker.getMetrics().getNumberOfBufferedCalls();
        holder.requestEarlyFetch();
        holder.requestEarlyFetch();
        assertThat(holder.current()).contains("adm-1");
        assertThat(fetches.get()).isEqualTo(1);
        next.set("adm-2");
        holder.tick();
        assertThat(fetches.get()).isEqualTo(2);
        assertThat(holder.current()).contains("adm-2");
        holder.tick();
        assertThat(fetches.get()).isEqualTo(2);
        status.set(503);
        holder.requestEarlyFetch();
        holder.tick();
        assertThat(holder.current()).contains("adm-2");
        assertThat(breaker.getMetrics().getNumberOfBufferedCalls()).isEqualTo(breakerCalls);
    }

    @Test
    @DisplayName("scheduled fetches feed the keycloak-admin breaker; an open breaker skips the call")
    void breakerFedByScheduledFetches() {
        status.set(500);
        for (int i = 0; i < 100 && breaker.getState() != CircuitBreaker.State.OPEN; i++) {
            holder.tick();
        }
        assertThat(breaker.getState()).isEqualTo(CircuitBreaker.State.OPEN);
        assertThat(holder.breakerOpen()).isTrue();
        int before = fetches.get();
        holder.tick();
        assertThat(fetches.get()).isEqualTo(before);
    }

    @Test
    @DisplayName("expiry skew: 10 s, or half of a short lifetime")
    void skew() {
        holder.tick();
        clock.advance(Duration.ofSeconds(289));
        assertThat(holder.current()).contains("adm-1");
        clock.advance(Duration.ofSeconds(1));
        assertThat(holder.current()).isEmpty();
    }
}
