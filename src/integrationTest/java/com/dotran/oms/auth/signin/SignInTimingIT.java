package com.dotran.oms.auth.signin;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.distribution.ValueAtPercentile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.dotran.oms.auth.signin.SignInContainers.HTTP;
import static com.dotran.oms.auth.signin.SignInContainers.PASSWORD;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Measures the refused paths (the timing floor, CLAUDE.md *Sign-in*): unknown handle and wrong password (outcome {@code invalid}),
 * platform admin ({@code not_staff}: Keycloak hides it from oms-auth-admin) and outside staff, 20 each after a warm-up.
 * The unpadded time comes from the service's own timer {@code auth.sign_in.refusal.work} (p99), the same one production
 * reports, so the test runs with a short floor. The shipped floor (application.yaml) must be at least 1.5 x the p99 of
 * the longest outcome; the numbers are printed so the floor can be set from a real environment's run.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "management.server.port=0",
        "app.auth.sign-in.floor=PT0.4S",
        "app.limiter.max-attempts=1000"
})
@DisplayName("Sign-in timing")
class SignInTimingIT {

    private static final int SAMPLES = 20;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        SignInContainers.properties(registry);
    }

    @LocalServerPort
    int port;
    @Autowired
    MeterRegistry meters;

    /** The default of {@code app.auth.sign-in.floor} in the shipped application.yaml. */
    private static Duration shippedFloor() throws Exception {
        String yaml = new String(new ClassPathResource("application.yaml").getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        Matcher m = Pattern.compile("floor: \\$\\{AUTH_SIGN_IN_FLOOR:([^}]+)}").matcher(yaml);
        assertThat(m.find()).as("app.auth.sign-in.floor in application.yaml").isTrue();
        return Duration.parse(m.group(1));
    }

    private int call(String gateway, String handle, String password) throws Exception {
        HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port
                        + "/internal/v1/auth/sign-ins")).header("Authorization", "Bearer " + gateway)
                .header("Content-Type", "application/json").header("X-Oms-Client-Ip", "192.0.2.50")
                .POST(HttpRequest.BodyPublishers.ofString("{\"username\":\"" + handle + "\",\"password\":\"" + password
                        + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
        return r.statusCode();
    }

    private double p99Millis(String outcome) {
        Timer timer = meters.find("auth.sign_in.refusal.work").tag("outcome", outcome).timer();
        assertThat(timer).as("timer for " + outcome).isNotNull();
        for (ValueAtPercentile v : timer.takeSnapshot().percentileValues()) {
            if (v.percentile() == 0.99) {
                return v.value(TimeUnit.MILLISECONDS);
            }
        }
        throw new AssertionError("no p99 for " + outcome);
    }

    @Test
    @DisplayName("1.5 x p99 of the longest refused outcome stays under the shipped floor")
    void floorCoversTheLongestPath() throws Exception {
        String gateway = SignInContainers.gatewayToken();
        SignInContainers.user("it.timing.outside", true, false, null);
        // its own user: wrong passwords here must not bring a shared account near Keycloak's lockout (30)
        SignInContainers.user("it.timing.staff", true, true, null);
        Map<String, String[]> paths = new LinkedHashMap<>();
        paths.put("unknown handle", new String[]{"it.timing.nobody", PASSWORD});
        paths.put("wrong password", new String[]{"it.timing.staff", "wrong-password"});
        paths.put("platform admin", new String[]{"platform.admin", PASSWORD});
        paths.put("outside staff", new String[]{"it.timing.outside", PASSWORD});

        // wait for the scheduler's admin token, then warm up
        for (int i = 0; i < 100 && call(gateway, "platform.admin", PASSWORD) == 503; i++) {
            Thread.sleep(200);
        }
        for (String[] p : paths.values()) {
            for (int i = 0; i < 3; i++) {
                call(gateway, p[0], p[1]);
            }
        }
        for (String[] p : paths.values()) {
            for (int i = 0; i < SAMPLES; i++) {
                assertThat(call(gateway, p[0], p[1])).isEqualTo(401);
            }
        }

        double longest = 0;
        for (String outcome : new String[]{"invalid", "not_staff"}) {
            double p99 = p99Millis(outcome);
            System.out.printf("SignInTimingIT %-10s p99=%6.1f ms%n", outcome, p99);
            longest = Math.max(longest, p99);
        }
        io.micrometer.core.instrument.Counter cut = meters.find("auth.sign_in").tag("outcome", "check_unavailable")
                .counter();
        assertThat(cut == null ? 0 : cut.count()).as("no account read was cut (it would leave the measured p99)")
                .isZero();
        assertThat(meters.find("auth.sign_in").tag("outcome", "not_staff").counter()).as("the lookup works")
                .isNotNull();
        assertThat(Duration.ofNanos((long) (longest * 1.5 * 1_000_000))).as("1.5 x p99 of the longest outcome")
                .isLessThanOrEqualTo(shippedFloor());
    }
}
