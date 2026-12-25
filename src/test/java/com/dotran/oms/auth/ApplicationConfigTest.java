package com.dotran.oms.auth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.Environment;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The committed application.yaml, loaded the way Spring Boot loads it (no beans). Passwords and tokens pass through
 * this service (ADR 0009), so the settings that keep them out of the logs are checked in {@code ./gradlew test}.
 */
@DisplayName("application.yaml")
class ApplicationConfigTest {

    /** Loggers that log bodies, arguments or headers below INFO; each must stay pinned at INFO. */
    static final String[] PINNED = {
            "org.springframework.web.client",
            "org.springframework.web.servlet.mvc.method.annotation",
            "org.springframework.web.servlet.mvc.method.annotation.ExceptionHandlerExceptionResolver",
            "org.springframework.http",
            "org.springframework.web.HttpLogging",
            "org.springframework.web.method.HandlerMethod",
            "org.springframework.web.servlet.DispatcherServlet",
            "org.springframework.security.web",
            "org.apache.tomcat",
            "org.apache.catalina",
            "org.apache.coyote",
            "sun.net.www.protocol.http.HttpURLConnection",
            "jdk.httpclient.HttpClient",
            "jdk.internal.httpclient.debug",
            "io.lettuce.core"
    };

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withInitializer(new ConfigDataApplicationContextInitializer());

    @Test
    @DisplayName("name, ports, graceful shutdown, no forwarded headers; actuator health and metrics only")
    void serverAndManagement() {
        runner.run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getProperty("spring.application.name")).isEqualTo("auth-service");
            assertThat(env.getProperty("server.port")).isEqualTo("8088");
            assertThat(env.getProperty("management.server.port")).isEqualTo("9088");
            assertThat(env.getProperty("management.endpoints.web.exposure.include")).isEqualTo("health,metrics");
            assertThat(env.getProperty("server.shutdown")).isEqualTo("graceful");
            assertThat(env.getProperty("server.forward-headers-strategy")).isEqualTo("none");
        });
    }

    @Test
    @DisplayName("no oms-core core profile (it would turn the API docs on and set AWS values); API docs off")
    void noCoreProfileNoDocs() {
        runner.run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getActiveProfiles()).doesNotContain("core");
            assertThat(env.getProperty("spring.profiles.include")).isNull();
            assertThat(env.getProperty("aws.region")).isNull();
            assertThat(env.getProperty("springdoc.api-docs.enabled")).isEqualTo("false");
            assertThat(env.getProperty("springdoc.swagger-ui.enabled")).isEqualTo("false");
        });
    }

    @Test
    @DisplayName("request logging off, request details off, form filter off, parse errors never quote the whole body")
    void noBodyLogging() {
        runner.run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getProperty("app.logging.http.enabled")).isEqualTo("false");
            assertThat(env.getProperty("spring.mvc.log-request-details")).isEqualTo("false");
            assertThat(env.getProperty("spring.mvc.formcontent.filter.enabled")).isEqualTo("false");
            assertThat(env.getProperty("spring.jackson.parser.include-source-in-location")).isEqualTo("false");
        });
    }

    @Test
    @DisplayName("every body-, argument- or header-logging logger is pinned at INFO")
    void pins() {
        runner.run(context -> {
            Map<String, String> levels = Binder.get(context.getEnvironment())
                    .bind("logging.level", Bindable.mapOf(String.class, String.class)).get();
            for (String logger : PINNED) {
                assertThat(levels).as(logger).containsEntry(logger, "INFO");
            }
        });
    }

    @Test
    @DisplayName("localdev changes only the Keycloak address")
    void localdev() {
        runner.withPropertyValues("spring.profiles.active=localdev").run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getProperty("app.logging.http.enabled")).isEqualTo("false");
            assertThat(env.getProperty("springdoc.api-docs.enabled")).isEqualTo("false");
            assertThat(env.getProperty("oms.security.issuer-uri")).isEqualTo("http://localhost:8180/realms/oms");
        });
    }

    @Test
    @DisplayName("sign-in: budget 5 s, floor 1 s, check margin 0.1 s, at most 100 at a time, Tomcat thread metrics; limiter 5 per 15 min, key secret without a default")
    void signIn() {
        runner.run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getProperty("app.auth.budget.sign-in")).isEqualTo("PT5S");
            assertThat(env.getProperty("app.auth.budget.sign-up")).isEqualTo("PT6S");
            assertThat(env.getProperty("app.auth.budget.sign-out-everywhere")).isEqualTo("PT4S");
            assertThat(env.getProperty("app.auth.sign-in.floor")).isEqualTo("PT1S");
            assertThat(env.getProperty("app.auth.sign-in.check-margin")).isEqualTo("PT0.1S");
            assertThat(env.getProperty("app.auth.sign-in.max-concurrent")).isEqualTo("100");
            assertThat(env.getProperty("server.tomcat.mbeanregistry.enabled")).isEqualTo("true");
            assertThat(env.getProperty("app.limiter.max-attempts")).isEqualTo("5");
            assertThat(env.getProperty("app.limiter.window")).isEqualTo("PT15M");
            assertThat(env.getProperty("app.limiter.key-secret")).isEmpty();
        });
        runner.withPropertyValues("spring.profiles.active=localdev").run(context ->
                assertThat(context.getEnvironment().getProperty("app.limiter.key-secret")).hasSizeGreaterThanOrEqualTo(32));
    }

    @Test
    @DisplayName("Redis: short timeouts, no repositories, no health check (the counter fails open)")
    void redis() {
        runner.run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getProperty("spring.data.redis.timeout")).isEqualTo("200ms");
            assertThat(env.getProperty("spring.data.redis.connect-timeout")).isEqualTo("500ms");
            assertThat(env.getProperty("spring.data.redis.repositories.enabled")).isEqualTo("false");
            assertThat(env.getProperty("management.health.redis.enabled")).isEqualTo("false");
        });
    }
}
