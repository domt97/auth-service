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
            "org.apache.tomcat",
            "org.apache.catalina",
            "org.apache.coyote",
            "sun.net.www.protocol.http.HttpURLConnection",
            "jdk.httpclient.HttpClient",
            "jdk.internal.httpclient.debug"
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
    @DisplayName("request logging off, request details off, parse errors never quote the body")
    void noBodyLogging() {
        runner.run(context -> {
            Environment env = context.getEnvironment();
            assertThat(env.getProperty("app.logging.http.enabled")).isEqualTo("false");
            assertThat(env.getProperty("spring.mvc.log-request-details")).isEqualTo("false");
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
}
