package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.micrometer.tagged.TaggedCircuitBreakerMetrics;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.time.Clock;
import java.time.Duration;

/**
 * The Keycloak adapter and its two circuit breakers (resilience4j; count-based window 20, minimum 10 calls, 50 %
 * failures, open 10 s, 3 calls half-open, slow calls not counted):
 * <ul>
 *   <li>{@code keycloak-token}: password grant (PR 1b), refresh and logout. {@code invalid_grant} is a success.</li>
 *   <li>{@code keycloak-admin}: only the scheduled admin-token fetches, never a per-request call.</li>
 * </ul>
 * Breaker states are metrics ({@code resilience4j.circuitbreaker.state{name}}).
 */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
@EnableConfigurationProperties(KeycloakProperties.class)
public class KeycloakConfig {

    static final String TOKEN_BREAKER = "keycloak-token";
    static final String ADMIN_BREAKER = "keycloak-admin";
    static final Duration OPEN_FOR = Duration.ofSeconds(10);

    @Bean
    CircuitBreakerRegistry keycloakBreakers(MeterRegistry meterRegistry) {
        CircuitBreakerConfig config = CircuitBreakerConfig.custom()
                .slidingWindowType(CircuitBreakerConfig.SlidingWindowType.COUNT_BASED)
                .slidingWindowSize(20)
                .minimumNumberOfCalls(10)
                .failureRateThreshold(50)
                .waitDurationInOpenState(OPEN_FOR)
                .permittedNumberOfCallsInHalfOpenState(3)
                .slowCallRateThreshold(100)
                .slowCallDurationThreshold(Duration.ofSeconds(60))
                .build();
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(config);
        registry.circuitBreaker(TOKEN_BREAKER);
        registry.circuitBreaker(ADMIN_BREAKER);
        TaggedCircuitBreakerMetrics.ofCircuitBreakerRegistry(registry).bindTo(meterRegistry);
        return registry;
    }

    @Bean
    KeycloakHttp keycloakHttp(KeycloakProperties props) {
        props.validate();
        return new KeycloakHttp(props);
    }

    @Bean
    KeycloakCallMetrics keycloakCallMetrics(MeterRegistry registry) {
        return new KeycloakCallMetrics(registry);
    }

    @Bean
    IdentityProvider keycloakIdentityProvider(KeycloakProperties props, KeycloakHttp http, ObjectMapper json,
                                              CircuitBreakerRegistry breakers, KeycloakCallMetrics metrics) {
        return new KeycloakIdentityProvider(props, http, new KeycloakErrorMapper(json), new TokenResponseParser(json),
                breakers.circuitBreaker(TOKEN_BREAKER), OPEN_FOR, metrics);
    }

    @Bean
    AdminTokenHolder adminTokenHolder(KeycloakProperties props, KeycloakHttp http, ObjectMapper json,
                                      CircuitBreakerRegistry breakers, KeycloakCallMetrics metrics, Clock clock,
                                      MeterRegistry registry) {
        AdminTokenHolder holder = new AdminTokenHolder(props, http, new KeycloakErrorMapper(json),
                new TokenResponseParser(json), breakers.circuitBreaker(ADMIN_BREAKER), metrics, clock);
        Gauge.builder("auth.admin_token.valid", holder, AdminTokenHolder::validGauge)
                .description("1 while a valid admin token is held (sign-in answers 503 without one)")
                .register(registry);
        return holder;
    }

    @Bean
    AccountDirectory keycloakAccountDirectory(KeycloakProperties props, KeycloakHttp http, ObjectMapper json,
                                              AdminTokenHolder holder, KeycloakCallMetrics metrics) {
        return new KeycloakAccountDirectory(props, http, new KeycloakErrorMapper(json), holder, metrics, json);
    }
}
