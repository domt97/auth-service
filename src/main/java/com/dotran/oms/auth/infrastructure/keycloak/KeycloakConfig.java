package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.service.ChangePasswordService;
import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.exception.GrantNotSentException;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.application.port.out.SignInAvailability;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.github.resilience4j.micrometer.tagged.TaggedCircuitBreakerMetrics;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.time.Clock;
import java.time.Duration;

/**
 * The Keycloak adapter and its four circuit breakers (resilience4j; count-based window 20, minimum 10 calls, 50 %
 * failures, open 10 s, 3 calls half-open, slow calls not counted):
 * <ul>
 *   <li>{@code keycloak-token}: password grant, refresh and logout (not the logout of a refused sign-in).
 *       {@code invalid_grant} is a success.</li>
 *   <li>{@code keycloak-admin}: only the scheduled admin-token fetches, never a per-request call.</li>
 *   <li>{@code keycloak-sign-up}: the admin create of sign-up (anyone with the sign-up form reaches it).</li>
 *   <li>{@code keycloak-account}: admin writes on a signed-in user's account (sign out everywhere, the password
 *       reset).</li>
 * </ul>
 * The last two are recorded by hand ({@link KeycloakAccountAdmin}) and never read by sign-in's availability: account
 * actions must not make sign-in answer 503, and failing sign-ups must not block sign-out-everywhere (ADR 0009).
 * Breaker states are metrics ({@code resilience4j.circuitbreaker.state{name}}).
 */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
@EnableConfigurationProperties(KeycloakProperties.class)
public class KeycloakConfig {

    static final String TOKEN_BREAKER = "keycloak-token";
    static final String ADMIN_BREAKER = "keycloak-admin";
    static final String SIGN_UP_BREAKER = "keycloak-sign-up";
    static final String ACCOUNT_BREAKER = "keycloak-account";
    static final Duration OPEN_FOR = Duration.ofSeconds(10);

    /**
     * The shipped breaker settings. {@code automaticTransitionFromOpenToHalfOpenEnabled}: sign-in's step 2 only reads
     * the state and never asks a breaker for permission, so without it an OPEN breaker would stay OPEN (and sign-in at
     * 503) until a refresh or sign-out happened to ask (review of PR 1b, round 1).
     */
    static CircuitBreakerConfig breakerConfig(Duration openFor) {
        return CircuitBreakerConfig.custom()
                .slidingWindowType(CircuitBreakerConfig.SlidingWindowType.COUNT_BASED)
                .slidingWindowSize(20)
                .minimumNumberOfCalls(10)
                .failureRateThreshold(50)
                .waitDurationInOpenState(openFor)
                .automaticTransitionFromOpenToHalfOpenEnabled(true)
                .permittedNumberOfCallsInHalfOpenState(3)
                .slowCallRateThreshold(100)
                .slowCallDurationThreshold(Duration.ofSeconds(60))
                // nothing was sent (a NO_TIME_LEFT found inside the breaker): not an outcome of Keycloak's
                .ignoreExceptions(GrantNotSentException.class)
                .build();
    }

    @Bean
    CircuitBreakerRegistry keycloakBreakers(MeterRegistry meterRegistry) {
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(breakerConfig(OPEN_FOR));
        registry.circuitBreaker(TOKEN_BREAKER);
        registry.circuitBreaker(ADMIN_BREAKER);
        registry.circuitBreaker(SIGN_UP_BREAKER);
        registry.circuitBreaker(ACCOUNT_BREAKER);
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

    @Bean
    AccountAdmin keycloakAccountAdmin(KeycloakProperties props, KeycloakHttp http, ObjectMapper json,
                                      AdminTokenHolder holder, CircuitBreakerRegistry breakers,
                                      KeycloakCallMetrics metrics, AuthBudgets budgets) {
        requireAccountBudgets(budgets, props.getMinimumLeft());
        return new KeycloakAccountAdmin(props, http, new KeycloakErrorMapper(json), holder,
                breakers.circuitBreaker(SIGN_UP_BREAKER), breakers.circuitBreaker(ACCOUNT_BREAKER), OPEN_FOR, metrics,
                json);
    }

    @Bean
    SignInAvailability keycloakSignInAvailability(KeycloakProperties props, CircuitBreakerRegistry breakers,
                                                  AdminTokenHolder holder, Clock clock, AuthBudgets budgets,
                                                  @Value("${app.auth.sign-in.floor:PT1S}") Duration floor,
                                                  @Value("${app.auth.sign-in.check-margin:PT0.1S}")
                                                  Duration checkMargin) {
        requireSignInBudget(budgets.signIn(), floor, checkMargin, props.getMinimumLeft());
        return new KeycloakSignInAvailability(breakers.circuitBreaker(TOKEN_BREAKER),
                breakers.circuitBreaker(ADMIN_BREAKER), holder, OPEN_FOR, clock);
    }

    /** Checked once at startup: below the minimum every account action would answer 503 without calling Keycloak. */
    static void requireAccountBudgets(AuthBudgets budgets, Duration minimumLeft) {
        if (budgets.signUp().compareTo(minimumLeft) < 0) {
            throw new IllegalStateException("app.auth.budget.sign-up is below app.keycloak.minimum-left");
        }
        if (budgets.signOutEverywhere().compareTo(minimumLeft) < 0) {
            throw new IllegalStateException("app.auth.budget.sign-out-everywhere is below app.keycloak.minimum-left");
        }
        // the account read (two GETs) and the current-password grant, then the time change password keeps for the
        // reset, one sign-out try and the new grant, each needing minimum-left and the 1 s reserve between them
        if (ChangePasswordService.BEFORE_RESET.compareTo(minimumLeft.multipliedBy(3).plusSeconds(2)) < 0) {
            throw new IllegalStateException("app.keycloak.minimum-left leaves change password's reset no time");
        }
        if (budgets.password().compareTo(minimumLeft.multipliedBy(3).plus(ChangePasswordService.BEFORE_RESET)) < 0) {
            throw new IllegalStateException("app.auth.budget.password is too small for the read, the grant and 7 s");
        }
    }

    /**
     * Checked once at startup (every request starts with the full budget): the sign-in budget holds the minimum for the
     * grant and the account read, and the floor minus the check margin holds the minimum for the read (otherwise every
     * account read would be cut and no staff member could sign in).
     */
    static void requireSignInBudget(Duration signIn, Duration floor, Duration checkMargin, Duration minimumLeft) {
        if (signIn.compareTo(minimumLeft.multipliedBy(2)) < 0) {
            throw new IllegalStateException("app.auth.budget.sign-in is too small for the grant and the account read");
        }
        if (floor.minus(checkMargin).compareTo(minimumLeft) < 0) {
            throw new IllegalStateException("app.auth.sign-in.floor minus app.auth.sign-in.check-margin leaves the "
                    + "account read less than app.keycloak.minimum-left");
        }
    }
}
