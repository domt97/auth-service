package com.dotran.oms.auth.infrastructure.security;

import com.dotran.oms.core.security.OmsSecurity;
import com.dotran.oms.core.security.OmsSecurityProperties;
import com.dotran.oms.core.security.SecurityDenialListener;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;

/**
 * Service tokens (ADR 0009) with oms-core's {@link OmsSecurity}: two chains, settings under {@code oms.security}
 * (application.yaml). {@code /internal/**} is ENFORCE with audience {@code oms-auth-internal}. There is <b>no
 * {@code /v1} chain</b>: this service has no user endpoint, so {@code /v1/**} falls into the other chain and is denied.
 * Every other path is denied, except the actuator health and metrics on the management port
 * ({@link ManagementPortRequestMatcher}; Spring Boot applies this filter chain to the management context too).
 * Denials are counted ({@code auth.security.denied{reason}}), and so are failed key fetches
 * ({@code security.jwks.fetch.failures}), when a {@link MeterRegistry} exists (not in the {@code @WebMvcTest} slices).
 */
@Configuration(proxyBeanMethods = false)
public class SecurityConfig {

    @Bean
    @ConfigurationProperties("oms.security")
    public OmsSecurityProperties omsSecurityProperties() {
        return new OmsSecurityProperties();
    }

    @Bean
    public OmsSecurity omsSecurity(OmsSecurityProperties props, ObjectProvider<MeterRegistry> registries) {
        MeterRegistry registry = registries.getIfAvailable();
        SecurityDenialListener listener = registry == null ? SecurityDenialListener.NONE
                : new MicrometerSecurityDenialListener(registry);
        OmsSecurity security = OmsSecurity.builder(props).denialListener(listener).build();
        if (registry != null) {
            Gauge.builder("security.jwks.fetch.failures", security, OmsSecurity::keyFetchFailures)
                    .description("Failed fetches of the identity provider's signing keys in a row").register(registry);
        }
        return security;
    }

    @Bean
    @Order(1)
    public SecurityFilterChain internalChain(HttpSecurity http, OmsSecurity security) throws Exception {
        return security.internalChain(http);
    }

    @Bean
    @Order(2)
    public SecurityFilterChain otherChain(HttpSecurity http, OmsSecurity security, Environment environment)
            throws Exception {
        AndRequestMatcher actuator = new AndRequestMatcher(new ManagementPortRequestMatcher(environment),
                new OrRequestMatcher(AntPathRequestMatcher.antMatcher("/actuator/health/**"),
                        AntPathRequestMatcher.antMatcher("/actuator/metrics/**")));
        return security.otherChain(http, rules -> rules.requestMatchers(actuator).permitAll());
    }
}
