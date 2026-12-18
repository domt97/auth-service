package com.dotran.oms.auth.infrastructure.keycloak;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * {@code auth.keycloak.call{op,outcome}} for every Keycloak call and {@code auth.keycloak.misconfigured{op}} (alert on
 * any). Tags are fixed words.
 */
class KeycloakCallMetrics {

    static final String CALL = "auth.keycloak.call";
    static final String MISCONFIGURED = "auth.keycloak.misconfigured";

    private final MeterRegistry registry;

    KeycloakCallMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    void call(String op, String outcome) {
        Counter.builder(CALL).tag("op", op).tag("outcome", outcome)
                .description("Keycloak calls by operation and outcome").register(registry).increment();
    }

    void misconfigured(String op) {
        Counter.builder(MISCONFIGURED).tag("op", op)
                .description("Keycloak answers that mean this service's configuration is wrong")
                .register(registry).increment();
    }
}
