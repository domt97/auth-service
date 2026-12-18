package com.dotran.oms.auth.infrastructure.security;

import com.dotran.oms.core.security.SecurityDenialListener;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;

/**
 * Counts the requests the security chains turn away: {@code auth.security.denied{reason}}. The only tag is the
 * reason (MISSING_TOKEN, INVALID_TOKEN, FORBIDDEN, KEYS_UNAVAILABLE): never a path, id or user.
 */
public class MicrometerSecurityDenialListener implements SecurityDenialListener {

    static final String DENIED = "auth.security.denied";

    private final MeterRegistry registry;

    public MicrometerSecurityDenialListener(MeterRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void denied(DenialReason reason, String method, String path) {
        Counter.builder(DENIED).tag("reason", reason.name())
                .description("Requests turned away by the security chains").register(registry).increment();
    }
}
