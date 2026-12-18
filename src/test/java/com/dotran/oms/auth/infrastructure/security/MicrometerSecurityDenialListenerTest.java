package com.dotran.oms.auth.infrastructure.security;

import com.dotran.oms.core.security.SecurityDenialListener.DenialReason;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("MicrometerSecurityDenialListener")
class MicrometerSecurityDenialListenerTest {

    @Test
    @DisplayName("auth.security.denied{reason}: the reason is the only tag, never the path or method")
    void counts() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        MicrometerSecurityDenialListener listener = new MicrometerSecurityDenialListener(registry);
        listener.denied(DenialReason.MISSING_TOKEN, "GET", "/internal/v1/auth/refreshes");
        listener.denied(DenialReason.MISSING_TOKEN, "POST", "/internal/v1/auth/sign-outs");
        listener.denied(DenialReason.INVALID_TOKEN, "GET", "/internal/v1/auth/refreshes");

        assertThat(registry.get("auth.security.denied").tag("reason", "MISSING_TOKEN").counter().count()).isEqualTo(2);
        assertThat(registry.get("auth.security.denied").tag("reason", "INVALID_TOKEN").counter().count()).isEqualTo(1);
        for (Meter meter : registry.getMeters()) {
            assertThat(meter.getId().getTags()).extracting(t -> t.getKey()).containsExactly("reason");
        }
    }
}
