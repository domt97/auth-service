package com.dotran.oms.auth.infrastructure.metrics;

import com.dotran.oms.auth.application.port.out.AuthMetrics;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

import java.util.Locale;

/** {@code auth.refresh{outcome}} and {@code auth.sign_out{outcome}}. */
@Component
public class MicrometerAuthMetrics implements AuthMetrics {

    static final String REFRESH = "auth.refresh";
    static final String SIGN_OUT = "auth.sign_out";

    private final MeterRegistry registry;

    public MicrometerAuthMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    @Override
    public void refresh(Outcome outcome) {
        count(REFRESH, outcome);
    }

    @Override
    public void signOut(Outcome outcome) {
        count(SIGN_OUT, outcome);
    }

    private void count(String name, Outcome outcome) {
        Counter.builder(name).tag("outcome", outcome.name().toLowerCase(Locale.ROOT)).register(registry).increment();
    }
}
