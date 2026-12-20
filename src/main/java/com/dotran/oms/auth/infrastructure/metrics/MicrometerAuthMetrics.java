package com.dotran.oms.auth.infrastructure.metrics;

import com.dotran.oms.auth.application.port.out.AuthMetrics;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * {@code auth.refresh{outcome}}, {@code auth.sign_out{outcome}}, {@code auth.sign_in{outcome}},
 * {@code auth.limiter.unavailable}, {@code auth.sign_in.floor_overrun}, {@code auth.session.end.failed},
 * {@code auth.sign_in.refusal.work{outcome}} (timer, p50/p99), {@code auth.sign_up{outcome}},
 * {@code auth.sign_out_everywhere{outcome}}.
 */
@Component
public class MicrometerAuthMetrics implements AuthMetrics {

    static final String REFRESH = "auth.refresh";
    static final String SIGN_OUT = "auth.sign_out";
    static final String SIGN_IN = "auth.sign_in";
    static final String LIMITER_UNAVAILABLE = "auth.limiter.unavailable";
    static final String FLOOR_OVERRUN = "auth.sign_in.floor_overrun";
    static final String SESSION_END_FAILED = "auth.session.end.failed";
    static final String REFUSAL_WORK = "auth.sign_in.refusal.work";
    static final String SIGN_UP = "auth.sign_up";
    static final String SIGN_OUT_EVERYWHERE = "auth.sign_out_everywhere";
    static final String PASSWORD_CHANGE = "auth.password_change";
    static final String PASSWORD_SIGN_OUT_FAILED = "auth.password.sign_out_failed";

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

    @Override
    public void signIn(SignInOutcome outcome) {
        Counter.builder(SIGN_IN).tag("outcome", outcome.name().toLowerCase(Locale.ROOT)).register(registry).increment();
    }

    @Override
    public void limiterUnavailable() {
        registry.counter(LIMITER_UNAVAILABLE).increment();
    }

    @Override
    public void floorOverrun() {
        registry.counter(FLOOR_OVERRUN).increment();
    }

    @Override
    public void sessionEndFailed() {
        registry.counter(SESSION_END_FAILED).increment();
    }

    @Override
    public void refusalWork(SignInOutcome outcome, java.time.Duration work) {
        io.micrometer.core.instrument.Timer.builder(REFUSAL_WORK)
                .tag("outcome", outcome.name().toLowerCase(Locale.ROOT))
                .publishPercentiles(0.5, 0.99)
                .description("Time a refused sign-in took before the floor padded it")
                .register(registry).record(work);
    }

    @Override
    public void signUp(SignUpOutcome outcome) {
        tagged(SIGN_UP, outcome.name());
    }

    @Override
    public void signOutEverywhere(SignOutEverywhereOutcome outcome) {
        tagged(SIGN_OUT_EVERYWHERE, outcome.name());
    }

    @Override
    public void passwordChange(PasswordChangeOutcome outcome) {
        tagged(PASSWORD_CHANGE, outcome.name());
    }

    @Override
    public void passwordSignOutFailed() {
        registry.counter(PASSWORD_SIGN_OUT_FAILED).increment();
    }

    private void tagged(String name, String outcome) {
        Counter.builder(name).tag("outcome", outcome.toLowerCase(Locale.ROOT)).register(registry).increment();
    }

    private void count(String name, Outcome outcome) {
        Counter.builder(name).tag("outcome", outcome.name().toLowerCase(Locale.ROOT)).register(registry).increment();
    }
}
