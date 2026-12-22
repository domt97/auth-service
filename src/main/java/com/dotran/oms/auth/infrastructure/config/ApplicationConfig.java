package com.dotran.oms.auth.infrastructure.config;

import com.dotran.oms.auth.infrastructure.keycloak.KeycloakProperties;
import com.dotran.oms.auth.application.port.out.AccountAdmin;
import com.dotran.oms.auth.application.service.ChangePasswordService;
import com.dotran.oms.auth.application.port.in.ChangePasswordUseCase;
import com.dotran.oms.auth.application.AuthBudgets;
import com.dotran.oms.auth.application.CredentialFailureFloor;
import com.dotran.oms.auth.application.SignInBulkhead;
import com.dotran.oms.auth.application.port.in.SignInUseCase;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.application.port.out.IdentityProvider;
import com.dotran.oms.auth.application.port.out.SignInAvailability;
import com.dotran.oms.auth.application.port.out.SignInLimiter;
import com.dotran.oms.auth.application.service.SignInService;
import com.dotran.oms.auth.infrastructure.limiter.LimiterProperties;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;

/**
 * The clock, the request budgets ({@code app.auth.budget.*}) and sign-in with its settings
 * ({@code app.auth.sign-in.*}: the floor and the margin the account check keeps before its end), and the executor that
 * ends refused sessions after the answer.
 */
@Configuration(proxyBeanMethods = false)
public class ApplicationConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    AuthBudgets authBudgets(@Value("${app.auth.budget.refresh:PT4S}") Duration refresh,
                            @Value("${app.auth.budget.sign-out:PT3S}") Duration signOut,
                            @Value("${app.auth.budget.sign-in:PT5S}") Duration signIn,
                            @Value("${app.auth.budget.sign-up:PT6S}") Duration signUp,
                            @Value("${app.auth.budget.sign-out-everywhere:PT4S}") Duration signOutEverywhere,
                            @Value("${app.auth.budget.password:PT12S}") Duration password) {
        return new AuthBudgets(refresh, signOut, signIn, signUp, signOutEverywhere, password);
    }

    /**
     * Ends refused sign-ins' sessions after the answer (SignInService). Small and bounded: a full queue drops the task
     * (WARN + {@code auth.session.end.failed}; the session then ends at Keycloak's idle timeout, its refresh token
     * never left the service). Pending tasks finish on shutdown (at most 5 s). The MDC (request id) is carried over.
     */
    @Bean
    ThreadPoolTaskExecutor sessionEndExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setThreadNamePrefix("session-end-");
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(2);
        executor.setQueueCapacity(200);
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(5);
        executor.setTaskDecorator(task -> {
            Map<String, String> mdc = MDC.getCopyOfContextMap();
            return () -> {
                if (mdc != null) {
                    MDC.setContextMap(mdc);
                }
                try {
                    task.run();
                } finally {
                    MDC.clear();
                }
            };
        });
        return executor;
    }

    @Bean
    CredentialFailureFloor credentialFailureFloor(@Value("${app.auth.sign-in.floor:PT1S}") Duration floor, Clock clock,
                                                  AuthMetrics metrics) {
        return new CredentialFailureFloor(floor, clock, d -> Thread.sleep(d.toMillis(), d.toNanosPart() % 1_000_000),
                metrics);
    }

    @Bean
    ChangePasswordUseCase changePasswordService(AccountDirectory accounts, AccountAdmin admin, IdentityProvider idp,
                                                SignInLimiter limiter, AuditLog audit, AuthMetrics metrics,
                                                AuthBudgets budgets, LimiterProperties limits,
                                                KeycloakProperties keycloak, ThreadPoolTaskExecutor sessionEndExecutor,
                                                Clock clock) {
        return new ChangePasswordService(accounts, admin, idp, limiter, audit, metrics, budgets,
                limits.getMaxAttempts(), keycloak.getMinimumLeft(), sessionEndExecutor, clock);
    }

    /**
     * At most {@code max-concurrent} sign-ins at a time (ADR 0009). Must stay below Tomcat's worker threads, or a flood
     * of sign-ins could still take every thread refresh and sign-out need: checked here, at startup.
     */
    @Bean
    SignInBulkhead signInBulkhead(@Value("${app.auth.sign-in.max-concurrent:100}") int maxConcurrent,
                                  @Value("${server.tomcat.threads.max:200}") int workerThreads) {
        requireBelowWorkerThreads(maxConcurrent, workerThreads);
        return new SignInBulkhead(maxConcurrent);
    }

    static void requireBelowWorkerThreads(int maxConcurrent, int workerThreads) {
        if (maxConcurrent >= workerThreads) {
            throw new IllegalStateException("app.auth.sign-in.max-concurrent (" + maxConcurrent
                    + ") must be below server.tomcat.threads.max (" + workerThreads
                    + "): refresh and sign-out need threads a sign-in flood cannot take");
        }
    }

    @Bean
    SignInUseCase signInService(SignInAvailability availability, SignInLimiter limiter, IdentityProvider idp,
                                AccountDirectory accounts, AuditLog audit, AuthMetrics metrics,
                                CredentialFailureFloor floor, SignInBulkhead bulkhead, AuthBudgets budgets,
                                LimiterProperties limits,
                                @Value("${app.auth.sign-in.check-margin:PT0.1S}") Duration checkMargin,
                                ThreadPoolTaskExecutor sessionEndExecutor, Clock clock) {
        return new SignInService(availability, limiter, idp, accounts, audit, metrics, floor, bulkhead, budgets,
                checkMargin, limits.getMaxAttempts(), sessionEndExecutor, clock);
    }
}
