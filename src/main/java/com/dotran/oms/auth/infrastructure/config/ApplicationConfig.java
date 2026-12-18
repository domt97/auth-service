package com.dotran.oms.auth.infrastructure.config;

import com.dotran.oms.auth.application.AuthBudgets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.time.Duration;

/** The clock and the request budgets of the use cases ({@code app.auth.budget.*}). */
@Configuration(proxyBeanMethods = false)
public class ApplicationConfig {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    AuthBudgets authBudgets(@Value("${app.auth.budget.refresh:PT4S}") Duration refresh,
                            @Value("${app.auth.budget.sign-out:PT3S}") Duration signOut) {
        return new AuthBudgets(refresh, signOut);
    }
}
