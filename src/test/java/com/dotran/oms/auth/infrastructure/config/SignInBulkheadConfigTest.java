package com.dotran.oms.auth.infrastructure.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("Sign-in bulkhead settings")
class SignInBulkheadConfigTest {

    @Test
    @DisplayName("max-concurrent must stay below Tomcat's worker threads (the defaults 100 and 200 pass)")
    void belowWorkerThreads() {
        assertThatCode(() -> ApplicationConfig.requireBelowWorkerThreads(100, 200)).doesNotThrowAnyException();
        assertThatThrownBy(() -> ApplicationConfig.requireBelowWorkerThreads(200, 200))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("server.tomcat.threads.max");
        assertThatThrownBy(() -> new ApplicationConfig().signInBulkhead(250, 200))
                .isInstanceOf(IllegalStateException.class);
    }
}
