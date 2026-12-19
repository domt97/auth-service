package com.dotran.oms.auth.infrastructure.limiter;

import io.lettuce.core.ClientOptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Lettuce client options the shipped application builds: Spring Boot's (connect timeout from application.yaml,
 * command timeouts enabled) plus REJECT_COMMANDS. A customizer that replaced Boot's options would drop the connect
 * timeout to Lettuce's 10 s, and a black-holed Redis would then hold every sign-in (review of PR 1b, round 1).
 */
@SpringBootTest(properties = {
        "app.keycloak.base-url=http://127.0.0.1:9",
        "app.keycloak.token-client.secret=test-token-secret",
        "app.keycloak.admin-client.secret=test-admin-secret",
        "app.limiter.key-secret=test-limiter-key-0123456789abcdefghij",
        "oms.security.issuer-uri=http://idp.invalid/realms/oms",
        "oms.security.jwk-set-uri=http://idp.invalid/realms/oms/certs"
})
@DisplayName("Lettuce client options")
class LettuceOptionsTest {

    @Autowired
    private LettuceConnectionFactory factory;

    @Test
    @DisplayName("connect timeout 500 ms, command timeout 200 ms, timeouts enabled, commands rejected while disconnected")
    void options() {
        ClientOptions options = factory.getClientConfiguration().getClientOptions().orElseThrow();
        assertThat(options.getSocketOptions().getConnectTimeout()).isEqualTo(Duration.ofMillis(500));
        assertThat(options.getTimeoutOptions().isTimeoutCommands()).isTrue();
        assertThat(options.getDisconnectedBehavior()).isEqualTo(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS);
        assertThat(factory.getClientConfiguration().getCommandTimeout()).isEqualTo(Duration.ofMillis(200));
    }
}
