package com.dotran.oms.auth.infrastructure.limiter;

import com.dotran.oms.auth.application.port.out.SignInLimiter;
import io.lettuce.core.ClientOptions;
import org.springframework.boot.autoconfigure.data.redis.LettuceClientConfigurationBuilderCustomizer;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * The Redis side of the sign-in counter. Lettuce rejects commands at once while disconnected
 * ({@code REJECT_COMMANDS}) instead of queueing them past the command timeout, so a Redis outage costs a sign-in at
 * most the timeouts in application.yaml (200 ms command, 500 ms connect) and the counter fails open.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(LimiterProperties.class)
public class LimiterConfig {

    /**
     * Adds {@code REJECT_COMMANDS} to the client options Spring Boot already built (connect timeout from
     * {@code spring.data.redis.connect-timeout}, command timeouts enabled). Replacing them with a fresh
     * {@code ClientOptions} would drop the 500 ms connect timeout back to Lettuce's 10 s (review of PR 1b, round 1).
     */
    @Bean
    LettuceClientConfigurationBuilderCustomizer rejectWhileDisconnected() {
        return builder -> {
            ClientOptions current = builder.build().getClientOptions().orElseGet(ClientOptions::create);
            builder.clientOptions(current.mutate()
                    .disconnectedBehavior(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS)
                    .build());
        };
    }

    @Bean
    SignInLimiter redisSignInLimiter(StringRedisTemplate redis, LimiterProperties props) {
        return new RedisSignInLimiter(redis, props);
    }
}
