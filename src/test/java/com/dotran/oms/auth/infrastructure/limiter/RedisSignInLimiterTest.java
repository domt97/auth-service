package com.dotran.oms.auth.infrastructure.limiter;

import com.dotran.oms.auth.application.port.out.SignInLimiter.Attempt;
import com.dotran.oms.auth.application.port.out.SignInLimiter.LimiterUnavailableException;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("RedisSignInLimiter")
class RedisSignInLimiterTest {

    private static final String SECRET = "limiter-key-0123456789abcdefghijklmn";

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);

    private static LimiterProperties props(String secret) {
        LimiterProperties p = new LimiterProperties();
        p.setKeySecret(secret);
        return p;
    }

    private final RedisSignInLimiter limiter = new RedisSignInLimiter(redis, props(SECRET));

    @Test
    @DisplayName("key: prefix + base64url HMAC; neither the handle nor the address readable; stable; per (handle, address)")
    void key() {
        String key = limiter.key(Handle.parse("owner"), ClientIp.parse("203.0.113.7"));
        assertThat(key).startsWith("oms:auth:signin:").matches("oms:auth:signin:[A-Za-z0-9_-]{43}")
                .doesNotContain("owner").doesNotContain("203.0.113");
        assertThat(limiter.key(Handle.parse("OWNER"), ClientIp.parse("203.0.113.7"))).isEqualTo(key);
        assertThat(limiter.key(Handle.parse("owner"), ClientIp.parse("203.0.113.8"))).isNotEqualTo(key);
        assertThat(limiter.key(Handle.parse("manager"), ClientIp.parse("203.0.113.7"))).isNotEqualTo(key);
        assertThat(new RedisSignInLimiter(redis, props(SECRET + "x"))
                .key(Handle.parse("owner"), ClientIp.parse("203.0.113.7"))).as("another secret").isNotEqualTo(key);
        assertThat(limiter.key(Handle.parse("owner"), ClientIp.parse("2001:db8:0:1::5")))
                .as("one /64, one counter")
                .isEqualTo(limiter.key(Handle.parse("owner"), ClientIp.parse("2001:db8:0:1:ffff::1")));
    }

    @Test
    @DisplayName("count: the script with the window in ms; count and PTTL back")
    @SuppressWarnings("unchecked")
    void count() {
        when(redis.execute(eq(RedisSignInLimiter.SCRIPT), anyList(), eq("900000"))).thenReturn(List.of(3L, 120_000L));
        assertThat(limiter.count(Handle.parse("owner"), ClientIp.parse("203.0.113.7")))
                .isEqualTo(new Attempt(3, Duration.ofSeconds(120)));
    }

    @Test
    @DisplayName("any Redis error or odd answer → LimiterUnavailableException (the caller fails open)")
    @SuppressWarnings("unchecked")
    void failures() {
        when(redis.execute(any(org.springframework.data.redis.core.script.RedisScript.class), anyList(), anyString()))
                .thenThrow(new RedisConnectionFailureException("down"));
        assertThatThrownBy(() -> limiter.count(Handle.parse("owner"), ClientIp.parse("203.0.113.7")))
                .isInstanceOf(LimiterUnavailableException.class).hasNoCause();
        when(redis.delete(anyString())).thenThrow(new RedisConnectionFailureException("down"));
        assertThatThrownBy(() -> limiter.reset(Handle.parse("owner"), ClientIp.parse("203.0.113.7")))
                .isInstanceOf(LimiterUnavailableException.class);
    }

    @Test
    @DisplayName("release runs the guarded DECR on the key; a Redis error → LimiterUnavailableException")
    @SuppressWarnings("unchecked")
    void release() {
        String key = limiter.key(Handle.parse("owner"), ClientIp.parse("203.0.113.7"));
        limiter.release(Handle.parse("owner"), ClientIp.parse("203.0.113.7"));
        verify(redis).execute(RedisSignInLimiter.RELEASE, List.of(key));
        when(redis.execute(eq(RedisSignInLimiter.RELEASE), anyList())).thenThrow(new RedisConnectionFailureException("x"));
        assertThatThrownBy(() -> limiter.release(Handle.parse("owner"), ClientIp.parse("203.0.113.7")))
                .isInstanceOf(LimiterUnavailableException.class);
    }

    @Test
    @DisplayName("reset deletes the key")
    void reset() {
        limiter.reset(Handle.parse("owner"), ClientIp.parse("203.0.113.7"));
        verify(redis).delete(limiter.key(Handle.parse("owner"), ClientIp.parse("203.0.113.7")));
    }

    @Test
    @DisplayName("a missing or short key secret stops the startup, naming the setting only")
    void secretRequired() {
        assertThatThrownBy(() -> new RedisSignInLimiter(redis, props(null))).hasMessageContaining("app.limiter.key-secret");
        assertThatThrownBy(() -> new RedisSignInLimiter(redis, props("short-secret-value")))
                .hasMessageContaining("app.limiter.key-secret").hasMessageNotContaining("short-secret-value");
    }
}
