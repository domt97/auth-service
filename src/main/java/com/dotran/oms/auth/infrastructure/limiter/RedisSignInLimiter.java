package com.dotran.oms.auth.infrastructure.limiter;

import com.dotran.oms.auth.application.port.out.SignInLimiter;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

/**
 * The sign-in counter in Redis. Key {@code oms:auth:signin:} + base64url(HMAC-SHA256(key-secret, handle + "\n" +
 * address part)): neither the handle nor the address is readable in Redis. One script per attempt: {@code INCR}, then
 * {@code PEXPIRE window} when the key has no expiry (a new key, or one left without, PTTL &lt; 0), and the count and
 * the PTTL back. {@code DEL} after a successful sign-in; a guarded {@code DECR} gives an attempt back. Any Redis error
 * is a {@link LimiterUnavailableException}: the caller fails open.
 */
public class RedisSignInLimiter implements SignInLimiter {

    static final String PREFIX = "oms:auth:signin:";
    static final RedisScript<List> SCRIPT = new DefaultRedisScript<>("""
            local count = redis.call('INCR', KEYS[1])
            local ttl = redis.call('PTTL', KEYS[1])
            if ttl < 0 then
              redis.call('PEXPIRE', KEYS[1], ARGV[1])
              ttl = tonumber(ARGV[1])
            end
            return {count, ttl}
            """, List.class);
    /** DECR only an existing key above zero; the expiry stays as it was. */
    static final RedisScript<Long> RELEASE = new DefaultRedisScript<>("""
            if tonumber(redis.call('GET', KEYS[1]) or '0') > 0 then
              return redis.call('DECR', KEYS[1])
            end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final SecretKeySpec key;
    private final Duration window;

    public RedisSignInLimiter(StringRedisTemplate redis, LimiterProperties props) {
        props.validate();
        this.redis = redis;
        this.key = new SecretKeySpec(props.getKeySecret().getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        this.window = props.getWindow();
    }

    @Override
    public Attempt count(Handle handle, ClientIp clientIp) {
        List<?> result;
        try {
            result = redis.execute(SCRIPT, List.of(key(handle, clientIp)), Long.toString(window.toMillis()));
        } catch (RuntimeException e) {
            throw new LimiterUnavailableException();
        }
        if (result == null || result.size() != 2 || !(result.get(0) instanceof Number count)
                || !(result.get(1) instanceof Number ttl)) {
            throw new LimiterUnavailableException();
        }
        return new Attempt(count.longValue(), Duration.ofMillis(Math.max(0, ttl.longValue())));
    }

    @Override
    public void release(Handle handle, ClientIp clientIp) {
        try {
            redis.execute(RELEASE, List.of(key(handle, clientIp)));
        } catch (RuntimeException e) {
            throw new LimiterUnavailableException();
        }
    }

    @Override
    public void reset(Handle handle, ClientIp clientIp) {
        try {
            redis.delete(key(handle, clientIp));
        } catch (RuntimeException e) {
            throw new LimiterUnavailableException();
        }
    }

    /** The Redis key of (handle, address): only the HMAC is visible in it. Public for the integration tests. */
    public String key(Handle handle, ClientIp clientIp) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            byte[] digest = mac.doFinal((handle.value() + "\n" + clientIp.limiterPart())
                    .getBytes(StandardCharsets.UTF_8));
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable");
        }
    }
}
