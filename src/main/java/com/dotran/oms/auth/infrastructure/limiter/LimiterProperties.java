package com.dotran.oms.auth.infrastructure.limiter;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * {@code app.limiter}: the per-(handle, address) sign-in counter (BR-USR-10). {@code key-secret} keys the HMAC that
 * hides the handle and the address in the Redis key: required, at least 32 bytes, no default outside localdev, never
 * logged ({@link #toString()}). Rotating it resets every counter.
 */
@ConfigurationProperties("app.limiter")
public class LimiterProperties {

    static final int MIN_SECRET_BYTES = 32;

    private String keySecret;
    /** Attempts allowed per window; the next one is answered 429. */
    private int maxAttempts = 5;
    /** The window, from the first attempt (the key's expiry). */
    private Duration window = Duration.ofMinutes(15);

    /** Stops the startup on a missing or weak value; the message names the setting only. */
    public void validate() {
        if (keySecret == null || keySecret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("app.limiter.key-secret is missing or shorter than " + MIN_SECRET_BYTES
                    + " bytes");
        }
        if (maxAttempts < 1) {
            throw new IllegalStateException("app.limiter.max-attempts must be at least 1");
        }
        if (window == null || window.isNegative() || window.isZero()) {
            throw new IllegalStateException("app.limiter.window must be positive");
        }
    }

    public String getKeySecret() { return keySecret; }
    public void setKeySecret(String keySecret) { this.keySecret = keySecret; }
    public int getMaxAttempts() { return maxAttempts; }
    public void setMaxAttempts(int maxAttempts) { this.maxAttempts = maxAttempts; }
    public Duration getWindow() { return window; }
    public void setWindow(Duration window) { this.window = window; }

    @Override
    public String toString() {
        return "LimiterProperties[maxAttempts=" + maxAttempts + ", window=" + window + ", keySecret=redacted]";
    }
}
