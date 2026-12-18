package com.dotran.oms.auth.infrastructure.keycloak;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;

/**
 * {@code app.keycloak}: where Keycloak is and the two clients of this service. The secrets come from the environment
 * with no default outside localdev; {@link #validate()} stops the startup when one is missing. {@link #toString()}
 * never shows a secret.
 */
@ConfigurationProperties("app.keycloak")
public class KeycloakProperties {

    /** Keycloak's base URL, e.g. {@code http://localhost:8180}. */
    private URI baseUrl;
    private String realm = "oms";
    /** Password grant, refresh and logout (confidential client {@code oms-auth}). */
    private final Client tokenClient = new Client("oms-auth");
    /** Admin API, staff group only (service account {@code oms-auth-admin}). */
    private final Client adminClient = new Client("oms-auth-admin");
    /** Per call, capped by what is left of the request budget. */
    private Duration connectTimeout = Duration.ofSeconds(1);
    private Duration readTimeout = Duration.ofSeconds(3);
    /** Kept free of the read timeout so the answer can still be written inside the budget. */
    private Duration reserve = Duration.ofMillis(100);
    /** Less than this left → no call, 503. */
    private Duration minimumLeft = Duration.ofMillis(200);
    /** A Keycloak answer larger than this is a failure (never buffered whole). */
    private int maxResponseBytes = 64 * 1024;
    /** How often the scheduler checks the admin token, and retries after a failed fetch. */
    private Duration adminTokenTick = Duration.ofSeconds(5);
    /** The admin token is replaced this long before it expires. */
    private Duration adminTokenRefreshAhead = Duration.ofSeconds(30);

    public static class Client {
        private String id;
        private String secret;

        Client(String id) {
            this.id = id;
        }

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        @Override
        public String toString() {
            return "Client[id=" + id + ", secret=redacted]";
        }
    }

    /** Stops the startup on a missing value; the message names the setting, never a value. */
    public void validate() {
        require(baseUrl != null && baseUrl.getScheme() != null && baseUrl.getHost() != null, "app.keycloak.base-url");
        require(notBlank(realm), "app.keycloak.realm");
        require(notBlank(tokenClient.id) && notBlank(tokenClient.secret), "app.keycloak.token-client");
        require(notBlank(adminClient.id) && notBlank(adminClient.secret), "app.keycloak.admin-client");
        require(positive(connectTimeout) && positive(readTimeout) && positive(minimumLeft) && positive(adminTokenTick)
                && positive(adminTokenRefreshAhead) && reserve != null && !reserve.isNegative(),
                "app.keycloak timeouts");
        require(maxResponseBytes > 0, "app.keycloak.max-response-bytes");
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static boolean positive(Duration d) {
        return d != null && !d.isNegative() && !d.isZero();
    }

    private static void require(boolean ok, String setting) {
        if (!ok) {
            throw new IllegalStateException(setting + " is missing or invalid");
        }
    }

    URI realmUri(String path) {
        String base = baseUrl.toString().replaceAll("/+$", "");
        return URI.create(base + "/realms/" + realm + path);
    }

    URI adminUri(String path) {
        String base = baseUrl.toString().replaceAll("/+$", "");
        return URI.create(base + "/admin/realms/" + realm + path);
    }

    public URI getBaseUrl() { return baseUrl; }
    public void setBaseUrl(URI baseUrl) { this.baseUrl = baseUrl; }
    public String getRealm() { return realm; }
    public void setRealm(String realm) { this.realm = realm; }
    public Client getTokenClient() { return tokenClient; }
    public Client getAdminClient() { return adminClient; }
    public Duration getConnectTimeout() { return connectTimeout; }
    public void setConnectTimeout(Duration connectTimeout) { this.connectTimeout = connectTimeout; }
    public Duration getReadTimeout() { return readTimeout; }
    public void setReadTimeout(Duration readTimeout) { this.readTimeout = readTimeout; }
    public Duration getReserve() { return reserve; }
    public void setReserve(Duration reserve) { this.reserve = reserve; }
    public Duration getMinimumLeft() { return minimumLeft; }
    public void setMinimumLeft(Duration minimumLeft) { this.minimumLeft = minimumLeft; }
    public int getMaxResponseBytes() { return maxResponseBytes; }
    public void setMaxResponseBytes(int maxResponseBytes) { this.maxResponseBytes = maxResponseBytes; }
    public Duration getAdminTokenTick() { return adminTokenTick; }
    public void setAdminTokenTick(Duration adminTokenTick) { this.adminTokenTick = adminTokenTick; }
    public Duration getAdminTokenRefreshAhead() { return adminTokenRefreshAhead; }
    public void setAdminTokenRefreshAhead(Duration d) { this.adminTokenRefreshAhead = d; }

    @Override
    public String toString() {
        return "KeycloakProperties[baseUrl=" + baseUrl + ", realm=" + realm + ", tokenClient=" + tokenClient
                + ", adminClient=" + adminClient + "]";
    }
}
