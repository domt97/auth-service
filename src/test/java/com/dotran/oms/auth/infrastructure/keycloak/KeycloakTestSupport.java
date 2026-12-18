package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.support.StubHttpServer;

import java.time.Duration;

/** Properties pointing at a stub server, with short timeouts for the tests. */
final class KeycloakTestSupport {

    static final String TOKEN_PATH = "/realms/oms/protocol/openid-connect/token";
    static final String LOGOUT_PATH = "/realms/oms/protocol/openid-connect/logout";
    static final String TOKEN_SECRET = "token-client-secret-XYZ";
    static final String ADMIN_SECRET = "admin-client-secret-XYZ";

    private KeycloakTestSupport() {
    }

    static KeycloakProperties props(StubHttpServer server) {
        KeycloakProperties p = new KeycloakProperties();
        p.setBaseUrl(server.uri());
        p.getTokenClient().setSecret(TOKEN_SECRET);
        p.getAdminClient().setSecret(ADMIN_SECRET);
        p.setConnectTimeout(Duration.ofMillis(500));
        p.setReadTimeout(Duration.ofMillis(800));
        p.setReserve(Duration.ofMillis(50));
        p.setMinimumLeft(Duration.ofMillis(200));
        p.setMaxResponseBytes(64 * 1024);
        p.validate();
        return p;
    }
}
