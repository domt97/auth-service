package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.domain.model.AccessToken;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.infrastructure.rest.dto.RefreshRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignOutRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.TokenResponse;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every type that holds a secret redacts {@code toString}. A new secret-holding type is added to this list (CLAUDE.md,
 * invariant 1).
 */
@DisplayName("toString of every secret-holding type")
class RedactionTest {

    private static final String SECRET = "S3CRET-value-0123456789";

    @Test
    @DisplayName("never contains the secret")
    void redacted() {
        TokenGrant grant = new TokenGrant(UserId.of("u"), null, AccessToken.of(SECRET), 1, RefreshToken.of(SECRET), 1);
        KeycloakProperties props = new KeycloakProperties();
        props.setBaseUrl(URI.create("http://kc"));
        props.getTokenClient().setSecret(SECRET);
        props.getAdminClient().setSecret(SECRET);
        List<Object> holders = List.of(
                RefreshToken.of(SECRET),
                AccessToken.of(SECRET),
                grant,
                new RefreshRequest(SECRET),
                new SignOutRequest(SECRET),
                TokenResponse.from(grant),
                new HttpForm().with("client_secret", SECRET).with("refresh_token", SECRET),
                new KeycloakResponse(200, SECRET.getBytes(StandardCharsets.UTF_8)),
                new TokenResponseParser.AdminToken(SECRET, 300),
                props,
                props.getTokenClient(),
                props.getAdminClient());
        for (Object holder : holders) {
            assertThat(String.valueOf(holder)).as(holder.getClass().getSimpleName()).doesNotContain(SECRET);
        }
    }
}
