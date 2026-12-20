package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.application.port.in.PasswordChange;
import com.dotran.oms.auth.infrastructure.rest.dto.ChangePasswordResponse;
import com.dotran.oms.auth.infrastructure.rest.dto.ChangePasswordRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignUpRequest;
import com.dotran.oms.auth.domain.model.NewPassword;
import com.dotran.oms.auth.domain.model.AccessToken;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.infrastructure.limiter.LimiterProperties;
import com.dotran.oms.auth.infrastructure.rest.dto.RefreshRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignInRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignInResponse;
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
    /** A handle is not a secret to Keycloak, but it is to the logs (CLAUDE.md, invariant 1). */
    private static final String HANDLE = "s3cret.handle-0123";
    private static final String IP = "203.0.113.77";

    @Test
    @DisplayName("never contains the secret")
    void redacted() {
        TokenGrant grant = new TokenGrant(UserId.of("u"), HANDLE, AccessToken.of(SECRET), 1, RefreshToken.of(SECRET), 1);
        LimiterProperties limiter = new LimiterProperties();
        limiter.setKeySecret(SECRET);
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
                props.getAdminClient(),
                Handle.parse(HANDLE),
                Password.of(SECRET),
                ClientIp.parse(IP),
                new SignInRequest(HANDLE, SECRET),
                new SignUpRequest(HANDLE, SECRET),
                NewPassword.of(SECRET + "-long-enough", Handle.parse(HANDLE)),
                new KeycloakResponse(201, SECRET.getBytes(StandardCharsets.UTF_8), "http://kc/users/x"),
                SignInResponse.from(grant),
                new ChangePasswordRequest(SECRET, SECRET),
                ChangePasswordResponse.from(new PasswordChange(PasswordChange.Outcome.CHANGED, true, grant)),
                new PasswordChange(PasswordChange.Outcome.CHANGED, true, grant),
                new AccountDirectory.StaffAccount(UserId.of("u"), false, Handle.parse(HANDLE)),
                limiter);
        for (Object holder : holders) {
            assertThat(String.valueOf(holder)).as(holder.getClass().getSimpleName()).doesNotContain(SECRET)
                    .doesNotContain(HANDLE).doesNotContain(IP);
        }
    }
}
