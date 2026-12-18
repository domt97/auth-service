package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("RefreshToken, AccessToken, TokenGrant")
class TokenTypesTest {

    private static final String SECRET = "eyJ.secret-value.sig";

    @Test
    @DisplayName("null, blank and over 4096 characters are invalid; the message names the field, never the value")
    void invalid() {
        for (String bad : new String[]{null, "", "   ", "x".repeat(4097)}) {
            assertThatThrownBy(() -> RefreshToken.of(bad)).isInstanceOf(InvalidInputException.class)
                    .hasMessage("refreshToken is invalid");
            assertThatThrownBy(() -> AccessToken.of(bad)).isInstanceOf(InvalidInputException.class)
                    .hasMessage("accessToken is invalid");
        }
        assertThat(RefreshToken.of("x".repeat(4096)).value()).hasSize(4096);
    }

    @Test
    @DisplayName("toString never shows a token")
    void redacted() {
        RefreshToken refresh = RefreshToken.of(SECRET);
        AccessToken access = AccessToken.of(SECRET + "-a");
        TokenGrant grant = new TokenGrant(UserId.of("u-1"), null, access, 300, refresh, 2100);
        assertThat(refresh.toString()).doesNotContain(SECRET);
        assertThat(access.toString()).doesNotContain(SECRET);
        assertThat(grant.toString()).doesNotContain(SECRET).contains("u-1");
        assertThat(refresh).isEqualTo(RefreshToken.of(SECRET));
    }
}
