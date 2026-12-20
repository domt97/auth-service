package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.infrastructure.keycloak.KeycloakErrorMapper.Kind;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Status and {@code error} only, never {@code error_description}. Every non-{@code invalid_grant} 4xx is a
 * misconfiguration, which counts toward the breaker like an outage (the adapter test shows the counting).
 */
@DisplayName("KeycloakErrorMapper")
class KeycloakErrorMapperTest {

    private final KeycloakErrorMapper mapper = new KeycloakErrorMapper(new ObjectMapper());

    private static KeycloakResponse r(int status, String body) {
        return new KeycloakResponse(status, body.getBytes(StandardCharsets.UTF_8));
    }

    @ParameterizedTest(name = "token {0} {1} → {2}")
    @CsvSource(delimiter = '|', value = {
            "200|{\"access_token\":\"x\"}|OK",
            "204|''|OK",
            "400|{\"error\":\"invalid_grant\",\"error_description\":\"Invalid user credentials\"}|INVALID_GRANT",
            "400|{\"error\":\"invalid_grant\",\"error_description\":\"Account disabled\"}|INVALID_GRANT",
            "400|{\"error\":\"invalid_grant\"}|INVALID_GRANT",
            "400|{\"error\":\"unauthorized_client\"}|MISCONFIGURED",
            "400|{\"error_description\":\"invalid_grant\"}|MISCONFIGURED",
            "400|not json|MISCONFIGURED",
            "401|{\"error\":\"invalid_client\"}|MISCONFIGURED",
            "403|{}|MISCONFIGURED",
            "404|{}|MISCONFIGURED",
            "302|''|MISCONFIGURED",
            "429|{}|UNAVAILABLE",
            "500|{\"error\":\"invalid_grant\"}|UNAVAILABLE",
            "503|''|UNAVAILABLE"
    })
    void token(int status, String body, Kind expected) {
        assertThat(mapper.token(r(status, body))).isEqualTo(expected);
    }

    @ParameterizedTest(name = "admin {0} → {1}")
    @CsvSource({"200,OK", "401,ADMIN_TOKEN_REFUSED", "403,NOT_VISIBLE", "404,NOT_VISIBLE", "400,MISCONFIGURED",
            "409,MISCONFIGURED", "429,UNAVAILABLE", "502,UNAVAILABLE"})
    void admin(int status, Kind expected) {
        assertThat(mapper.admin(r(status, "{}"))).isEqualTo(expected);
    }

    @ParameterizedTest(name = "admin write {0} {1} → {2}")
    @CsvSource(delimiter = '|', value = {
            "201|''|OK",
            "204|''|OK",
            "409|{\"errorMessage\":\"User exists with same username\"}|CONFLICT",
            "400|{\"error\":\"invalidPasswordMinLengthMessage\",\"error_description\":\"x\"}|PASSWORD_POLICY",
            "400|{\"error\":\"invalidPasswordHistoryMessage\"}|PASSWORD_POLICY",
            "400|{\"error\":\"invalidPasswordNotUsernameMessage\"}|PASSWORD_POLICY",
            "400|{\"errorMessage\":\"invalidPasswordMinLengthMessage\"}|MISCONFIGURED",
            "400|{\"error\":\"error-invalid-length\"}|MISCONFIGURED",
            "400|not json|MISCONFIGURED",
            "401|{}|ADMIN_TOKEN_REFUSED",
            "403|{}|NOT_VISIBLE",
            "404|{}|NOT_VISIBLE",
            "422|{}|MISCONFIGURED",
            "429|{}|UNAVAILABLE",
            "500|{}|UNAVAILABLE"
    })
    void adminWrite(int status, String body, Kind expected) {
        assertThat(mapper.adminWrite(r(status, body))).isEqualTo(expected);
    }
}
