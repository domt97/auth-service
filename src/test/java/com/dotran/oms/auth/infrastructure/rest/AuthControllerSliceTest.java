package com.dotran.oms.auth.infrastructure.rest;

import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.RateLimitedException;
import com.dotran.oms.auth.application.exception.SignInRefusedException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.port.in.RefreshSessionUseCase;
import com.dotran.oms.auth.application.port.in.SignInUseCase;
import com.dotran.oms.auth.application.port.in.SignOutUseCase;
import com.dotran.oms.auth.domain.model.AccessToken;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.auth.infrastructure.security.SecurityConfig;
import com.dotran.oms.auth.infrastructure.web.RequestGuardFilter;
import com.dotran.oms.core.domain.id.UserId;
import com.dotran.oms.core.logging.MdcProperties;
import com.dotran.oms.core.rest.logging.RequestLoggingProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The controller with the real security chains, request guard and error handler (MockMvc; a mock JWT stands for a
 * decoded service token, so the decoder's audience check is not part of this test: the integration test sends real
 * tokens). Building this context also proves Spring accepts the gateway rule before oms-core's anyRequest().
 */
@WebMvcTest(controllers = AuthController.class, properties = {
        "oms.security.issuer-uri=http://idp.test/realms/oms",
        "oms.security.jwk-set-uri=http://idp.test/realms/oms/certs"
})
@Import({SecurityConfig.class, AuthExceptionHandler.class, RequestGuardFilter.class, MdcProperties.class,
        RequestLoggingProperties.class})
@DisplayName("AuthController (slice with security)")
class AuthControllerSliceTest {

    private static final String REFRESH = "/internal/v1/auth/refreshes";
    private static final String SIGN_OUT = "/internal/v1/auth/sign-outs";
    private static final String SECRET = "rt-SECRET-4711";
    private static final String SIGN_IN = "/internal/v1/auth/sign-ins";
    private static final String PASSWORD = "pw-SECRET-0815";

    @Autowired
    private MockMvc mvc;
    @MockBean
    private SignInUseCase signIn;
    @MockBean
    private RefreshSessionUseCase refresh;
    @MockBean
    private SignOutUseCase signOut;

    private static RequestPostProcessor client(String azp) {
        return SecurityMockMvcRequestPostProcessors.jwt().jwt(j -> {
            j.subject("service-account-id");
            if (azp != null) {
                j.claim("azp", azp);
            }
        });
    }

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder b, String body) {
        return b.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private static String body(String token) {
        return "{\"refreshToken\":\"" + token + "\"}";
    }

    @Test
    @DisplayName("refresh with the gateway's token: 200, the new tokens, Cache-Control no-store")
    void refreshOk() throws Exception {
        when(refresh.refresh(RefreshToken.of(SECRET))).thenReturn(new TokenGrant(UserId.of("user-1"), null,
                AccessToken.of("at-1"), 300, RefreshToken.of("rt-2"), 2100));
        mvc.perform(json(post(REFRESH), body(SECRET)).with(client("oms-gateway")))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.userId").value("user-1"))
                .andExpect(jsonPath("$.accessToken").value("at-1"))
                .andExpect(jsonPath("$.accessExpiresIn").value(300))
                .andExpect(jsonPath("$.refreshToken").value("rt-2"))
                .andExpect(jsonPath("$.refreshExpiresIn").value(2100));
    }

    @Test
    @DisplayName("no token → 401; another client's token (azp oms-auth, or none) → 403 FORBIDDEN; nothing called")
    void onlyTheGateway() throws Exception {
        mvc.perform(json(post(REFRESH), body(SECRET))).andExpect(status().isUnauthorized());
        mvc.perform(json(post(REFRESH), body(SECRET)).with(client("oms-auth")))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN"));
        mvc.perform(json(post(SIGN_OUT), body(SECRET)).with(client("order-service")))
                .andExpect(status().isForbidden());
        mvc.perform(json(post(REFRESH), body(SECRET)).with(client(null))).andExpect(status().isForbidden());
        verifyNoInteractions(refresh, signOut);
    }

    @Test
    @DisplayName("every path outside /internal is denied, also with the gateway's token")
    void otherPaths() throws Exception {
        mvc.perform(get("/v1/auth/x")).andExpect(status().isUnauthorized());
        mvc.perform(get("/foo")).andExpect(status().isUnauthorized());
        mvc.perform(get("/v1/auth/x").with(client("oms-gateway"))).andExpect(status().isForbidden());
        mvc.perform(get("/actuator/health").with(client("oms-gateway"))).andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("not JSON → 415; over 4096 bytes → 413; both before security and the controller")
    void guard() throws Exception {
        mvc.perform(post(REFRESH).contentType(MediaType.APPLICATION_FORM_URLENCODED).content("refreshToken=" + SECRET)
                        .with(client("oms-gateway")))
                .andExpect(status().isUnsupportedMediaType()).andExpect(jsonPath("$.code").value("UNSUPPORTED_MEDIA_TYPE"));
        mvc.perform(post(REFRESH).content(body(SECRET))).andExpect(status().isUnsupportedMediaType());
        mvc.perform(json(post(REFRESH), body("x".repeat(5000))).with(client("oms-gateway")))
                .andExpect(status().isPayloadTooLarge()).andExpect(jsonPath("$.code").value("PAYLOAD_TOO_LARGE"));
        verifyNoInteractions(refresh);
    }

    @Test
    @DisplayName("a percent-encoded path does not skip the guard: /%69nternal/... with a form body → 415")
    void encodedPath() throws Exception {
        mvc.perform(post(java.net.URI.create("/%69nternal/v1/auth/refreshes"))
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED).content("refreshToken=" + SECRET)
                        .with(client("oms-gateway")))
                .andExpect(status().isUnsupportedMediaType())
                .andExpect(header().string("Cache-Control", "no-store"));
        verifyNoInteractions(refresh);
    }

    @Test
    @DisplayName("framework errors are an ErrorResponse with the status name as code: 405 (with Allow), 404")
    void frameworkErrors() throws Exception {
        mvc.perform(get(REFRESH).with(client("oms-gateway")))
                .andExpect(status().isMethodNotAllowed()).andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"))
                .andExpect(header().string("Allow", "POST"));
        mvc.perform(json(post("/internal/v1/auth/nope"), body(SECRET)).with(client("oms-gateway")))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("NOT_FOUND"));
    }

    @Test
    @DisplayName("malformed JSON → 400 VALIDATION with a fixed message, the input never echoed")
    void malformed() throws Exception {
        String response = mvc.perform(json(post(REFRESH), "{\"refreshToken\":\"" + SECRET).with(client("oms-gateway")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("VALIDATION"))
                .andExpect(jsonPath("$.error").value("Malformed request body"))
                .andReturn().getResponse().getContentAsString();
        assertThat(response).doesNotContain(SECRET);
        mvc.perform(json(post(REFRESH), "{\"refreshToken\":" + SECRET + "}").with(client("oms-gateway")))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("missing, blank or too long token → 400 VALIDATION naming the field only")
    void invalidToken() throws Exception {
        for (String b : new String[]{"{}", body(""), body("   "), "{\"refreshToken\":null}"}) {
            mvc.perform(json(post(REFRESH), b).with(client("oms-gateway")))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("VALIDATION"))
                    .andExpect(jsonPath("$.error").value("refreshToken is invalid"));
        }
        verifyNoInteractions(refresh);
    }

    @Test
    @DisplayName("refresh: invalid_grant → 401 SESSION_ENDED; Keycloak unavailable → 503 AUTH_UNAVAILABLE + Retry-After")
    void refreshErrors() throws Exception {
        when(refresh.refresh(any())).thenThrow(new SessionEndedException());
        mvc.perform(json(post(REFRESH), body(SECRET)).with(client("oms-gateway")))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("SESSION_ENDED"))
                .andExpect(header().string("Cache-Control", "no-store"));
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofMillis(9100))).when(refresh).refresh(any());
        mvc.perform(json(post(REFRESH), body(SECRET)).with(client("oms-gateway")))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_UNAVAILABLE"))
                .andExpect(header().string("Retry-After", "10"));
    }

    @Test
    @DisplayName("sign-out: 204; Keycloak unavailable → 503")
    void signOut() throws Exception {
        mvc.perform(json(post(SIGN_OUT), body(SECRET)).with(client("oms-gateway"))).andExpect(status().isNoContent());
        verify(signOut).signOut(RefreshToken.of(SECRET));
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5))).when(signOut).signOut(any());
        mvc.perform(json(post(SIGN_OUT), body(SECRET)).with(client("oms-gateway")))
                .andExpect(status().isServiceUnavailable()).andExpect(header().string("Retry-After", "5"));
    }

    private static String credentials(String username, String password) {
        return "{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}";
    }

    private MockHttpServletRequestBuilder signInRequest(String body, String ip) {
        MockHttpServletRequestBuilder b = json(post(SIGN_IN), body);
        return ip == null ? b : b.header("X-Oms-Client-Ip", ip);
    }

    @Test
    @DisplayName("sign-in: 200 with userId, displayName, tokens; the parsed handle, password and address go to the use case")
    void signInOk() throws Exception {
        when(signIn.signIn(eq(Handle.parse("owner")), any(), eq(ClientIp.parse("203.0.113.7"))))
                .thenReturn(new TokenGrant(UserId.of("user-1"), "owner", AccessToken.of("at-1"), 300,
                        RefreshToken.of("rt-2"), 2100));
        mvc.perform(signInRequest(credentials("Owner", PASSWORD), "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.userId").value("user-1"))
                .andExpect(jsonPath("$.displayName").value("owner"))
                .andExpect(jsonPath("$.accessToken").value("at-1"))
                .andExpect(jsonPath("$.refreshToken").value("rt-2"))
                .andExpect(jsonPath("$.accessExpiresIn").value(300))
                .andExpect(jsonPath("$.refreshExpiresIn").value(2100));
    }

    @Test
    @DisplayName("sign-in: address header missing or invalid → 400 VALIDATION (never remoteAddr); bad handle or password → 400; nothing echoed")
    void signInValidation() throws Exception {
        for (String ip : new String[]{null, "", "cafe", "999.1.1.1", "203.0.113.7, 10.0.0.1"}) {
            String response = mvc.perform(signInRequest(credentials("owner", PASSWORD), ip).with(client("oms-gateway")))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("VALIDATION"))
                    .andExpect(jsonPath("$.error").value("clientIp is invalid"))
                    .andReturn().getResponse().getContentAsString();
            assertThat(response).doesNotContain(PASSWORD);
        }
        mvc.perform(signInRequest(credentials("ow ner", PASSWORD), "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("username is invalid"));
        mvc.perform(signInRequest("{\"username\":\"owner\"}", "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("password is invalid"));
        String malformed = mvc.perform(signInRequest("{\"username\":\"owner\",\"password\":\"" + PASSWORD,
                        "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("Malformed request body"))
                .andReturn().getResponse().getContentAsString();
        assertThat(malformed).doesNotContain(PASSWORD);
        verifyNoInteractions(signIn);
    }

    @Test
    @DisplayName("sign-in: refused → 401 INVALID_CREDENTIALS, one fixed body; rate limited → 429 RATE_LIMITED + Retry-After; unavailable → 503")
    void signInErrors() throws Exception {
        when(signIn.signIn(any(), any(), any())).thenThrow(new SignInRefusedException());
        mvc.perform(signInRequest(credentials("owner", PASSWORD), "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"))
                .andExpect(jsonPath("$.error").value("Invalid username or password"))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.path").value(SIGN_IN))
                .andExpect(header().doesNotExist("Retry-After"))
                .andExpect(header().string("Cache-Control", "no-store"));
        doThrow(new RateLimitedException(Duration.ofMillis(839_001))).when(signIn).signIn(any(), any(), any());
        mvc.perform(signInRequest(credentials("owner", PASSWORD), "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"))
                .andExpect(jsonPath("$.error").value("Too many sign-in attempts, try again later"))
                .andExpect(header().string("Retry-After", "840"));
        doThrow(new IdentityProviderUnavailableException("X", Duration.ofSeconds(5))).when(signIn).signIn(any(), any(), any());
        mvc.perform(signInRequest(credentials("owner", PASSWORD), "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_UNAVAILABLE"))
                .andExpect(header().string("Retry-After", "5"));
    }

    @Test
    @DisplayName("sign-in: only the gateway (no token 401, another azp 403), 415 and 413 as for every endpoint")
    void signInGuarded() throws Exception {
        mvc.perform(signInRequest(credentials("owner", PASSWORD), "203.0.113.7")).andExpect(status().isUnauthorized());
        mvc.perform(signInRequest(credentials("owner", PASSWORD), "203.0.113.7").with(client("oms-auth")))
                .andExpect(status().isForbidden());
        mvc.perform(post(SIGN_IN).contentType(MediaType.APPLICATION_FORM_URLENCODED).header("X-Oms-Client-Ip", "1.2.3.4")
                .content("username=owner&password=" + PASSWORD).with(client("oms-gateway")))
                .andExpect(status().isUnsupportedMediaType());
        mvc.perform(signInRequest(credentials("owner", "p".repeat(5000)), "203.0.113.7").with(client("oms-gateway")))
                .andExpect(status().isPayloadTooLarge());
        verifyNoInteractions(signIn);
    }
}
