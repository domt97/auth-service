package com.dotran.oms.auth.infrastructure.rest;

import com.dotran.oms.auth.application.port.in.RefreshSessionUseCase;
import com.dotran.oms.auth.application.port.in.SignInUseCase;
import com.dotran.oms.auth.application.port.in.SignOutUseCase;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.infrastructure.rest.dto.RefreshRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignInRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignInResponse;
import com.dotran.oms.auth.infrastructure.rest.dto.SignOutRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.TokenResponse;
import io.swagger.v3.oas.annotations.Hidden;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Session endpoints for oms-gateway only (ADR 0009): a service token with audience {@code oms-auth-internal} and
 * {@code azp} = {@code oms-gateway} ({@code GatewayClientRule}). JSON in and out; {@code Cache-Control: no-store}
 * (RequestGuardFilter). Errors: 400 VALIDATION, 401 SESSION_ENDED or INVALID_CREDENTIALS, 429 RATE_LIMITED +
 * Retry-After, 503 AUTH_UNAVAILABLE + Retry-After (AuthExceptionHandler).
 */
@Hidden
@RestController
@RequestMapping(path = "/internal/v1/auth", consumes = MediaType.APPLICATION_JSON_VALUE)
public class AuthController {

    /** Set by oms-gateway, which drops the client's own copy; trusted because only the gateway's token gets here. */
    static final String CLIENT_IP_HEADER = "X-Oms-Client-Ip";

    private final SignInUseCase signIn;
    private final RefreshSessionUseCase refresh;
    private final SignOutUseCase signOut;

    public AuthController(SignInUseCase signIn, RefreshSessionUseCase refresh, SignOutUseCase signOut) {
        this.signIn = signIn;
        this.refresh = refresh;
        this.signOut = signOut;
    }

    /**
     * A staff sign-in. The address is read from the request by hand (no {@code @RequestHeader}: a binding error would
     * carry the value) and never from {@code remoteAddr}: missing or invalid → 400.
     */
    @PostMapping(path = "/sign-ins", produces = MediaType.APPLICATION_JSON_VALUE)
    public SignInResponse signIn(@RequestBody SignInRequest request, HttpServletRequest http) {
        Handle handle = Handle.parse(request.username());
        Password password = Password.of(request.password());
        ClientIp clientIp = ClientIp.parse(http.getHeader(CLIENT_IP_HEADER));
        return SignInResponse.from(signIn.signIn(handle, password, clientIp));
    }

    @PostMapping(path = "/refreshes", produces = MediaType.APPLICATION_JSON_VALUE)
    public TokenResponse refresh(@RequestBody RefreshRequest request) {
        return TokenResponse.from(refresh.refresh(RefreshToken.of(request.refreshToken())));
    }

    @PostMapping(path = "/sign-outs")
    public ResponseEntity<Void> signOut(@RequestBody SignOutRequest request) {
        signOut.signOut(RefreshToken.of(request.refreshToken()));
        return ResponseEntity.noContent().build();
    }
}
