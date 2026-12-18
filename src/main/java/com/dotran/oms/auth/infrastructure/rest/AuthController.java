package com.dotran.oms.auth.infrastructure.rest;

import com.dotran.oms.auth.application.port.in.RefreshSessionUseCase;
import com.dotran.oms.auth.application.port.in.SignOutUseCase;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.infrastructure.rest.dto.RefreshRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.SignOutRequest;
import com.dotran.oms.auth.infrastructure.rest.dto.TokenResponse;
import io.swagger.v3.oas.annotations.Hidden;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Session endpoints for oms-gateway only (ADR 0009): a service token with audience {@code oms-auth-internal} and
 * {@code azp} = {@code oms-gateway} ({@code GatewayClientRule}). JSON in and out; {@code Cache-Control: no-store}
 * (RequestGuardFilter). Errors: 400 VALIDATION, 401 SESSION_ENDED, 503 AUTH_UNAVAILABLE + Retry-After
 * (AuthExceptionHandler).
 */
@Hidden
@RestController
@RequestMapping(path = "/internal/v1/auth", consumes = MediaType.APPLICATION_JSON_VALUE)
public class AuthController {

    private final RefreshSessionUseCase refresh;
    private final SignOutUseCase signOut;

    public AuthController(RefreshSessionUseCase refresh, SignOutUseCase signOut) {
        this.refresh = refresh;
        this.signOut = signOut;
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
