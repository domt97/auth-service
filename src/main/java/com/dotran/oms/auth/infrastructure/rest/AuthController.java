package com.dotran.oms.auth.infrastructure.rest;

import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.auth.infrastructure.rest.dto.ChangePasswordResponse;
import com.dotran.oms.auth.infrastructure.rest.dto.ChangePasswordRequest;
import com.dotran.oms.auth.application.port.in.ChangePasswordUseCase;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.http.HttpStatus;
import com.dotran.oms.core.domain.id.UserId;
import com.dotran.oms.auth.infrastructure.rest.dto.SignUpResponse;
import com.dotran.oms.auth.infrastructure.rest.dto.SignUpRequest;
import com.dotran.oms.auth.domain.model.StaffUserId;
import com.dotran.oms.auth.application.port.in.SignOutEverywhereUseCase;
import com.dotran.oms.auth.application.port.in.SignUpUseCase;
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
 * Session and account endpoints for oms-gateway only (ADR 0009): a service token with audience {@code oms-auth-internal} and
 * {@code azp} = {@code oms-gateway} ({@code GatewayClientRule}). JSON in and out; {@code Cache-Control: no-store}
 * (RequestGuardFilter). Errors: 400 VALIDATION, 401 SESSION_ENDED or INVALID_CREDENTIALS, 409 HANDLE_TAKEN, 422
 * PASSWORD_POLICY or CURRENT_PASSWORD_INVALID, 429 RATE_LIMITED + Retry-After, 503 AUTH_UNAVAILABLE or
 * PASSWORD_CHANGE_UNKNOWN + Retry-After (AuthExceptionHandler).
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
    private final SignUpUseCase signUp;
    private final SignOutEverywhereUseCase signOutEverywhere;
    private final ChangePasswordUseCase changePassword;

    public AuthController(SignInUseCase signIn, RefreshSessionUseCase refresh, SignOutUseCase signOut,
                          SignUpUseCase signUp, SignOutEverywhereUseCase signOutEverywhere,
                          ChangePasswordUseCase changePassword) {
        this.signIn = signIn;
        this.refresh = refresh;
        this.signOut = signOut;
        this.signUp = signUp;
        this.signOutEverywhere = signOutEverywhere;
        this.changePassword = changePassword;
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

    /**
     * A staff sign-up (BR-USR-08): 201 {@code {userId}}, no session. The address (for the audit of a refused sign-up)
     * is read like sign-in's; the handle and password are parsed by the use case, so a refused input is audited.
     */
    @PostMapping(path = "/users", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<SignUpResponse> signUp(@RequestBody SignUpRequest request, HttpServletRequest http) {
        ClientIp clientIp = ClientIp.parse(http.getHeader(CLIENT_IP_HEADER));
        UserId userId = signUp.signUp(request.username(), request.password(), clientIp);
        return ResponseEntity.status(HttpStatus.CREATED).body(new SignUpResponse(userId.getValue()));
    }

    /**
     * Ends every session of the user (BR-USR-11). {@code userId} comes from the gateway's session; a JSON body
     * ({@code {}}) is sent like on every POST here and not read.
     */
    @PostMapping(path = "/users/{userId}/sessions/sign-out")
    public ResponseEntity<Void> signOutEverywhere(@PathVariable("userId") String userId) {
        signOutEverywhere.signOutEverywhere(StaffUserId.parse(userId));
        return ResponseEntity.noContent().build();
    }

    /**
     * Changes the signed-in user's password (BR-USR-09, BR-USR-11). {@code userId} comes from the gateway's session.
     * A 200 carries {@code outcome}; every error is an {@code ErrorResponse} whose (status, code) says whether anything
     * changed (the gateway's contract): the ten pairs pinned in {@code AuthControllerSliceTest.changePasswordAllowList}
     * (six from here, four answered before this controller runs) mean not changed; any other answer (503
     * PASSWORD_CHANGE_UNKNOWN first) means "maybe".
     */
    @PostMapping(path = "/users/{userId}/password", produces = MediaType.APPLICATION_JSON_VALUE)
    public ChangePasswordResponse changePassword(@PathVariable("userId") String userId,
                                                 @RequestBody ChangePasswordRequest request, HttpServletRequest http) {
        UserId user = StaffUserId.parse(userId);
        Password current;
        try {
            current = Password.of(request.currentPassword());
        } catch (InvalidInputException e) {
            throw new InvalidInputException("currentPassword");
        }
        ClientIp clientIp = ClientIp.parse(http.getHeader(CLIENT_IP_HEADER));
        return ChangePasswordResponse.from(changePassword.changePassword(user, current, request.newPassword(),
                clientIp));
    }
}
