package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.auth.domain.model.RefreshToken;

/** Ends the session of a refresh token. Idempotent: a session already over is fine. */
public interface SignOutUseCase {

    /** @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException Keycloak is unavailable */
    void signOut(RefreshToken refreshToken);
}
