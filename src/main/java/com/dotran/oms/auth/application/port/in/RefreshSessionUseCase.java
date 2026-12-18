package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;

/** New tokens for a session (oms-gateway calls it when the access token is about to expire). */
public interface RefreshSessionUseCase {

    /**
     * @throws com.dotran.oms.auth.application.exception.SessionEndedException the session is over
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException Keycloak is unavailable
     */
    TokenGrant refresh(RefreshToken refreshToken);
}
