package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;

/** Keycloak's token endpoint, as this service uses it (client {@code oms-auth}). */
public interface IdentityProvider {

    /**
     * @throws com.dotran.oms.auth.application.exception.SessionEndedException {@code invalid_grant}
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException any other failure
     */
    TokenGrant refresh(RefreshToken refreshToken, Deadline deadline);

    /**
     * Ends the session; a session already over ({@code invalid_grant}) counts as ended.
     *
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException any other failure
     */
    void logout(RefreshToken refreshToken, Deadline deadline);
}
