package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;

/** Keycloak's token endpoint, as this service uses it (client {@code oms-auth}). */
public interface IdentityProvider {

    /**
     * The password grant, through the {@code keycloak-token} breaker.
     *
     * @throws com.dotran.oms.auth.application.exception.CredentialsRefusedException {@code invalid_grant}
     * @throws com.dotran.oms.auth.application.exception.GrantNotSentException failed before the password was sent
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException any other failure
     */
    TokenGrant passwordGrant(Handle handle, Password password, Deadline deadline);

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

    /**
     * Ends the session of a refused sign-in (step 5, after the answer). Like {@link #logout} but <b>outside every
     * breaker</b>: it runs only after a correct password, so its outcome must not change what a later request gets.
     *
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException the session may still be open
     */
    void endSession(RefreshToken refreshToken, Deadline deadline);
}
