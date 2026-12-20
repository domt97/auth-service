package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.core.domain.id.UserId;

/** Ends every session of a signed-in staff user (BR-USR-11); the user id comes from the gateway's session. */
public interface SignOutEverywhereUseCase {

    /** @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException 503 */
    void signOutEverywhere(UserId userId);
}
