package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.auth.domain.model.TokenGrant;

/** A staff sign-in through the OMS form (ADR 0009), on behalf of oms-gateway. */
public interface SignInUseCase {

    /**
     * @return the session, with {@code displayName} = the handle
     * @throws com.dotran.oms.auth.application.exception.SignInRefusedException every refusal (one answer, floored)
     * @throws com.dotran.oms.auth.application.exception.RateLimitedException too many attempts for (handle, address)
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException sign-in cannot run now
     *         (decided before the password is sent)
     */
    TokenGrant signIn(Handle handle, Password password, ClientIp clientIp);
}
