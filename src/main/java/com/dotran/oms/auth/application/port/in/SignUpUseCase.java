package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.core.domain.id.UserId;

/** A staff sign-up through the OMS form (BR-USR-08, ADR 0009), on behalf of oms-gateway. No session is opened. */
public interface SignUpUseCase {

    /**
     * Parses the handle and the password here, so that a refused input is audited with the address (BR-USR-12).
     *
     * @throws com.dotran.oms.auth.domain.exception.InvalidInputException 400
     * @throws com.dotran.oms.auth.domain.exception.PasswordPolicyException 422
     * @throws com.dotran.oms.auth.application.exception.HandleTakenException 409
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException 503 (sent or not)
     * @throws com.dotran.oms.auth.application.exception.AdminWriteRefusedException 503
     */
    UserId signUp(String username, String password, ClientIp clientIp);
}
