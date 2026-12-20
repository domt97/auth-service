package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.auth.domain.model.Password;
import com.dotran.oms.core.domain.id.UserId;

/** Change password (BR-USR-09, BR-USR-11), for the signed-in user the gateway names. */
public interface ChangePasswordUseCase {

    /**
     * @param newPassword checked here (BR-USR-09 needs the handle, read from Keycloak), so a refusal is audited
     * @throws com.dotran.oms.auth.application.exception.SessionEndedException the user is no longer staff
     * @throws com.dotran.oms.auth.domain.exception.PasswordPolicyException 422, nothing changed
     * @throws com.dotran.oms.auth.application.exception.CurrentPasswordInvalidException 422, nothing changed
     * @throws com.dotran.oms.auth.application.exception.RateLimitedException 429, nothing changed
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException 503, nothing changed
     * @throws com.dotran.oms.auth.application.exception.AdminWriteRefusedException 503, nothing changed
     * @throws com.dotran.oms.auth.application.exception.PasswordChangeUnknownException 503, maybe changed
     */
    PasswordChange changePassword(UserId userId, Password currentPassword, String newPassword, ClientIp clientIp);
}
