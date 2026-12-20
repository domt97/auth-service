package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.core.domain.id.UserId;

/**
 * The audit log of failed account actions (BR-USR-12): its own logger, the only place a client address is written.
 * Never the handle or a secret.
 */
public interface AuditLog {

    enum SignInReason {
        INVALID_CREDENTIALS, NOT_STAFF, ADMIN_ACCOUNT, GRANT_UNAVAILABLE, CHECK_UNAVAILABLE, RATE_LIMITED
    }

    /** @param userId set only when the password was correct and the account was refused (NOT_STAFF, ADMIN_ACCOUNT) */
    void signInFailed(SignInReason reason, ClientIp clientIp, UserId userId);

    enum SignUpReason {
        INVALID_INPUT, HANDLE_TAKEN, PASSWORD_POLICY
    }

    /** A refused sign-up (BR-USR-12): the reason and the address only. */
    void signUpRefused(SignUpReason reason, ClientIp clientIp);

    enum PasswordChangeReason {
        PASSWORD_POLICY, CURRENT_PASSWORD_INVALID, RATE_LIMITED
    }

    /** A refused password change (BR-USR-12): the reason, the address and the signed-in user. */
    void passwordChangeRefused(PasswordChangeReason reason, ClientIp clientIp, UserId userId);
}
