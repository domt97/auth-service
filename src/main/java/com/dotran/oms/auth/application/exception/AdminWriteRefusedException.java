package com.dotran.oms.auth.application.exception;

import java.time.Duration;

/**
 * An admin write Keycloak definitely did <b>not</b> carry out, for a reason that is not about the user: the admin token
 * was refused (an early fetch is requested) or the answer shows a misconfiguration (ERROR + metric). Deliberately not
 * an {@link IdentityProviderUnavailableException}: an admin write throws that one only when the request was sent and
 * its outcome is unknown, which change password must tell apart (plan, step 7). Answers 503 AUTH_UNAVAILABLE.
 */
public class AdminWriteRefusedException extends RuntimeException {

    private final Duration retryAfter;

    public AdminWriteRefusedException(String reason, Duration retryAfter) {
        super(reason, null, false, false);
        this.retryAfter = retryAfter;
    }

    public Duration retryAfter() {
        return retryAfter;
    }
}
