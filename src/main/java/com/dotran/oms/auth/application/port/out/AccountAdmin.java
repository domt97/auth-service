package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.domain.model.NewPassword;
import com.dotran.oms.core.domain.id.UserId;

/**
 * Keycloak admin writes as client {@code oms-auth-admin} (members of {@code staff} only), with the admin token the
 * scheduler holds (never fetched here). Every method answers in one of these ways:
 * <ul>
 *   <li>the result;</li>
 *   <li>an answer about the user: {@link com.dotran.oms.auth.application.exception.HandleTakenException},
 *       {@link com.dotran.oms.auth.domain.exception.PasswordPolicyException},
 *       {@link com.dotran.oms.auth.application.exception.AccountNotVisibleException};</li>
 *   <li>not sent: {@link com.dotran.oms.auth.application.exception.GrantNotSentException} (breaker open, no admin token
 *       held, no time left);</li>
 *   <li>sent and definitely not carried out: {@link com.dotran.oms.auth.application.exception.AdminWriteRefusedException};</li>
 *   <li>sent, outcome <b>unknown</b>: {@link com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException}
 *       (5xx, 429, I/O, timeout, an answer over the cap) and nothing else.</li>
 * </ul>
 */
public interface AccountAdmin {

    /** Creates an enabled user in {@code /staff} with this password and nothing else; returns its id. */
    UserId create(Handle handle, NewPassword password, Deadline deadline);

    /** Ends every session of the user. */
    void signOutEverywhere(UserId userId, Deadline deadline);

    /**
     * Sets the user's password ({@code temporary: false}); Keycloak applies the realm policy, its history included
     * ({@link com.dotran.oms.auth.domain.exception.PasswordPolicyException}). A user outside {@code staff}:
     * {@link com.dotran.oms.auth.application.exception.AccountNotVisibleException}.
     */
    void resetPassword(UserId userId, NewPassword password, Deadline deadline);
}
