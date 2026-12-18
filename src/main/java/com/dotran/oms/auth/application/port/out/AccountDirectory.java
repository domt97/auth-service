package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.core.domain.id.UserId;

/**
 * Keycloak's admin API, as client {@code oms-auth-admin} sees it: only the members of the {@code staff} group are
 * visible (fine-grained admin permission, development realm). Used by sign-in (PR 1b) after the password grant.
 */
public interface AccountDirectory {

    /** What the account read shows. */
    sealed interface Account permits StaffAccount, NotVisible {
    }

    /** A member of {@code staff}; {@code platformAdmin} when it has the role (it must never be in staff). */
    record StaffAccount(UserId userId, boolean platformAdmin) implements Account {
    }

    /** 403 or 404: not a member of {@code staff} (or gone). */
    record NotVisible(UserId userId) implements Account {
    }

    /**
     * Reads the user and its effective realm roles with the admin token held by the scheduler. Never fetches a token
     * itself and feeds no circuit breaker.
     *
     * @throws com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException no token held, the token
     *         was refused (an early fetch is requested, the held token is kept), or any other failure
     */
    Account read(UserId userId, Deadline deadline);
}
