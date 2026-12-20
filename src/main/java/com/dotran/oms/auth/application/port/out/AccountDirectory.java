package com.dotran.oms.auth.application.port.out;

import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.core.domain.id.UserId;

/**
 * Keycloak's admin API, as client {@code oms-auth-admin} sees it: only the members of the {@code staff} group are
 * visible (fine-grained admin permission, development realm). Used by sign-in after the password grant and by change password before it.
 */
public interface AccountDirectory {

    /** What the account read shows. */
    sealed interface Account permits StaffAccount, NotVisible {
    }

    /**
     * A member of {@code staff}; {@code platformAdmin} when it has the role (it must never be in staff). {@code handle}
     * is its username, or null when Keycloak's answer holds none this service accepts (sign-in does not need it; change
     * password does).
     */
    record StaffAccount(UserId userId, boolean platformAdmin, Handle handle) implements Account {

        public StaffAccount(UserId userId, boolean platformAdmin) {
            this(userId, platformAdmin, null);
        }

        @Override
        public String toString() {
            return "StaffAccount[userId=" + userId + ", platformAdmin=" + platformAdmin + ", handle=redacted]";
        }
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
