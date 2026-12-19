package com.dotran.oms.auth.application.exception;

import com.dotran.oms.auth.domain.model.RefreshToken;

import java.time.Duration;
import java.util.Optional;

/**
 * Keycloak accepted the password but answered with a grant this service cannot use (a misconfiguration, e.g. access
 * tokens without {@code sub}). The session it may have opened is handed back so sign-in can end it <b>after</b> the
 * answer: ending it inline would make a correct password answer later than a wrong one (review of PR 1b, round 2).
 * The refresh token redacts its {@code toString}; the message is a fixed word.
 */
public class UnusableGrantException extends IdentityProviderUnavailableException {

    private final transient RefreshToken openSession;

    public UnusableGrantException(RefreshToken openSession, Duration retryAfter) {
        super("UNUSABLE_GRANT", retryAfter);
        this.openSession = openSession;
    }

    /** The refresh token of the session the grant opened, when the answer had a readable one. */
    public Optional<RefreshToken> openSession() {
        return Optional.ofNullable(openSession);
    }
}
