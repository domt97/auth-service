package com.dotran.oms.auth.application.port.in;

import com.dotran.oms.auth.domain.model.TokenGrant;

/**
 * A password change that applied. {@code CHANGED} carries a new session ({@code grant}); {@code CHANGED_SIGNED_OUT}
 * carries none (the user signs in again). {@code otherSessionsSignedOut} is false when signing out every other session
 * failed (BR-USR-11: the user is told and offered sign out everywhere).
 */
public record PasswordChange(Outcome outcome, boolean otherSessionsSignedOut, TokenGrant grant) {

    public enum Outcome { CHANGED, CHANGED_SIGNED_OUT }

    public PasswordChange {
        if ((outcome == Outcome.CHANGED) != (grant != null)) {
            throw new IllegalArgumentException("CHANGED carries a grant, CHANGED_SIGNED_OUT none");
        }
    }

    @Override
    public String toString() {
        return "PasswordChange[outcome=" + outcome + ", otherSessionsSignedOut=" + otherSessionsSignedOut
                + ", grant=" + (grant == null ? "none" : "redacted") + "]";
    }
}
