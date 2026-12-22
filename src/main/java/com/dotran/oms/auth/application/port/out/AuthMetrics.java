package com.dotran.oms.auth.application.port.out;

/** Outcome counters of the use cases. Tags are fixed words, never a user, token or address. */
public interface AuthMetrics {

    enum Outcome { SUCCESS, SESSION_ENDED, UNAVAILABLE }

    void refresh(Outcome outcome);

    void signOut(Outcome outcome);

    enum SignInOutcome {
        SUCCESS, INVALID, NOT_STAFF, ADMIN, GRANT_UNAVAILABLE, CHECK_UNAVAILABLE, RATE_LIMITED, UNAVAILABLE, BUSY
    }

    /** {@code auth.sign_in{outcome}}. */
    void signIn(SignInOutcome outcome);

    /** {@code auth.limiter.unavailable}: the counter store failed and the sign-in went on without it. */
    void limiterUnavailable();

    /** {@code auth.sign_in.floor_overrun}: a refused sign-in took longer than the floor (a timing signal). */
    void floorOverrun();

    /** {@code auth.session.end.failed}: a refused sign-in's session could not be ended. */
    void sessionEndFailed();

    /**
     * {@code auth.sign_in.refusal.work{outcome}}: how long a refused sign-in took before the floor padded it (p50, p99).
     * The floor must stay at least 1.5 x the p99 of the longest outcome.
     */
    void refusalWork(SignInOutcome outcome, java.time.Duration work);

    enum SignUpOutcome { SUCCESS, INVALID_INPUT, PASSWORD_POLICY, HANDLE_TAKEN, UNAVAILABLE }

    /** {@code auth.sign_up{outcome}}. */
    void signUp(SignUpOutcome outcome);

    enum SignOutEverywhereOutcome { SUCCESS, NOT_VISIBLE, UNAVAILABLE }

    /** {@code auth.sign_out_everywhere{outcome}}. */
    void signOutEverywhere(SignOutEverywhereOutcome outcome);

    enum PasswordChangeOutcome {
        CHANGED, CHANGED_SIGNED_OUT, UNKNOWN, NOT_STAFF, INVALID_INPUT, PASSWORD_POLICY, CURRENT_PASSWORD_INVALID,
        RATE_LIMITED, UNAVAILABLE
    }

    /** {@code auth.password_change{outcome}}. {@code unknown}: alert on any. */
    void passwordChange(PasswordChangeOutcome outcome);

    /** {@code auth.password.sign_out_failed}: a changed password left other sessions open (BR-USR-11). Alert on any. */
    void passwordSignOutFailed();
}
