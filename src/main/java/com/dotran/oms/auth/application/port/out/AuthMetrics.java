package com.dotran.oms.auth.application.port.out;

/** Outcome counters of the use cases. Tags are fixed words, never a user, token or address. */
public interface AuthMetrics {

    enum Outcome { SUCCESS, SESSION_ENDED, UNAVAILABLE }

    void refresh(Outcome outcome);

    void signOut(Outcome outcome);
}
