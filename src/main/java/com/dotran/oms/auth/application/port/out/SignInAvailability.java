package com.dotran.oms.auth.application.port.out;

import java.time.Duration;
import java.util.Optional;

/**
 * Whether a sign-in can run, asked <b>before</b> anything that depends on the handle or the password (step 2): the
 * {@code keycloak-token} breaker open, the {@code keycloak-admin} breaker open, or no valid admin token held. The answer depends only on scheduled calls and earlier
 * refreshes, sign-outs and grants, never on what a correct password led to in an account read.
 */
public interface SignInAvailability {

    /** Empty when a sign-in may run; otherwise how long the caller should wait (Retry-After). */
    Optional<Duration> unavailableFor();
}
