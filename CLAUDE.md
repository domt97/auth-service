# auth-service — staff sign-in in front of Keycloak

Part of the OMS. System-wide map, rules and other services: **`oms-workspace`**
(https://github.com/domt97/oms-workspace — `CLAUDE.md`, `architecture/`). The design of this service is ADR 0009 (staff
sign-in through an OMS form) on top of ADR 0008 (store staff identity); its rules are BR-USR-07..13; its flow is
`architecture/flows/store-staff-access.md`. How much review a change gets: workspace `CLAUDE.md` → *Review
policy*. Branches, CI and oms-core releases: workspace `architecture/delivery.md`.

## Owns

The only component that talks to Keycloak for staff accounts (realm `oms` of the `development` repo): the password grant
on client `oms-auth`, refresh and logout, and the admin API on client `oms-auth-admin` (members of the `staff` group
only). It answers **only oms-gateway**, on `/internal/v1/auth/**`, with a client-credentials token of audience
`oms-auth-internal`. **No data of its own**: no database (oms-core's JPA starter is excluded), Keycloak owns the users;
Redis holds only the per-(handle, address) sign-in counters (`oms:auth:signin:*`, 15 min). Port **8088**; actuator on
the management port **9088**.

### Endpoints (`/internal/v1/auth`, JSON, `Cache-Control: no-store`, `@Hidden`)

| Endpoint | Body | Answers |
|----------|------|---------|
| `POST sign-ins` | `{username, password}` + header `X-Oms-Client-Ip` | 200 `{userId, displayName, accessToken, accessExpiresIn, refreshToken, refreshExpiresIn}` (displayName = the handle); 400 VALIDATION (nothing echoed; also a missing or invalid address header); 401 INVALID_CREDENTIALS (one body for every refusal, after the floor); 429 RATE_LIMITED + Retry-After; 503 AUTH_UNAVAILABLE + Retry-After (also `Retry-After: 1` at once when 100 sign-ins are running on the instance) |
| `POST refreshes` | `{refreshToken}` | 200 `{userId, accessToken, accessExpiresIn, refreshToken, refreshExpiresIn}`; 400 VALIDATION; 401 SESSION_ENDED (`invalid_grant`); 503 AUTH_UNAVAILABLE + Retry-After |
| `POST sign-outs` | `{refreshToken}` | 204 (also when the session is already over); 400 VALIDATION; 503 AUTH_UNAVAILABLE + Retry-After |
| `POST users` (sign-up) | `{username, password}` + header `X-Oms-Client-Ip` | 201 `{userId}`; 400 VALIDATION; 409 HANDLE_TAKEN (also the platform admin's handle); 422 PASSWORD_POLICY; 503 AUTH_UNAVAILABLE + Retry-After (the user may then exist: a retry answers 409) |
| `POST users/{userId}/sessions/sign-out` (sign out everywhere) | `{}` | 204 (also for an id the admin client cannot see: nothing is done); 400 VALIDATION (`userId` not a lower-case UUID); 503 AUTH_UNAVAILABLE + Retry-After |
| `POST users/{userId}/password` (change password) | `{currentPassword, newPassword}` + header `X-Oms-Client-Ip` | 200 `{outcome: CHANGED, otherSessionsSignedOut, accessToken, accessExpiresIn, refreshToken, refreshExpiresIn}` or `{outcome: CHANGED_SIGNED_OUT, otherSessionsSignedOut}` (no token field). **Not changed:** 400 VALIDATION, 401 SESSION_ENDED (not staff, a platform admin), 422 CURRENT_PASSWORD_INVALID (also a temporarily locked or a disabled account), 422 PASSWORD_POLICY, 429 RATE_LIMITED + Retry-After, 503 AUTH_UNAVAILABLE + Retry-After. **Maybe changed:** 503 PASSWORD_CHANGE_UNKNOWN + Retry-After |

Every endpoint also answers 401 (no or bad token, wrong audience), 403 FORBIDDEN (`azp` not `oms-gateway`), 415 (not
JSON) and 413 (body over 4 KB, also chunked). Budgets: sign-in 5 s, refresh 4 s, sign-out 3 s, sign-up 6 s, sign out
everywhere 4 s, change password 12 s (`app.auth.budget.*`; at least 3 × `minimum-left` + 7 s, and `minimum-left` at most 1.66 s, checked at startup); the
gateway's timeout must be longer: raising an `AUTH_*_BUDGET` means raising the gateway's timeout for that call too, or
the gateway gives up while this service still works (a password change then reads as "maybe changed"). The gateway owns the `userId` in the path
(the signed-in user's own) and the per-address sign-up limit (BR-USR-10); this service has no sign-up counter.

### Sign-up and sign out everywhere (`SignUpService`, `SignOutEverywhereService`)
- Sign-up parses in the service, so every refusal that carries an address is audited (a missing or invalid
  `X-Oms-Client-Ip` or a malformed body is refused by the controller, unaudited: there is no address to write) (`event=SIGN_UP_REFUSED reason=INVALID_INPUT|HANDLE_TAKEN|
  PASSWORD_POLICY clientIp=…`): `Handle.parseNew` (`parse` plus at least one letter, BR-USR-08; on purpose stricter than
  the realm, whose pattern also covers older accounts), then `NewPassword.of` (BR-USR-09: 12..128 characters, not the handle
  ignoring ASCII case; the realm's `passwordPolicy` says the same and is the backstop). The realm also refuses a
  password on its common-password list (development `docker/keycloak/password-blacklists/`, any case): Keycloak's 400
  `invalidPasswordBlacklistedMessage`, mapped like every `invalidPassword…` code to 422 PASSWORD_POLICY, on sign-up
  (no user is created) and change password (nothing changes; `AccountActionsIT`). Keycloak checks the list with a
  Bloom filter (Keycloak's default false-positive probability, 0.0001; development `docs/local-data.md`), so about 1 in
  10,000 unlisted passwords is refused too: the same 422, the user picks another. One admin `POST users` with a
  fixed body: the handle, `enabled`, group `/staff`, one non-temporary password; the id comes from `Location` (only
  its `/admin/realms/<realm>/users/<uuid>` tail is matched; a 201 without it → 503, the user exists, a retry → 409). No
  attempt counter, no floor: sign-up tells by rule that a handle is taken.
- Sign out everywhere: one admin `POST users/{id}/logout`. 403/404 (a platform admin, an unknown id) → 204 and
  `auth.sign_out_everywhere{outcome=not_visible}` with a WARN.

### Change password (`ChangePasswordService`)
**The contract with the gateway** (workspace `integration.md` → *REST — auth-service*): ten (status, code) pairs say
the password did not change: the six marked "not changed" above (the gateway keeps the session on five of them; 401
SESSION_ENDED deletes it) and the four answered before the controller (401 UNAUTHENTICATED, 403 FORBIDDEN, 413
PAYLOAD_TOO_LARGE, 415 UNSUPPORTED_MEDIA_TYPE; the gateway keeps the session and answers 503). Anything else (503
PASSWORD_CHANGE_UNKNOWN, a 500, a timeout) means "maybe changed" and it deletes the session.
`AuthControllerSliceTest.changePasswordAllowList` pins all ten: a new "not changed" answer
goes there and into the gateway's list together. The order (12 s from the start of the request):
1. Parse (controller): `StaffUserId.parse`, `Password.of(currentPassword)`, `ClientIp.parse`. 400, not counted.
2. Read the account (`KeycloakAccountDirectory`, the held admin token, which also gives the handle): not visible or a
   platform admin → 401 SESSION_ENDED; a failed read or no usable `username` → 503.
3. `NewPassword.of(newPassword, handle)` (BR-USR-09: not the handle, ignoring ASCII case); equal to the current one → 422 too. Not counted; a policy
   refusal is audited (a missing value is a plain 400).
4. The sign-in counter, same key and limit as sign-in (one budget of guesses per handle and address); fails open.
5. Verify the current password with a password grant: `invalid_grant` → 422 CURRENT_PASSWORD_INVALID, audited, counted
   (Keycloak also answers it for an account its brute-force check locked, up to 5 minutes, or a disabled one); not sent → 503 and the
   attempt given back; any other failure, an unusable 200 or a grant for another user → 503. Success clears the counter.
6. Fewer than 7 s left → 503 AUTH_UNAVAILABLE.
7. The reset, `PUT users/{id}/reset-password` (`keycloak-account`), ending 2 × (`minimum-left` + 1 s) before the end:
   204 → changed; not sent, refused for sure (admin 401, a misconfigured answer), a policy or history 400 (→ 422), 403/404
   (→ 401) → not changed; a 5xx/429, I/O, a timeout or anything unexpected → **unknown**.
8. Sign out everywhere (also after an unknown reset), ending `minimum-left` + 1 s before the end; a second try only
   when that leaves time. Both failing → `otherSessionsSignedOut: false`, ERROR and `auth.password.sign_out_failed`.
   After a reset that applied (an unknown one still answers step 9's 503), a 403/404 (the user left staff or became a
   platform admin after step 2) → no second try and **no new session**:
   CHANGED_SIGNED_OUT, `otherSessionsSignedOut: false`, WARN and the same metric.
9. Unknown → 503 PASSWORD_CHANGE_UNKNOWN. Otherwise a password grant with the new password → CHANGED with its tokens;
   any failure → CHANGED_SIGNED_OUT.
After step 7 a catch-all turns anything unexpected into PASSWORD_CHANGE_UNKNOWN: once the reset applied or may have,
no answer says "not changed". Every session this flow opens and does not hand out (the verification grant when step 8
did not end it, an unusable or late-failing new grant) is ended after the answer on the session-end executor.

### Sign-in (`SignInService`; the only order)
1. Parse (controller): `Handle.parse` (never `parseNew`: a handle without a letter from before the rule keeps working,
   here and in `KeycloakAccountDirectory`; ASCII `[A-Za-z0-9._-]` before lower-casing, so the Kelvin sign cannot pass;
   then `[a-z0-9._-]{3,64}`, not `service-account-`), `Password.of` (1..128), `ClientIp.parse` (strict IPv4; IPv6 only
   with ':' and hex, never resolved; IPv4-mapped → IPv4). The address comes **only** from `X-Oms-Client-Ip` (the
   gateway sets it and drops the client's copy; trusted because only the gateway's token passes), never `remoteAddr`.
   400, not counted, not floored.
2. The bulkhead, then availability, both before anything that depends on the handle or password. The bulkhead
   (`SignInBulkhead`, `app.auth.sign-in.max-concurrent`, 100 per instance; ADR 0009): a permit taken without waiting,
   given back in a `finally` once the answer is decided, floor included (the response is written right after); none free → 503 + `Retry-After: 1` at once, not counted, not
   floored, `auth.sign_in{outcome=busy}`. It keeps a flood of guesses within the gateway's per-address limits (each
   refusal holds a worker thread for the floor) from taking the threads refresh and sign-out need, so it must stay
   below `server.tomcat.threads.max` (200; checked at startup). Availability (`KeycloakSignInAvailability`): either breaker
   open → Retry-After = the rest of its open time; no admin token held → 5 s. 503, not counted. Checked once at
   startup (`KeycloakConfig.requireSignInBudget`): the budget holds grant + read, and floor − check-margin holds a read.
3. The counter (`RedisSignInLimiter`): key `oms:auth:signin:` + base64url(HMAC-SHA256(`app.limiter.key-secret`,
   handle + "\n" + address part)), the address part being the IPv4 address or the IPv6 /64. One Lua script: `INCR`,
   `PEXPIRE` 15 min when the key has no expiry, count and PTTL back. Above 5 → 429 + Retry-After (the PTTL), audited,
   Keycloak not called. Any Redis error → fail open (WARN + `auth.limiter.unavailable`).
4. The password grant (`keycloak-token` breaker, the whole 5 s budget): `invalid_grant` → refused. A failure
   **before** the password is sent (`GrantNotSentException`: breaker open, or half-open with its 3 trial calls in use
   (Retry-After 1 s), or no time left) → 503 + Retry-After, not floored, and the attempt **given back** when it was
   counted (a guarded `DECR`): the password never left the service. The breakers ignore `GrantNotSentException`. **Any failure after it
   was sent → the same 401** (`grant_unavailable`): a 503 there would tell a correct password from a wrong one. Those
   failures still count toward the breaker, so step 2's honest 503 takes over once it opens. A 200 this service cannot
   use (`UnusableGrantException`) hands back the session it opened, ended after the answer like step 5's.
5. The account read with the held admin token, **cut at the end of the floor minus `app.auth.sign-in.check-margin`
   (0.1 s)**: staff and not `platform-admin` → 200 and the counter `DEL`eted (a failure is a WARN). Otherwise (not
   visible → NOT_STAFF, platform admin → ADMIN_ACCOUNT, any failure or a cut read → `check_unavailable`) the token is
   never returned, the 401 is sent at the floor, and the session is ended **after the answer** through `/logout`
   **outside every breaker** (`IdentityProvider.endSession` on the `session-end-` executor: 2 threads, queue 200, its own
   3 s budget; a failure or a full queue: WARN + userId (not ERROR: non-staff credentials can cause it; alert on the
   metric) and `auth.session.end.failed`; the session then ends at Keycloak's
   idle timeout and its refresh token never left the service). Cutting the read and moving the logout off the request
   keep a refused correct password at the floor even when the admin API is slow (decided 2026-12-19). The cost: a staff
   member whose grant and read take longer than floor − 0.1 s is refused and retries (a cold first request can be).

Every refusal: one WARN with the reason (no handle, no address), one audit line, `auth.sign_in{outcome}`, the floor,
the 401. The **timing floor** (`CredentialFailureFloor`, `app.auth.sign-in.floor`, 1 s) pads each 401 to the same time
from the start of the request; keep it ≥ 1.5 × the p99 of the longest refused outcome, read from
`auth.sign_in.refusal.work{outcome}` (the unpadded time; `SignInTimingIT` prints it: p99 ≈ 100 ms on a laptop). The
startup fails when floor − check-margin leaves the read less than `app.keycloak.minimum-left`. **Capacity:** each running
sign-in (a refusal for the floor, a success for its grant and read, at most the 5 s budget) holds one bulkhead permit
and one Tomcat worker thread. At most `max-concurrent` (100) run per instance, so roughly 100 refusals per second per
instance before the 503 busy answer, and at least `server.tomcat.threads.max` − `max-concurrent` (100) threads stay
for refresh and sign-out. The per-address limits are oms-gateway's (ADR 0009).
**Residuals** (ADR 0009, open question 75): an unknown handle
answers fast at Keycloak and an existing one hashes, so a floor overrun under load (`auth.sign_in.floor_overrun`) can be
an enumeration signal; and a grant 5xx or an unusable 200 that only a correct password causes (Keycloak failing to
write the session) still feeds `keycloak-token`, a statistical signal only (window ≥ 10 calls at 50 %).

### Only the gateway
`GatewayClientRule`, an authorization rule on the `/internal` chain registered before oms-core's `anyRequest()`: a
valid service token (audience `oms-auth-internal`, checked by oms-core's decoder) whose `azp` is
`app.security.gateway-client` (`oms-gateway`).

### Keycloak (`infrastructure/keycloak`)
- `KeycloakHttp`: the JDK `HttpClient` (HTTP/1.1, no proxy, no redirects). Below 200 ms left → no call. Connect 1 s,
  headers within min(3 s, left − 100 ms), and the **whole call ends at the deadline**: the response future is
  cancelled, which closes the connection. A blocking `HttpURLConnection` read cannot be cut this way (a dripping body
  outlived the budget in the test). Answers are capped at 64 KB.
- `KeycloakErrorMapper`: the status and the `error` field only, never `error_description`. 2xx ok; 400 `invalid_grant`;
  any other 4xx → misconfigured (ERROR + `auth.keycloak.misconfigured`); 429/5xx → unavailable; admin 401 → token
  refused; admin 403/404 → not visible; admin writes also 409 → conflict and a 400 `invalidPassword…` → policy.
- Four breakers (resilience4j; window 20, minimum 10, 50 %, open 10 s, 3 half-open; slow calls not counted):
  `keycloak-token` (grant, refresh, logout; `invalid_grant` is a success, a misconfiguration a failure),
  `keycloak-admin` (**only** the scheduled admin-token fetch), `keycloak-sign-up` (the admin create) and
  `keycloak-account` (sign out everywhere and the password reset). Sign-in reads only the first two, so account actions never make sign-in
  answer 503, and sign-ups (reachable by anyone) cannot block sign out everywhere.
- `KeycloakAccountAdmin`: the admin writes, their breakers recorded by hand. Not sent (no admin token, no time left,
  breaker refused) → `GrantNotSentException`, nothing recorded. 201, 409 and a policy 400 (`error` starting
  `invalidPassword`) are create's successes, 204 and 403/404 sign out everywhere's, 204, a policy or history 400 and
  403/404 the reset's (`AccountActionsIT.history` pins Keycloak's history answer); an admin 401 → refused (503), an early token fetch, not
  recorded; 429/5xx, I/O, timeout, a 201 without a usable `Location`, any other answer (a 403 to create: the body is
  fixed, so only a broken `staff` permission causes it; the platform admin's handle answers 409) → failures.
- `AdminTokenHolder`: client credentials of `oms-auth-admin`, **fetched only by the scheduler** (every 5 s, when none is
  held or less than 30 s is left). A failed fetch keeps the held token until its expiry. An admin 401 on a request asks
  for an early fetch (next tick, not recorded in the breaker) and never drops the held token: what happens on a
  request after a correct password must never change what the next request gets.
- `KeycloakAccountDirectory` (sign-in step 5, change-password step 2): `GET users/{id}` +
  `role-mappings/realm/composite` with the held token; feeds no breaker. It also parses `username` into the handle
  (null when it is missing or not a valid handle; change password then answers 503).
- `KeycloakSignInAvailability` (sign-in step 2): reads the breakers' states and the held admin token; never calls
  Keycloak. Both breakers leave OPEN **by themselves** after 10 s (`automaticTransitionFromOpenToHalfOpenEnabled`):
  step 2 never asks a breaker for permission, so without it sign-in would stay at 503 until some refresh or sign-out
  asked. The held admin token counts as expired 10 s early (clock skew).
- The realm rotates refresh tokens (`revokeRefreshToken`, no reuse): each refresh answers a new one. A rotated-out
  token → 401 SESSION_ENDED, and that reuse kills the whole chain (the newest token too) while the Keycloak session
  stays open until its idle timeout. A sign-out with any refused token (the reused one, the newest, one rotated out by
  an ordinary refresh, one of a session already over) is a 204 and a `keycloak-token` breaker success, and ends the
  session when one is still open: the gateway's clean-up after a refused refresh relies on it (`RefreshRotationIT`, development smoke K2–K4).
- An unusable 200 to a **refresh** that still carries a refresh token gets that session ended inline (not a breaker
  outcome); for a password grant the session is handed back and ended after the answer (sign-in step 4).

## Layout

```
com.dotran.oms.auth
├── AuthServiceApplication     scans com.dotran.oms, minus oms-core's cloud package and its GlobalExceptionHandler
├── domain                     RefreshToken, AccessToken, TokenGrant, Handle, Password, NewPassword, ClientIp (all
│                              redact toString), StaffUserId, InvalidInputException, PasswordPolicyException
├── application                SignInService, RefreshSessionService, SignOutService, SignUpService,
│                              SignOutEverywhereService, ChangePasswordService, CredentialFailureFloor, SignInBulkhead, Deadline,
│                              AuthBudgets; exceptions;
│                              ports IdentityProvider, AccountDirectory, AccountAdmin, SignInAvailability, SignInLimiter,
│                              AuditLog, AuthMetrics
└── infrastructure
    ├── keycloak               KeycloakHttp, KeycloakErrorMapper, KeycloakIdentityProvider, AdminTokenHolder,
    │                          KeycloakAccountDirectory, KeycloakAccountAdmin, KeycloakSignInAvailability, KeycloakConfig,
    │                          KeycloakProperties
    ├── limiter                RedisSignInLimiter, LimiterProperties, LimiterConfig (Lettuce REJECT_COMMANDS)
    ├── audit                  Slf4jAuditLog (logger oms.auth.audit)
    ├── rest                   AuthController, AuthExceptionHandler, dto
    ├── web                    RequestGuardFilter (415, 413, no-store), AccessLogFilter
    ├── security               SecurityConfig, GatewayClientRule, ManagementPortRequestMatcher, denial metrics
    └── metrics, config        MicrometerAuthMetrics; the clock, the budgets, the floor, the session-end executor,
                               SignInService; JsonOnlyConfig
```

## Invariants (security boundary: passwords and tokens pass through here)

1. **Nothing secret in a log line**, `toString`, exception message or metric: passwords, refresh and access tokens,
   client secrets, `Authorization` values, and the handle of a sign-in or sign-up.
   - oms-core's request logging stays off (`app.logging.http.enabled: false`), `spring.mvc.log-request-details: false`,
     JSON parse errors do not quote the whole body (`spring.jackson.parser.include-source-in-location: false`), but their
     message can still hold a value: never log it. Spring's form filter is off (`spring.mvc.formcontent.filter.enabled`):
     it would read a form body of any size before the token check.
   - The loggers pinned at INFO in `application.yaml` are **never lowered** (they log bodies, arguments or headers
     below INFO). `ApplicationConfigTest` checks each pin.
   - **No Bean Validation** (no `spring-boot-starter-validation`): a validation failure logs the rejected value. The
     domain checks values, and every type holding a secret redacts `toString` and is listed in `RedactionTest`.
   - Every answer is JSON whatever `Accept` asks for (`JsonOnlyConfig`): with `text/html` honoured, every handler fails and
     Spring logs the original exception.
   - Error logs carry the exception class only (`AuthExceptionHandler`): an unexpected 500 logs a stack trace with every
     message removed (`RedactedTest`: a handler that fails itself sends the original exception to Tomcat's log);
     a JSON parse error answers a fixed message.
   - `SecretLoggingDebugTest` and `SecretLoggingTraceTest` run the shipped configuration with the root logger at DEBUG
     and TRACE, send real requests and fail on any secret in any line, startup included. Release blockers (ADR 0009);
     part of `./gradlew test`.
2. **No `/v1` chain, no user endpoint**: `/v1/**` and every path outside `/internal/**` are denied. Actuator only on
   the management port (health, metrics).
3. **Never trust forwarded headers** (`server.forward-headers-strategy: none`): the client IP comes only from the
   header oms-gateway sets.
4. The audit logger `oms.auth.audit` (BR-USR-12, `logback-spring.xml`) has its own appender; it is the only logger that
   may carry a client IP (`event=SIGN_IN_FAILED reason=… clientIp=…`, + userId for NOT_STAFF and ADMIN_ACCOUNT;
   `event=SIGN_UP_REFUSED reason=… clientIp=…`; `event=PASSWORD_CHANGE_REFUSED reason=PASSWORD_POLICY|
   CURRENT_PASSWORD_INVALID|RATE_LIMITED clientIp=… userId=…`; never the handle). The secret-logging tests check both: no handle or password anywhere, the address only on audit lines.
5. **One answer for every refused sign-in**: never read `error_description`, never answer 503 after the password was
   sent, never let what follows a correct password (account read, admin 401, session end) change what a later request
   gets (no breaker sees those calls; an admin 401 only asks for an early token fetch).

## Git workflow

`master` and `develop`; `develop` is the default branch. Branch from `develop` (`feature/…`, `fix/…`), PR into
`develop`. Never push to `master` or `develop`.

## Build & run

- `./gradlew test`: unit, slice, config and log-capture tests (no Docker; Redis is pointed at a closed port, so the
  counter fails open). `./gradlew integrationTest`: the real servers (ports), a Redis 7 container (`SignInIT`, `AccountActionsIT`,
  `SignInTimingIT`, `RefreshRotationIT`, `RequestIdIT`, all through `SignInContainers`; users the realm lacks are created through the master admin; CHANGED_SIGNED_OUT has no IT,
  as making the new-password grant fail needs fault injection: unit tests only), and a Keycloak 26.8.2 container built in one place (`support/KeycloakContainers`) importing
  `src/integrationTest/resources/keycloak/realm-oms.json` with the common-password list beside it
  (`keycloak/password-blacklists/`, the list and its SecLists licence notice): byte-equal copies of the development
  repo's files (`RealmCopyDriftIT` checks all three locally; copy them again after a change there). The container's port is published on 127.0.0.1 only: published on every interface, Docker Desktop shows
  Keycloak a non-private address and the realm (`sslRequired: external`) answers 403.
- Locally `../oms-core` is used as a composite build; CI uses `coreVersion` from GitHub Packages (ADR 0005). The
  oms-core package must grant this repository read access (*Package settings → Manage Actions access*), or CI cannot
  download it.
- Run: `OMS_SECURITY_ISSUER_URI`, `OMS_SECURITY_JWK_SET_URI`, `KEYCLOAK_BASE_URL`, `OMS_AUTH_CLIENT_SECRET`,
  `OMS_AUTH_ADMIN_CLIENT_SECRET` and `OMS_AUTH_LIMITER_KEY` (≥ 32 bytes) are required (no default; an empty value stops
  the startup), or `SPRING_PROFILES_ACTIVE=localdev` for the local Keycloak and Redis (`development` repo, port 8180,
  its local-only secrets). Redis: `REDIS_HOST`, `REDIS_PORT`, and `SPRING_DATA_REDIS_USERNAME` /
  `SPRING_DATA_REDIS_PASSWORD` where Redis has an ACL user (none locally: open question 75); with a user, also
  `SPRING_DATA_REDIS_SSL_ENABLED=true`, or the credentials cross the network in clear.
- In Docker: `Dockerfile` copies the jar that `./gradlew bootJar` built; `development`'s `docker/apps.sh up` builds and starts it with the other services
  (its `docs/local-apps.md`). A setting with a `localhost` default needs its container address in that repo's `docker-compose.apps.yml`.

## Alerts

`auth.keycloak.misconfigured` > 0; a breaker open (`resilience4j.circuitbreaker.state{name}`);
`auth.admin_token.valid` = 0; `auth.refresh{outcome=unavailable}` or `auth.sign_out{outcome=unavailable}` rising;
`security.jwks.fetch.failures` > 0; `auth.limiter.unavailable` > 0; `auth.sign_in.floor_overrun` > 0;
`auth.session.end.failed` > 0; `tomcat.threads.busy` near `tomcat.threads.config.max` (refusals hold threads for
the floor); `auth.sign_in{outcome=busy}` > 0 (100 sign-ins at once on an instance: a guessing flood, or Keycloak so slow that sign-ins
pile up); `auth.sign_in.refusal.work` p99 above floor / 1.5; `auth.sign_in{outcome=not_staff}` rising (a broken `staff`-group permission makes every
staff sign-in look like a wrong password); `auth.sign_in{outcome=grant_unavailable}` or `check_unavailable` rising; `auth.sign_up{outcome=unavailable}` or
`auth.sign_out_everywhere{outcome=unavailable}` rising (a 403 to a create, a broken `staff`-group permission, counts as
`auth.keycloak.misconfigured` and answers 503); `auth.password_change{outcome=unknown}` > 0 and
`auth.password.sign_out_failed` > 0 (a changed password with other sessions maybe still open);
`auth.password_change{outcome=not_staff}` rising (a reset permission missing from `oms-auth-admin` answers 403, which
signs every user out on change).

## Pitfalls

- Do not add `spring.profiles.include: core`: oms-core's `application-core.yaml` turns the API docs on and sets AWS
  client values.
- A RANDOM_PORT test is a stated exception to sa-testing-strategy rule 8: MockMvc cannot show real ports or Tomcat's
  logging.
- Keycloak's password grant is removed in OAuth 2.1: a Keycloak upgrade must be checked for it (ADR 0009).
- Never set the system properties `jdk.httpclient.HttpClient.log` or `jdk.internal.httpclient.debug`: the JDK HTTP
  client then logs headers (the second straight to `System.err`, around logback), and no logger pin stops it. The
  startup fails when either is set (`KeycloakHttp`).
- Framework errors (405, 404, 406 …) answer an `ErrorResponse` whose code is the status name (`AuthExceptionHandler`).
- Never pin `io.lettuce.core` lower than INFO: DEBUG logs Redis commands with their arguments.
- A `LettuceClientConfigurationBuilderCustomizer` must **mutate** Boot's client options, never replace them: a fresh
  `ClientOptions` drops the 500 ms connect timeout to Lettuce's 10 s (`LettuceOptionsTest`).
- Rotating `OMS_AUTH_LIMITER_KEY` resets every sign-in counter.
- Sign out everywhere ends the sessions, not the access tokens already issued: BR-USR-11's "within 5 minutes" holds
  only while the realm's `accessTokenLifespan` stays 300 s.
- `AccountActionsIT`, `RefreshRotationIT` and `RequestIdIT` share the Keycloak container with `SignInIT`, which expects the platform admin to hold no
  session: a test that opens one must end it.
- The `sessionEndExecutor` bean (a `ThreadPoolTaskExecutor`) makes Boot's `applicationTaskExecutor` back off: any
  future `@Async` or MVC async work would run on its 2 threads. Give such work its own executor.
- The Boot 3.2.3 BOM would force commons-lang3 3.13; oms-core and Testcontainers 1.21 need 3.18 (`build.gradle`).
