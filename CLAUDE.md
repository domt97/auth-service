# auth-service — staff sign-in in front of Keycloak

Part of the OMS. System-wide map, rules and other services: **`oms-workspace`**
(https://github.com/domt97/oms-workspace — `CLAUDE.md`, `architecture/`). The design of this service is ADR 0009 (staff
sign-in through an OMS form) on top of ADR 0008 (store staff identity); its rules are BR-USR-07..13; its rollout is
step 7c of `architecture/plans/store-staff-auth.md`. How much review a change gets: workspace `CLAUDE.md` → *Review
policy*. Branches, CI and oms-core releases: workspace `architecture/delivery.md`.

## Owns

The only component that talks to Keycloak for staff accounts (realm `oms` of the `development` repo): the password grant
on client `oms-auth`, refresh and logout, and the admin API on client `oms-auth-admin` (members of the `staff` group
only). It answers **only oms-gateway**, on `/internal/v1/auth/**`, with a client-credentials token of audience
`oms-auth-internal`. **No data of its own**: no database (oms-core's JPA starter is excluded), Keycloak owns the users;
later a Redis counter for the per-(handle, address) sign-in limit. Port **8088**; actuator on the management port
**9088**.

**Today: refresh and sign-out.** Sign-in (password grant, the per-(handle, address) counter, the timing floor, the
account check) arrives in PR 1b.

### Endpoints (`/internal/v1/auth`, JSON, `Cache-Control: no-store`, `@Hidden`)

| Endpoint | Body | Answers |
|----------|------|---------|
| `POST refreshes` | `{refreshToken}` | 200 `{userId, accessToken, accessExpiresIn, refreshToken, refreshExpiresIn}`; 400 VALIDATION; 401 SESSION_ENDED (`invalid_grant`); 503 AUTH_UNAVAILABLE + Retry-After |
| `POST sign-outs` | `{refreshToken}` | 204 (also when the session is already over); 400 VALIDATION; 503 AUTH_UNAVAILABLE + Retry-After |

Every endpoint also answers 401 (no or bad token, wrong audience), 403 FORBIDDEN (`azp` not `oms-gateway`), 415 (not
JSON) and 413 (body over 4 KB, also chunked). Budgets: refresh 4 s, sign-out 3 s (`app.auth.budget.*`); the gateway's
timeout must be longer.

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
  refused; admin 403/404 → not visible.
- Two breakers (resilience4j; window 20, minimum 10, 50 %, open 10 s, 3 half-open; slow calls not counted):
  `keycloak-token` (grant, refresh, logout; `invalid_grant` is a success, a misconfiguration a failure) and
  `keycloak-admin` (**only** the scheduled admin-token fetch).
- `AdminTokenHolder`: client credentials of `oms-auth-admin`, **fetched only by the scheduler** (every 5 s, when none is
  held or less than 30 s is left). A failed fetch keeps the held token until its expiry. An admin 401 on a request asks
  for an early fetch (next tick, not recorded in the breaker) and never drops the held token: what happens on a
  request after a correct password must never change what the next request gets.
- `KeycloakAccountDirectory` (used by sign-in in PR 1b): `GET users/{id}` + `role-mappings/realm/composite` with the
  held token; feeds no breaker.

## Layout

```
com.dotran.oms.auth
├── AuthServiceApplication     scans com.dotran.oms, minus oms-core's cloud package and its GlobalExceptionHandler
├── domain                     RefreshToken, AccessToken, TokenGrant (all redact toString), InvalidInputException
├── application                RefreshSessionService, SignOutService, Deadline, AuthBudgets;
│                              ports IdentityProvider, AccountDirectory, AuthMetrics
└── infrastructure
    ├── keycloak               KeycloakHttp, KeycloakErrorMapper, KeycloakIdentityProvider, AdminTokenHolder,
    │                          KeycloakAccountDirectory, KeycloakConfig (breakers), KeycloakProperties
    ├── rest                   AuthController, AuthExceptionHandler, dto
    ├── web                    RequestGuardFilter (415, 413, no-store), AccessLogFilter
    ├── security               SecurityConfig, GatewayClientRule, ManagementPortRequestMatcher, denial metrics
    └── metrics, config        MicrometerAuthMetrics; the clock and the budgets
```

## Invariants (security boundary: passwords and tokens pass through here)

1. **Nothing secret in a log line**, `toString`, exception message or metric: passwords, refresh and access tokens,
   client secrets, `Authorization` values, and the handle of a sign-in.
   - oms-core's request logging stays off (`app.logging.http.enabled: false`), `spring.mvc.log-request-details: false`,
     JSON parse errors do not quote the body (`spring.jackson.parser.include-source-in-location: false`).
   - The loggers pinned at INFO in `application.yaml` are **never lowered** (they log bodies, arguments or headers
     below INFO). `ApplicationConfigTest` checks each pin.
   - **No Bean Validation** (no `spring-boot-starter-validation`): a validation failure logs the rejected value. The
     domain checks values, and every type holding a secret redacts `toString` and is listed in `RedactionTest`.
   - Error logs carry the exception class only (`AuthExceptionHandler`): an unexpected 500 logs a stack trace with every
     message removed; a JSON parse error answers a fixed message.
   - `SecretLoggingDebugTest` and `SecretLoggingTraceTest` run the shipped configuration with the root logger at DEBUG
     and TRACE, send real requests and fail on any secret in any line, startup included. Release blockers (ADR 0009);
     part of `./gradlew test`.
2. **No `/v1` chain, no user endpoint**: `/v1/**` and every path outside `/internal/**` are denied. Actuator only on
   the management port (health, metrics).
3. **Never trust forwarded headers** (`server.forward-headers-strategy: none`): the client IP comes only from the
   header oms-gateway sets.
4. The audit logger `oms.auth.audit` (BR-USR-12, `logback-spring.xml`) has its own appender; it is the only logger that
   may carry a client IP.

## Git workflow

`master` and `develop`; `develop` is the default branch. Branch from `develop` (`feature/…`, `fix/…`), PR into
`develop`. Never push to `master` or `develop`.

## Build & run

- `./gradlew test`: unit, slice, config and log-capture tests (no Docker). `./gradlew integrationTest`: the real
  servers (ports), and a Keycloak 26.8.2 container importing `src/integrationTest/resources/keycloak/realm-oms.json`, a
  byte-equal copy of the development realm (`RealmCopyDriftIT` checks it locally; copy the file again after a realm
  change). The container's port is published on 127.0.0.1 only: published on every interface, Docker Desktop shows
  Keycloak a non-private address and the realm (`sslRequired: external`) answers 403.
- Locally `../oms-core` is used as a composite build; CI uses `coreVersion` from GitHub Packages (ADR 0005). The
  oms-core package must grant this repository read access (*Package settings → Manage Actions access*), or CI cannot
  download it.
- Run: `OMS_SECURITY_ISSUER_URI`, `OMS_SECURITY_JWK_SET_URI`, `KEYCLOAK_BASE_URL`, `OMS_AUTH_CLIENT_SECRET` and
  `OMS_AUTH_ADMIN_CLIENT_SECRET` are required (no default; an empty value stops the startup), or
  `SPRING_PROFILES_ACTIVE=localdev` for the local Keycloak (`development` repo, port 8180, its local-only secrets).

## Alerts

`auth.keycloak.misconfigured` > 0; a breaker open (`resilience4j.circuitbreaker.state{name}`);
`auth.admin_token.valid` = 0; `auth.refresh{outcome=unavailable}` or `auth.sign_out{outcome=unavailable}` rising;
`security.jwks.fetch.failures` > 0. Sign-in adds its own in PR 1b.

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
- The Boot 3.2.3 BOM would force commons-lang3 3.13; oms-core and Testcontainers 1.21 need 3.18 (`build.gradle`).
