# auth-service — staff sign-in in front of Keycloak

Part of the OMS. System-wide map, rules and other services: **`oms-workspace`**
(https://github.com/domt97/oms-workspace — `CLAUDE.md`, `architecture/`). The design of this service is ADR 0009 (staff
sign-in through an OMS form) on top of ADR 0008 (store staff identity); its rules are BR-USR-07..13; its rollout is
step 7c of `architecture/plans/store-staff-auth.md`. How much review a change gets: workspace `CLAUDE.md` → *Review
policy*. Branches, CI and oms-core releases: workspace `architecture/delivery.md`.

## Owns

The only component that talks to Keycloak for staff accounts (realm `oms` of the `development` repo): the password grant
on client `oms-auth`, refresh and logout, and later the admin API on client `oms-auth-admin` (members of the `staff`
group only). It answers **only oms-gateway**, on `/internal/v1/auth/**`, with a client-credentials token of audience
`oms-auth-internal`. **No data of its own**: no database (oms-core's JPA starter is excluded), Keycloak owns the users;
later a Redis counter for the per-(handle, address) sign-in limit. Port **8088**; actuator on the management port
**9088**.

**Today: the skeleton only** — the security chains, the logging rules and their tests. No endpoint yet: PR 1a adds the
gateway rule (`azp` = `oms-gateway`), refresh, sign-out and the Keycloak adapter; PR 1b adds sign-in.

## Layout

```
com.dotran.oms.auth
├── AuthServiceApplication        scans com.dotran.oms, minus oms-core's cloud package (no AWS client)
└── infrastructure/security       SecurityConfig (internal chain, deny-all chain; no /v1 chain),
                                  ManagementPortRequestMatcher, MicrometerSecurityDenialListener
```
Hexagonal like every OMS service (`domain` ← `application` ← `infrastructure`) once the use cases arrive.

## Invariants (security boundary: passwords and tokens pass through here)

1. **Nothing secret in a log line**, `toString`, exception message or metric: passwords, refresh and access tokens,
   client secrets, `Authorization` values, and the handle of a sign-in.
   - oms-core's request logging stays off (`app.logging.http.enabled: false`), `spring.mvc.log-request-details: false`,
     JSON parse errors do not quote the body (`spring.jackson.parser.include-source-in-location: false`).
   - The loggers pinned at INFO in `application.yaml` are **never lowered** (they log bodies, arguments or headers
     below INFO). `ApplicationConfigTest` checks each pin.
   - **No Bean Validation** (no `spring-boot-starter-validation`): a validation failure logs the rejected value. The
     domain checks values and every type holding a secret redacts `toString`.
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

- `./gradlew test` — unit and config tests (no Docker). `./gradlew integrationTest` — the real servers (ports); later
  Keycloak and Redis in Testcontainers.
- Locally `../oms-core` is used as a composite build; CI uses `coreVersion` from GitHub Packages (ADR 0005). The
  oms-core package must grant this repository read access (*Package settings → Manage Actions access*), or CI cannot
  download it.
- Run: `OMS_SECURITY_ISSUER_URI` and `OMS_SECURITY_JWK_SET_URI` are required (no default), or
  `SPRING_PROFILES_ACTIVE=localdev` for the local Keycloak (`development` repo, port 8180).

## Pitfalls

- Do not add `spring.profiles.include: core`: oms-core's `application-core.yaml` turns the API docs on and sets AWS
  client values.
- A RANDOM_PORT test is a stated exception to sa-testing-strategy rule 8: MockMvc cannot show real ports or Tomcat's
  logging.
- Keycloak's password grant is removed in OAuth 2.1: a Keycloak upgrade must be checked for it (ADR 0009).
