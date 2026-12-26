# auth-service

Staff sign-in, refresh and sign-out for the OMS, in front of Keycloak (ADR 0009). Internal only: it answers oms-gateway
alone. No database; a Redis counter limits sign-in attempts.

```bash
./gradlew test                                  # unit and config tests
./gradlew integrationTest                       # real servers, Keycloak and Redis containers (Docker)
SPRING_PROFILES_ACTIVE=localdev ./gradlew bootRun   # against the local Keycloak and Redis (development repo)
(cd ../development/docker && ./apps.sh up auth-service)   # as a container (development repo, docs/local-apps.md)
```

Port 8088, actuator on 9088. Details for contributors: `CLAUDE.md`; system map: `domt97/oms-workspace`.
