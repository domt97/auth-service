# auth-service

Staff sign-in, refresh and sign-out for the OMS, in front of Keycloak (ADR 0009). Internal only: it answers oms-gateway
alone. No database.

```bash
./gradlew test                                  # unit and config tests
./gradlew integrationTest                       # real servers (Docker later)
SPRING_PROFILES_ACTIVE=localdev ./gradlew bootRun   # against the local Keycloak (development repo)
```

Port 8088, actuator on 9088. Details for contributors: `CLAUDE.md`; system map: `domt97/oms-workspace`.
