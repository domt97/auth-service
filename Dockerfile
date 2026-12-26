# The image of auth-service: a jar that is already built, on a Java 17 runtime.
#   ./gradlew bootJar && docker build -t oms/auth-service:local .
# The jar is built outside, so no GitHub Packages token gets near an image and a local build uses ../oms-core (ADR 0005).
# No profile is active by default. Only REDIS_HOST and REDIS_PORT have local defaults, which are used silently when not set. The others stop the start.
# A real environment must set (and pin a fuller tag than 17-jre):
#   REDIS_HOST, REDIS_PORT, KEYCLOAK_BASE_URL, OMS_AUTH_CLIENT_SECRET, OMS_AUTH_ADMIN_CLIENT_SECRET, OMS_AUTH_LIMITER_KEY
#   SPRING_DATA_REDIS_USERNAME, _PASSWORD, _SSL_ENABLED where Redis has a user (CLAUDE.md)
#   OMS_SECURITY_ISSUER_URI, OMS_SECURITY_JWK_SET_URI

FROM eclipse-temurin:17-jre AS layers
WORKDIR /work
# Fails when more than one jar is there (an old version): run ./gradlew clean bootJar.
COPY build/libs/*.jar app.jar
RUN java -Djarmode=layertools -jar app.jar extract

FROM eclipse-temurin:17-jre
RUN useradd --system --uid 10001 --no-create-home app
WORKDIR /app
# From the layer that changes least to the one that changes with every build.
COPY --from=layers /work/dependencies/ ./
COPY --from=layers /work/spring-boot-loader/ ./
COPY --from=layers /work/snapshot-dependencies/ ./
COPY --from=layers /work/application/ ./
USER 10001
# The heap follows the container's memory limit; the rest is for threads, classes and buffers.
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=60 -XX:+ExitOnOutOfMemoryError"
# 8088 API; 9088 actuator, never on a public network.
EXPOSE 8088 9088
# Exec form: java gets the stop signal itself.
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
