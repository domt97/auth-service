package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.domain.model.Handle;
import com.dotran.oms.auth.application.Deadline;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.port.out.AccountDirectory;
import com.dotran.oms.auth.infrastructure.keycloak.KeycloakErrorMapper.Kind;
import com.dotran.oms.core.domain.id.UserId;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.time.Duration;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The account read of sign-in (step 5) and change password (step 2, which also takes the handle from it): {@code GET users/{id}} then {@code GET users/{id}/role-mappings/realm/composite}
 * with the admin token the scheduler holds. Feeds <b>no</b> circuit breaker and never drops the held token: these calls
 * run only after a correct password, so their outcomes must not change what any later request gets (CLAUDE.md, invariant 5).
 */
@Slf4j
class KeycloakAccountDirectory implements AccountDirectory {

    static final String OP = "account_read";
    static final String PLATFORM_ADMIN = "platform-admin";
    /** Keycloak user ids are UUIDs; anything else is never put into a URL. */
    private static final Pattern KEYCLOAK_ID = Pattern.compile("[A-Za-z0-9-]{1,64}");

    private final KeycloakProperties props;
    private final KeycloakHttp http;
    private final KeycloakErrorMapper errors;
    private final AdminTokenHolder adminToken;
    private final KeycloakCallMetrics metrics;
    private final ObjectMapper json;

    KeycloakAccountDirectory(KeycloakProperties props, KeycloakHttp http, KeycloakErrorMapper errors,
                             AdminTokenHolder adminToken, KeycloakCallMetrics metrics, ObjectMapper json) {
        this.props = props;
        this.http = http;
        this.errors = errors;
        this.adminToken = adminToken;
        this.metrics = metrics;
        this.json = json;
    }

    @Override
    public Account read(UserId userId, Deadline deadline) {
        if (!KEYCLOAK_ID.matcher(userId.getValue()).matches()) {
            metrics.call(OP, "bad_id");
            throw unavailable("BAD_ID");
        }
        String token = adminToken.current().orElseThrow(() -> {
            metrics.call(OP, "no_admin_token");
            return unavailable("NO_ADMIN_TOKEN");
        });
        KeycloakResponse user = get("/users/" + userId.getValue(), token, deadline);
        Kind kind = errors.admin(user);
        if (kind == Kind.NOT_VISIBLE) {
            metrics.call(OP, "not_visible");
            return new NotVisible(userId);
        }
        check(kind, user.status());
        KeycloakResponse roles = get("/users/" + userId.getValue() + "/role-mappings/realm/composite", token, deadline);
        Kind rolesKind = errors.admin(roles);
        if (rolesKind == Kind.NOT_VISIBLE) {
            metrics.call(OP, "not_visible");
            return new NotVisible(userId);
        }
        check(rolesKind, roles.status());
        Boolean platformAdmin = hasPlatformAdmin(roles.body());
        if (platformAdmin == null) {
            log.error("Keycloak account read answered a role list this service cannot read");
            metrics.misconfigured(OP);
            throw unavailable("MISCONFIGURED");
        }
        metrics.call(OP, "ok");
        return new StaffAccount(userId, platformAdmin, handleOf(user.body()));
    }

    private KeycloakResponse get(String path, String token, Deadline deadline) {
        try {
            return http.get(props.adminUri(path), token, deadline);
        } catch (KeycloakCallException e) {
            log.warn("Keycloak account read failed: {}", e.reason());
            metrics.call(OP, e.reason().name().toLowerCase(Locale.ROOT));
            throw unavailable(e.reason().name());
        }
    }

    private void check(Kind kind, int status) {
        switch (kind) {
            case OK -> {
            }
            case ADMIN_TOKEN_REFUSED -> {
                log.warn("Keycloak refused the admin token on an account read; an early fetch is requested");
                adminToken.requestEarlyFetch();
                metrics.call(OP, "admin_token_refused");
                throw unavailable("ADMIN_TOKEN_REFUSED");
            }
            case UNAVAILABLE -> {
                log.warn("Keycloak account read unavailable: status {}", status);
                metrics.call(OP, "unavailable");
                throw unavailable("UNAVAILABLE");
            }
            default -> {
                log.error("Keycloak account read answered status {} that this service cannot use: check the "
                        + "oms-auth-admin permission", status);
                metrics.misconfigured(OP);
                metrics.call(OP, "misconfigured");
                throw unavailable("MISCONFIGURED");
            }
        }
    }

    /** The user's {@code username} as a handle; null when there is none this service accepts. */
    private Handle handleOf(byte[] body) {
        try {
            JsonNode username = json.readTree(body).get("username");
            return username == null || !username.isTextual() ? null : Handle.parse(username.asText());
        } catch (Exception e) {
            return null; // never the value: it is a handle
        }
    }

    /** True/false from a role-representation array; null when the body is not one. */
    private Boolean hasPlatformAdmin(byte[] body) {
        try {
            JsonNode node = json.readTree(body);
            if (node == null || !node.isArray()) {
                return null;
            }
            for (JsonNode role : node) {
                JsonNode name = role.get("name");
                if (name != null && PLATFORM_ADMIN.equals(name.asText())) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            return null;
        }
    }

    private static IdentityProviderUnavailableException unavailable(String reason) {
        return new IdentityProviderUnavailableException(reason, Duration.ofSeconds(5));
    }
}
