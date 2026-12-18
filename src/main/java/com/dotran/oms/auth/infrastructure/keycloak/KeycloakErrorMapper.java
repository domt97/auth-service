package com.dotran.oms.auth.infrastructure.keycloak;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Sorts a Keycloak answer by its HTTP status and its {@code error} field only. {@code error_description} is never read:
 * it differs between an unknown user, a wrong password, a locked or disabled account, and reading it would let the
 * answers differ (ADR 0009, one answer for every credential failure).
 */
final class KeycloakErrorMapper {

    enum Kind {
        /** 2xx. */
        OK,
        /** 400 {@code invalid_grant}: refused credentials, an ended session, or a logout of an ended session. */
        INVALID_GRANT,
        /** Any other 4xx (or 1xx/3xx): our configuration is wrong; logged at ERROR and counted. */
        MISCONFIGURED,
        /** 429, 5xx. */
        UNAVAILABLE,
        /** Admin API 401: the admin token was refused. */
        ADMIN_TOKEN_REFUSED,
        /** Admin API 403/404: the user is not a member of {@code staff} (or gone). */
        NOT_VISIBLE
    }

    private final ObjectMapper json;

    KeycloakErrorMapper(ObjectMapper json) {
        this.json = json;
    }

    Kind token(KeycloakResponse response) {
        int s = response.status();
        if (s >= 200 && s < 300) {
            return Kind.OK;
        }
        if (s == 429 || s >= 500) {
            return Kind.UNAVAILABLE;
        }
        if (s == 400 && "invalid_grant".equals(errorField(response.body()))) {
            return Kind.INVALID_GRANT;
        }
        return Kind.MISCONFIGURED;
    }

    Kind admin(KeycloakResponse response) {
        int s = response.status();
        if (s >= 200 && s < 300) {
            return Kind.OK;
        }
        if (s == 429 || s >= 500) {
            return Kind.UNAVAILABLE;
        }
        if (s == 401) {
            return Kind.ADMIN_TOKEN_REFUSED;
        }
        if (s == 403 || s == 404) {
            return Kind.NOT_VISIBLE;
        }
        return Kind.MISCONFIGURED;
    }

    /** The {@code error} field of a JSON object, or null when the body is not one. */
    String errorField(byte[] body) {
        try {
            JsonNode node = json.readTree(body);
            JsonNode error = node == null ? null : node.get("error");
            return error != null && error.isTextual() ? error.asText() : null;
        } catch (Exception e) {
            return null;
        }
    }
}
