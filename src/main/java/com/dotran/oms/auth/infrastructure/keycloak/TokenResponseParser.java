package com.dotran.oms.auth.infrastructure.keycloak;

import com.dotran.oms.auth.domain.model.AccessToken;
import com.dotran.oms.auth.domain.model.RefreshToken;
import com.dotran.oms.auth.domain.model.TokenGrant;
import com.dotran.oms.core.domain.id.UserId;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.Base64;
import java.util.Optional;

/**
 * Reads a token-endpoint answer. The user is the {@code sub} of the access token's payload, decoded without checking
 * the signature: the token comes straight from Keycloak over this service's own connection, and the resource servers
 * check it on every use. An answer without both tokens, their lifetimes or a valid {@code sub} is unusable.
 */
final class TokenResponseParser {

    private final ObjectMapper json;

    TokenResponseParser(ObjectMapper json) {
        this.json = json;
    }

    /** Empty when the answer cannot be used (counted as a misconfiguration by the caller). */
    Optional<TokenGrant> grant(byte[] body) {
        try {
            JsonNode node = json.readTree(body);
            if (node == null || !node.isObject()) {
                return Optional.empty();
            }
            String access = text(node, "access_token");
            String refresh = text(node, "refresh_token");
            JsonNode expiresIn = node.get("expires_in");
            JsonNode refreshExpiresIn = node.get("refresh_expires_in");
            if (access == null || refresh == null || expiresIn == null || !expiresIn.canConvertToLong()
                    || refreshExpiresIn == null || !refreshExpiresIn.canConvertToLong()) {
                return Optional.empty();
            }
            Optional<UserId> user = subject(access);
            if (user.isEmpty()) {
                return Optional.empty();
            }
            return Optional.of(new TokenGrant(user.get(), null, AccessToken.of(access), expiresIn.asLong(),
                    RefreshToken.of(refresh), refreshExpiresIn.asLong()));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /** The refresh token of an answer, when it has a usable one (to end the session of an otherwise unusable answer). */
    Optional<RefreshToken> refreshToken(byte[] body) {
        try {
            JsonNode node = json.readTree(body);
            String refresh = node == null || !node.isObject() ? null : text(node, "refresh_token");
            return refresh == null || refresh.length() > RefreshToken.MAX_LENGTH ? Optional.empty()
                    : Optional.of(RefreshToken.of(refresh));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /** The access token and its lifetime in seconds of a client-credentials answer (the admin token). */
    Optional<AdminToken> adminToken(byte[] body) {
        try {
            JsonNode node = json.readTree(body);
            String access = node == null ? null : text(node, "access_token");
            JsonNode expiresIn = node == null ? null : node.get("expires_in");
            if (access == null || expiresIn == null || !expiresIn.canConvertToLong() || expiresIn.asLong() <= 0) {
                return Optional.empty();
            }
            return Optional.of(new AdminToken(access, expiresIn.asLong()));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    record AdminToken(String value, long expiresIn) {
        @Override
        public String toString() {
            return "AdminToken[expiresIn=" + expiresIn + ", value=redacted]";
        }
    }

    Optional<UserId> subject(String jwt) {
        String[] parts = jwt.split("\\.", -1);
        if (parts.length != 3) {
            return Optional.empty();
        }
        try {
            JsonNode payload = json.readTree(Base64.getUrlDecoder().decode(parts[1]));
            String sub = payload == null ? null : text(payload, "sub");
            return sub != null && UserId.isValid(sub) ? Optional.of(UserId.of(sub)) : Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value != null && value.isTextual() && !value.asText().isBlank() ? value.asText() : null;
    }
}
