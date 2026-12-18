package com.dotran.oms.auth.infrastructure.keycloak;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

/** An {@code application/x-www-form-urlencoded} body. Its values are secrets: {@link #toString()} shows names only. */
final class HttpForm {

    private final Map<String, String> fields = new LinkedHashMap<>();

    HttpForm with(String name, String value) {
        fields.put(name, value);
        return this;
    }

    byte[] encode() {
        return fields.entrySet().stream()
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&")).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        return "HttpForm" + fields.keySet() + "[values redacted]";
    }
}
