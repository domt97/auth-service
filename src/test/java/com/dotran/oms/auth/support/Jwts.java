package com.dotran.oms.auth.support;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** An unsigned JWT-shaped string with the given payload (the adapter reads {@code sub} without checking a signature). */
public final class Jwts {

    private Jwts() {
    }

    public static String withPayload(String json) {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        return b64.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString(json.getBytes(StandardCharsets.UTF_8)) + ".c2ln";
    }
}
