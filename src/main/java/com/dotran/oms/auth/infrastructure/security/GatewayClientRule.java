package com.dotran.oms.auth.infrastructure.security;

import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import java.util.function.Supplier;

/**
 * Only oms-gateway may call this service (ADR 0009): a valid service token (audience {@code oms-auth-internal},
 * checked by oms-core's decoder) whose {@code azp} is the gateway's client. An authorization rule, so a wrong
 * {@code azp} is 403 FORBIDDEN (counted as a denial); no token stays 401 (anonymous is sent to the entry point).
 * Keycloak sets {@code azp} to the client the token was issued to; an audience mapper on another client cannot change
 * it.
 */
public class GatewayClientRule implements AuthorizationManager<RequestAuthorizationContext> {

    private final String gatewayClient;

    public GatewayClientRule(String gatewayClient) {
        if (gatewayClient == null || gatewayClient.isBlank()) {
            throw new IllegalStateException("app.security.gateway-client is required");
        }
        this.gatewayClient = gatewayClient;
    }

    @Override
    public AuthorizationDecision check(Supplier<Authentication> authentication, RequestAuthorizationContext context) {
        Authentication auth = authentication.get();
        if (auth instanceof JwtAuthenticationToken jwt && jwt.isAuthenticated()) {
            return new AuthorizationDecision(gatewayClient.equals(jwt.getToken().getClaimAsString("azp")));
        }
        return new AuthorizationDecision(false);
    }
}
