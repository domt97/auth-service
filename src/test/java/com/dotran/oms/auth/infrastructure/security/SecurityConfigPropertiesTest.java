package com.dotran.oms.auth.infrastructure.security;

import com.dotran.oms.core.security.OmsSecurityProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The committed security settings (application.yaml), checked in {@code ./gradlew test} because the integration job is
 * not a required check: a typo here could open the sign-in endpoints to any service. /internal ENFORCE with the
 * audience oms-auth-internal, no open path, no public docs.
 */
@DisplayName("oms.security in application.yaml")
class SecurityConfigPropertiesTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withInitializer(new ConfigDataApplicationContextInitializer());

    private OmsSecurityProperties bind(String... extra) {
        OmsSecurityProperties[] props = new OmsSecurityProperties[1];
        runner.withPropertyValues(extra).run(context -> props[0] =
                Binder.get(context.getEnvironment()).bind("oms.security", OmsSecurityProperties.class).get());
        return props[0];
    }

    @Test
    @DisplayName("internal ENFORCE, audience oms-auth-internal; no anonymous, authenticated, role or other permit paths; no public docs; valid")
    void committedSettings() {
        OmsSecurityProperties p = bind("OMS_SECURITY_ISSUER_URI=http://idp/realms/oms",
                "OMS_SECURITY_JWK_SET_URI=http://idp/realms/oms/certs");

        assertThat(p.getInternalMode()).isEqualTo(OmsSecurityProperties.InternalMode.ENFORCE);
        assertThat(p.getServiceAudience()).isEqualTo("oms-auth-internal");
        assertThat(p.getV1Mode()).isEqualTo(OmsSecurityProperties.V1Mode.ENFORCE);
        assertThat(p.getAnonymousPaths()).isEmpty();
        assertThat(p.getAuthenticatedPaths()).isEmpty();
        assertThat(p.getRolePaths()).isEmpty();
        assertThat(p.getOtherPermitPaths()).isEmpty();
        assertThat(p.isPublicDocs()).isFalse();
        assertThat(p.getIssuerUri()).isEqualTo("http://idp/realms/oms");
        p.validate();
    }

    @Test
    @DisplayName("localdev: the local Keycloak, still no public docs")
    void localdev() {
        OmsSecurityProperties p = bind("spring.profiles.active=localdev");

        assertThat(p.getIssuerUri()).isEqualTo("http://localhost:8180/realms/oms");
        assertThat(p.getJwkSetUri()).isEqualTo("http://localhost:8180/realms/oms/protocol/openid-connect/certs");
        assertThat(p.isPublicDocs()).isFalse();
        assertThat(p.getServiceAudience()).isEqualTo("oms-auth-internal");
        p.validate();
    }
}
