package com.dotran.oms.auth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.userdetails.UserDetailsService;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The whole application starts without a database or AWS (ADR 0009: auth-service has no data of its own): oms-core's
 * JPA starter is excluded in build.gradle and its {@code cloud} package is left out of the component scan. Also: no
 * generated in-memory user. The issuer and JWK URIs are dummies; nothing is fetched at startup.
 */
@SpringBootTest(properties = {
        "app.keycloak.base-url=http://127.0.0.1:9",
        "app.keycloak.token-client.secret=test-token-secret",
        "app.keycloak.admin-client.secret=test-admin-secret",
        "app.limiter.key-secret=test-limiter-key-0123456789abcdefghij",
        "oms.security.issuer-uri=http://idp.invalid/realms/oms",
        "oms.security.jwk-set-uri=http://idp.invalid/realms/oms/certs"
})
@DisplayName("Startup without a database or AWS")
class NoDataSourceStartupTest {

    @Autowired
    private ApplicationContext context;

    private static boolean onClasspath(String className) {
        try {
            Class.forName(className, false, NoDataSourceStartupTest.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    @Test
    @DisplayName("no DataSource, EntityManagerFactory or JPA classes")
    void noDatabase() {
        assertThat(context.getBeanNamesForType(javax.sql.DataSource.class)).isEmpty();
        assertThat(onClasspath("org.hibernate.SessionFactory")).isFalse();
        assertThat(onClasspath("com.zaxxer.hikari.HikariDataSource")).isFalse();
        assertThat(onClasspath("org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean")).isFalse();
        assertThat(Arrays.stream(context.getBeanDefinitionNames()))
                .noneMatch(name -> name.toLowerCase().contains("entitymanagerfactory"));
    }

    @Test
    @DisplayName("no oms-core cloud beans (S3 client, AWS properties)")
    void noCloudBeans() throws ClassNotFoundException {
        // The AWS SDK is on the runtime classpath only (oms-core's implementation dependency).
        Class<?> s3Client = Class.forName("software.amazon.awssdk.services.s3.S3Client");
        assertThat(context.getBeanNamesForType(s3Client)).isEmpty();
        assertThat(Arrays.stream(context.getBeanDefinitionNames()))
                .noneMatch(name -> context.getType(name) != null
                        && context.getType(name).getName().startsWith("com.dotran.oms.core.cloud."));
    }

    @Test
    @DisplayName("no generated in-memory user")
    void noUserDetailsService() {
        assertThat(context.getBeanNamesForType(UserDetailsService.class)).isEmpty();
    }
}
