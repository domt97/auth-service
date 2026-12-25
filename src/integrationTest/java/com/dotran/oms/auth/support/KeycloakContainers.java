package com.dotran.oms.auth.support;

import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

import java.time.Duration;
import java.util.Map;

/**
 * The one way the ITs build a Keycloak: 26.8.2 importing the development realm and its common-password list (both
 * byte-equal copies, {@code RealmCopyDriftIT}), with the development repo's local-only secrets, as the development
 * compose runs it. Not started here: each caller decides its lifetime.
 */
public final class KeycloakContainers {

    public static final String IMAGE = "quay.io/keycloak/keycloak:26.8.2";
    /** The realm's users' password ({@code OMS_LOCAL_USER_PASSWORD}). */
    public static final String USER_PASSWORD = "local-password";
    /** The list's file name: the realm's {@code passwordBlacklist(…)} names it. */
    public static final String PASSWORD_LIST = "oms-common-passwords-v1.txt";
    private static final String LIST_DIR = "/opt/keycloak/blacklists";

    private KeycloakContainers() {
    }

    public static GenericContainer<?> create() {
        return new GenericContainer<>(IMAGE)
                .withExposedPorts(8080)
                .withEnv(Map.ofEntries(
                        Map.entry("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
                        Map.entry("KC_BOOTSTRAP_ADMIN_PASSWORD", "local-admin"),
                        Map.entry("OMS_GATEWAY_CLIENT_SECRET", "local-oms-gateway-secret"),
                        Map.entry("ORDER_SERVICE_CLIENT_SECRET", "local-order-service-secret"),
                        Map.entry("CART_SERVICE_CLIENT_SECRET", "local-cart-service-secret"),
                        Map.entry("OPS_CLIENT_SECRET", "local-ops-secret"),
                        Map.entry("OMS_LOCAL_USER_PASSWORD", USER_PASSWORD),
                        Map.entry("OMS_AUTH_CLIENT_SECRET", "local-oms-auth-secret"),
                        Map.entry("OMS_AUTH_ADMIN_CLIENT_SECRET", "local-oms-auth-admin-secret"),
                        // as in the development compose: where the realm's passwordBlacklist policy reads its list
                        Map.entry("KC_SPI_PASSWORD_POLICY__PASSWORD_BLACKLIST__BLACKLISTS_PATH", LIST_DIR)))
                .withCopyFileToContainer(MountableFile.forClasspathResource("keycloak/realm-oms.json"),
                        "/opt/keycloak/data/import/realm-oms.json")
                .withCopyFileToContainer(MountableFile.forClasspathResource(
                        "keycloak/password-blacklists/" + PASSWORD_LIST), LIST_DIR + "/" + PASSWORD_LIST)
                .withCommand("start-dev", "--import-realm")
                // Published on 127.0.0.1 only, as in the development compose: published on every interface, Docker
                // Desktop shows Keycloak a non-private source address and the realm (sslRequired: external) answers 403.
                .withCreateContainerCmdModifier(cmd -> cmd.getHostConfig().withPortBindings(
                        new PortBinding(Ports.Binding.bindIp("127.0.0.1"), ExposedPort.tcp(8080))))
                .waitingFor(Wait.forLogMessage(".*Listening on: http://0\\.0\\.0\\.0:8080.*", 1)
                        .withStartupTimeout(Duration.ofMinutes(3)));
    }

    /** 127.0.0.1, where the port is published. */
    public static String url(GenericContainer<?> keycloak) {
        return "http://127.0.0.1:" + keycloak.getMappedPort(8080);
    }
}
