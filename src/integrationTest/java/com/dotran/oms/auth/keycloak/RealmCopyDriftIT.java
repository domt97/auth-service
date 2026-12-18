package com.dotran.oms.auth.keycloak;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The realm the Keycloak tests import is a byte-equal copy of the development repo's {@code realm-oms.json}. Checked
 * locally only (the workspace layout has {@code ../development}); CI has no sibling and skips it. After a realm change:
 * copy the file again.
 */
@DisplayName("Realm copy")
class RealmCopyDriftIT {

    @Test
    @DisplayName("src/integrationTest/resources/keycloak/realm-oms.json equals ../development/docker/keycloak/realm-oms.json")
    void sameAsDevelopment() throws Exception {
        Path source = Path.of("../development/docker/keycloak/realm-oms.json");
        assumeTrue(Files.isRegularFile(source), "no ../development checkout (CI)");
        assertThat(Files.readAllBytes(Path.of("src/integrationTest/resources/keycloak/realm-oms.json")))
                .as("copy the realm file again").isEqualTo(Files.readAllBytes(source));
    }
}
