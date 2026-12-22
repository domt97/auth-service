package com.dotran.oms.auth.keycloak;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The realm, the common-password list and its licence notice the Keycloak tests use are byte-equal copies of the
 * development repo's files. Checked locally only (the workspace layout has {@code ../development}); CI has no sibling
 * and skips it. After a change there: copy the files again.
 */
@DisplayName("Realm copy")
class RealmCopyDriftIT {

    @ParameterizedTest(name = "src/integrationTest/resources/keycloak/{0} equals ../development/docker/keycloak/{0}")
    @ValueSource(strings = {"realm-oms.json", "password-blacklists/oms-common-passwords-v1.txt",
            "password-blacklists/LICENSE-SecLists"})
    void sameAsDevelopment(String file) throws Exception {
        Path source = Path.of("../development/docker/keycloak", file);
        assumeTrue(Files.isRegularFile(source), "no ../development checkout (CI)");
        assertThat(Files.readAllBytes(Path.of("src/integrationTest/resources/keycloak", file)))
                .as("copy " + file + " again").isEqualTo(Files.readAllBytes(source));
    }
}
