package com.dotran.oms.auth.logging;

import org.junit.jupiter.api.DisplayName;
import org.springframework.boot.test.context.SpringBootTest;

/** {@link SecretLoggingTestBase} with the root logger at DEBUG. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "management.server.port=0",
        "logging.level.root=DEBUG"
})
@DisplayName("No secret in the logs, root at DEBUG")
class SecretLoggingDebugTest extends SecretLoggingTestBase {
}
