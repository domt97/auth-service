package com.dotran.oms.auth.logging;

import org.junit.jupiter.api.DisplayName;
import org.springframework.boot.test.context.SpringBootTest;

/** {@link SecretLoggingTestBase} with the root logger at TRACE. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "management.server.port=0",
        "logging.level.root=TRACE"
})
@DisplayName("No secret in the logs, root at TRACE")
class SecretLoggingTraceTest extends SecretLoggingTestBase {
}
