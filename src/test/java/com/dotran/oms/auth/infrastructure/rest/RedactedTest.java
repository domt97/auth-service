package com.dotran.oms.auth.infrastructure.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Redacted")
class RedactedTest {

    private static String printed(Throwable failure) {
        StringWriter out = new StringWriter();
        AuthExceptionHandler.Redacted.of(failure).printStackTrace(new PrintWriter(out));
        return out.toString();
    }

    @Test
    @DisplayName("keeps every class and stack frame of a chain, and no message")
    void chain() {
        IllegalStateException failure = new IllegalStateException("s3cret", new RuntimeException("s3cret",
                new IllegalArgumentException("s3cret")));
        failure.addSuppressed(new RuntimeException("s3cret"));

        assertThat(printed(failure)).contains("java.lang.IllegalStateException")
                .contains("Caused by: java.lang.RuntimeException")
                .contains("Caused by: java.lang.IllegalArgumentException")
                .contains("RedactedTest.chain").doesNotContain("s3cret");
    }

    @Test
    @DisplayName("ends on a chain that loops")
    void loop() {
        RuntimeException first = new RuntimeException("s3cret");
        first.initCause(new RuntimeException("s3cret", first));

        assertThat(printed(first)).doesNotContain("s3cret");
    }
}
