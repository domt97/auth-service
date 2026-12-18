package com.dotran.oms.auth.application;

import com.dotran.oms.auth.support.MutableClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Deadline")
class DeadlineTest {

    @Test
    @DisplayName("remaining shrinks with the clock and never goes below zero")
    void remaining() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-18T10:00:00Z"));
        Deadline deadline = Deadline.after(clock, Duration.ofSeconds(4));
        assertThat(deadline.remaining()).isEqualTo(Duration.ofSeconds(4));
        clock.advance(Duration.ofMillis(3500));
        assertThat(deadline.remaining()).isEqualTo(Duration.ofMillis(500));
        assertThat(deadline.isOver()).isFalse();
        clock.advance(Duration.ofSeconds(1));
        assertThat(deadline.remaining()).isZero();
        assertThat(deadline.isOver()).isTrue();
    }
}
