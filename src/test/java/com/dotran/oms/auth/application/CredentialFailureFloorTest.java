package com.dotran.oms.auth.application;

import com.dotran.oms.auth.application.port.out.AuthMetrics;
import com.dotran.oms.auth.support.MutableClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@DisplayName("CredentialFailureFloor")
class CredentialFailureFloorTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
    private final List<Duration> slept = new ArrayList<>();
    private final AuthMetrics metrics = mock(AuthMetrics.class);
    private final CredentialFailureFloor floor =
            new CredentialFailureFloor(Duration.ofSeconds(1), clock, slept::add, metrics);

    @Test
    @DisplayName("pads to the floor counted from the start")
    void pads() {
        Instant started = clock.instant();
        clock.advance(Duration.ofMillis(300));
        floor.await(started);
        assertThat(slept).containsExactly(Duration.ofMillis(700));
        verifyNoInteractions(metrics);
    }

    @Test
    @DisplayName("exactly at the floor: no sleep, no overrun")
    void exact() {
        Instant started = clock.instant();
        clock.advance(Duration.ofSeconds(1));
        floor.await(started);
        assertThat(slept).isEmpty();
        verifyNoInteractions(metrics);
    }

    @Test
    @DisplayName("past the floor: no sleep, an overrun counted")
    void overrun() {
        Instant started = clock.instant();
        clock.advance(Duration.ofMillis(1200));
        floor.await(started);
        assertThat(slept).isEmpty();
        verify(metrics).floorOverrun();
    }

    @Test
    @DisplayName("interrupted: returns with the interrupt flag kept")
    void interrupted() {
        CredentialFailureFloor f = new CredentialFailureFloor(Duration.ofSeconds(1), clock, d -> {
            throw new InterruptedException();
        }, metrics);
        f.await(clock.instant());
        assertThat(Thread.interrupted()).isTrue();
    }

    @Test
    @DisplayName("a zero or negative floor stops the startup; end() is start + floor")
    void positive() {
        assertThatThrownBy(() -> new CredentialFailureFloor(Duration.ofMillis(-1), clock, slept::add, metrics))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new CredentialFailureFloor(Duration.ZERO, clock, slept::add, metrics))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(floor.end(clock.instant())).isEqualTo(clock.instant().plusSeconds(1));
    }
}
