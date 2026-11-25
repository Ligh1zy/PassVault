
"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |
"""

import pytest

from analysis.circuit_breaker import CircuitBreaker, CircuitState


class FakeClock:
    """A controllable clock for testing timeout behavior."""

    def __init__(self):
        self.current_time = 0

    def __call__(self):
        return self.current_time

    def advance(self, seconds):
        self.current_time += seconds


class TestCircuitBreaker:

    # ---------------------------------------------------------
    # Initialization tests
    # ---------------------------------------------------------

    def test_initial_state_is_closed(self):
        breaker = CircuitBreaker()

        assert breaker.state == CircuitState.CLOSED

    def test_initial_failure_count_is_zero(self):
        breaker = CircuitBreaker()

        assert breaker.failure_count == 0

    def test_default_configuration(self):
        breaker = CircuitBreaker()

        assert breaker.failure_threshold == 3
        assert breaker.recovery_timeout == 30

    def test_custom_configuration(self):
        breaker = CircuitBreaker(
            failure_threshold=5,
            recovery_timeout=60
        )

        assert breaker.failure_threshold == 5
        assert breaker.recovery_timeout == 60

    def test_invalid_failure_threshold_raises_value_error(self):
        with pytest.raises(ValueError):
            CircuitBreaker(failure_threshold=0)

    def test_negative_failure_threshold_raises_value_error(self):
        with pytest.raises(ValueError):
            CircuitBreaker(failure_threshold=-1)

    def test_non_integer_failure_threshold_raises_value_error(self):
        with pytest.raises(ValueError):
            CircuitBreaker(failure_threshold=2.5)

    def test_negative_recovery_timeout_raises_value_error(self):
        with pytest.raises(ValueError):
            CircuitBreaker(recovery_timeout=-1)

    # ---------------------------------------------------------
    # CLOSED state tests
    # ---------------------------------------------------------

    def test_requests_are_allowed_when_closed(self):
        breaker = CircuitBreaker()

        assert breaker.allow_request() is True

    def test_failure_below_threshold_keeps_circuit_closed(self):
        breaker = CircuitBreaker(failure_threshold=3)

        breaker.record_failure()
        breaker.record_failure()

        assert breaker.failure_count == 2
        assert breaker.state == CircuitState.CLOSED

    def test_reaching_failure_threshold_opens_circuit(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=3,
            clock=clock
        )

        breaker.record_failure()
        breaker.record_failure()
        breaker.record_failure()

        assert breaker.failure_count == 3
        assert breaker.state == CircuitState.OPEN
        assert breaker.opened_at == clock.current_time

    def test_requests_are_blocked_when_open(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=30,
            clock=clock
        )

        breaker.record_failure()

        assert breaker.allow_request() is False

    # ---------------------------------------------------------
    # OPEN state and recovery timeout tests
    # ---------------------------------------------------------

    def test_open_circuit_remains_open_before_timeout(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=30,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(29)

        assert breaker.allow_request() is False
        assert breaker.state == CircuitState.OPEN

    def test_open_circuit_enters_half_open_after_timeout(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=30,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(30)

        assert breaker.allow_request() is True
        assert breaker.state == CircuitState.HALF_OPEN

    def test_only_one_probe_is_allowed_in_half_open_state(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=10,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(10)

        assert breaker.allow_request() is True
        assert breaker.state == CircuitState.HALF_OPEN

        # A second request must be blocked while the probe is active.
        assert breaker.allow_request() is False

    # ---------------------------------------------------------
    # Success and failure recording tests
    # ---------------------------------------------------------

    def test_success_resets_failure_count(self):
        breaker = CircuitBreaker()

        breaker.record_failure()
        breaker.record_failure()
        breaker.record_success()

        assert breaker.failure_count == 0

    def test_success_closes_open_circuit(self):
        breaker = CircuitBreaker(failure_threshold=1)

        breaker.record_failure()
        breaker.record_success()

        assert breaker.state == CircuitState.CLOSED

    def test_success_clears_opened_at(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            clock=clock
        )

        breaker.record_failure()
        breaker.record_success()

        assert breaker.opened_at is None

    def test_success_clears_probe_flag(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=10,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(10)
        breaker.allow_request()

        breaker.record_success()

        assert breaker._probe_in_progress is False

    def test_failure_during_half_open_reopens_circuit(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=10,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(10)
        breaker.allow_request()

        breaker.record_failure()

        assert breaker.state == CircuitState.OPEN
        assert breaker.opened_at == clock.current_time
        assert breaker._probe_in_progress is False

    def test_failure_during_half_open_blocks_requests_again(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=10,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(10)
        breaker.allow_request()
        breaker.record_failure()

        assert breaker.allow_request() is False

    def test_successful_half_open_probe_closes_circuit(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1,
            recovery_timeout=10,
            clock=clock
        )

        breaker.record_failure()
        clock.advance(10)

        assert breaker.allow_request() is True
        assert breaker.state == CircuitState.HALF_OPEN

        breaker.record_success()

        assert breaker.state == CircuitState.CLOSED
        assert breaker.failure_count == 0
        assert breaker.opened_at is None
