import unittest

from analysis.circuit_breaker import CircuitBreaker, CircuitState


class FakeClock:
    def __init__(self, value=0):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class CircuitBreakerTests(unittest.TestCase):
    def test_stays_closed_before_failure_threshold(self):
        clock = FakeClock()
        breaker = CircuitBreaker(failure_threshold=3, clock=clock)

        breaker.record_failure()
        breaker.record_failure()

        self.assertEqual(breaker.state, CircuitState.CLOSED)
        self.assertTrue(breaker.allow_request())

    def test_opens_after_reaching_failure_threshold(self):
        clock = FakeClock()
        breaker = CircuitBreaker(failure_threshold=2, clock=clock)

        breaker.record_failure()
        breaker.record_failure()

        self.assertEqual(breaker.state, CircuitState.OPEN)
        self.assertFalse(breaker.allow_request())

    def test_allows_one_probe_after_recovery_timeout(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1, recovery_timeout=10, clock=clock
        )
        breaker.record_failure()

        clock.advance(10)
        self.assertTrue(breaker.allow_request())
        self.assertEqual(breaker.state, CircuitState.HALF_OPEN)
        self.assertFalse(breaker.allow_request())

    def test_probe_success_closes_and_resets_breaker(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1, recovery_timeout=5, clock=clock
        )
        breaker.record_failure()
        clock.advance(5)
        self.assertTrue(breaker.allow_request())

        breaker.record_success()

        self.assertEqual(breaker.state, CircuitState.CLOSED)
        self.assertEqual(breaker.failure_count, 0)
        self.assertTrue(breaker.allow_request())

    def test_probe_failure_reopens_breaker(self):
        clock = FakeClock()
        breaker = CircuitBreaker(
            failure_threshold=1, recovery_timeout=5, clock=clock
        )
        breaker.record_failure()
        clock.advance(5)
        self.assertTrue(breaker.allow_request())

        breaker.record_failure()

        self.assertEqual(breaker.state, CircuitState.OPEN)
        self.assertFalse(breaker.allow_request())

    def test_invalid_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            CircuitBreaker(failure_threshold=0)
        with self.assertRaises(ValueError):
            CircuitBreaker(recovery_timeout=-1)


if __name__ == "__main__":
    unittest.main()
