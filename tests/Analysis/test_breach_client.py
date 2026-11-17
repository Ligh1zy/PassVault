import hashlib
import unittest
import urllib.error

from analysis.breach_client import BreachClient
from analysis.circuit_breaker import CircuitBreaker, CircuitState
from analysis.report_models import AuditStatus, BreachStatus


class FakeResponse:
    def __init__(self, data, status=200):
        self.data = data
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self):
        return self.data


class BreachClientTests(unittest.TestCase):
    PASSWORD = "Password123!"

    def setUp(self):
        digest = hashlib.sha1(self.PASSWORD.encode("utf-8")).hexdigest().upper()
        self.prefix = digest[:5]
        self.suffix = digest[5:]

    def test_password_found_in_range_is_breached(self):
        response_text = f"{self.suffix}:17\r\n"
        calls = []

        def opener(request, timeout):
            calls.append((request, timeout))
            return FakeResponse(response_text.encode("utf-8"))

        client = BreachClient(opener=opener)
        result = client.check_password(self.PASSWORD)

        self.assertEqual(result.status, BreachStatus.BREACHED)
        self.assertEqual(result.breach_count, 17)
        self.assertEqual(result.audit_status, AuditStatus.OK)
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0][0].full_url.endswith(self.prefix))

    def test_password_absent_from_range_is_clean(self):
        response_text = f"{'A' * 35}:2\r\n"
        client = BreachClient(opener=lambda request, timeout: FakeResponse(response_text.encode()))
        result = client.check_password(self.PASSWORD)

        self.assertEqual(result.status, BreachStatus.CLEAN)
        self.assertEqual(result.breach_count, 0)
        self.assertEqual(result.audit_status, AuditStatus.OK)

    def test_range_response_is_cached(self):
        calls = []
        response_text = f"{self.suffix}:3\r\n"

        def opener(request, timeout):
            calls.append(request)
            return FakeResponse(response_text.encode())

        client = BreachClient(opener=opener)
        first = client.check_password(self.PASSWORD)
        second = client.check_password(self.PASSWORD)

        self.assertEqual(first.status, BreachStatus.BREACHED)
        self.assertEqual(second.status, BreachStatus.BREACHED)
        self.assertEqual(len(calls), 1)

    def test_network_error_returns_unknown(self):
        def opener(request, timeout):
            raise urllib.error.URLError("offline")

        breaker = CircuitBreaker(failure_threshold=1)
        client = BreachClient(opener=opener, circuit_breaker=breaker)
        result = client.check_password(self.PASSWORD)

        self.assertEqual(result.status, BreachStatus.UNKNOWN)
        self.assertIsNone(result.breach_count)
        self.assertEqual(result.audit_status, AuditStatus.INCOMPLETE)
        self.assertEqual(breaker.state, CircuitState.OPEN)

    def test_malformed_response_returns_unknown_and_is_not_cached(self):
        client = BreachClient(
            opener=lambda request, timeout: FakeResponse(b"not-a-valid-hibp-row")
        )
        result = client.check_password(self.PASSWORD)

        self.assertEqual(result.status, BreachStatus.UNKNOWN)
        self.assertEqual(result.audit_status, AuditStatus.INCOMPLETE)
        self.assertIsNone(client.cache.get(self.prefix))

    def test_non_string_password_is_rejected(self):
        client = BreachClient(opener=lambda request, timeout: None)
        with self.assertRaises(TypeError):
            client.check_password(123)


if __name__ == "__main__":
    unittest.main()
