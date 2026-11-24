
"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |
"""

import hashlib
import urllib.error

import pytest

from analysis.breach_client import BreachClient
from analysis.report_models import AuditStatus, BreachStatus, BreachResult


# -------------------------------------------------------------
# Fake objects
# -------------------------------------------------------------

class FakeCache:

    def __init__(self):
        self.data = {}
        self.put_calls = []

    def get(self, key):
        return self.data.get(key)

    def put(self, key, value):
        self.data[key] = value
        self.put_calls.append((key, value))


class FakeCircuitBreaker:

    def __init__(self, allowed=True):
        self.allowed = allowed
        self.allow_calls = 0
        self.success_calls = 0
        self.failure_calls = 0

    def allow_request(self):
        self.allow_calls += 1
        return self.allowed

    def record_success(self):
        self.success_calls += 1

    def record_failure(self):
        self.failure_calls += 1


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


# -------------------------------------------------------------
# Test class
# -------------------------------------------------------------

class TestBreachClient:

    PASSWORD = "PassVault_TestPassword123!"

    def get_hash_parts(self, password=None):
        if password is None:
            password = self.PASSWORD

        digest = hashlib.sha1(
            password.encode("utf-8")
        ).hexdigest().upper()

        return digest[:5], digest[5:]

    def create_client(
        self,
        cache=None,
        breaker=None,
        opener=None,
        timeout=10
    ):
        return BreachClient(
            cache=cache if cache is not None else FakeCache(),
            circuit_breaker=(
                breaker if breaker is not None
                else FakeCircuitBreaker()
            ),
            timeout=timeout,
            opener=opener
        )

    # ---------------------------------------------------------
    # Initialization tests
    # ---------------------------------------------------------

    def test_client_uses_provided_dependencies(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        client = self.create_client(
            cache=cache,
            breaker=breaker
        )

        assert client.cache is cache
        assert client.circuit_breaker is breaker

    def test_client_uses_custom_timeout(self):
        client = self.create_client(timeout=5)

        assert client.timeout == 5

    # ---------------------------------------------------------
    # Password validation and hashing tests
    # ---------------------------------------------------------

    def test_non_string_password_raises_type_error(self):
        client = self.create_client()

        with pytest.raises(TypeError):
            client.check_password(12345)

    def test_password_is_hashed_using_sha1(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        prefix, suffix = self.get_hash_parts()

        cache.data[prefix] = ""

        client = self.create_client(
            cache=cache,
            breaker=breaker
        )

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.CLEAN
        assert result.audit_status == AuditStatus.OK

    def test_api_request_uses_only_hash_prefix(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        captured = {}

        def fake_opener(request, timeout):
            captured["url"] = request.full_url
            captured["timeout"] = timeout
            return FakeResponse(b"")

        client = self.create_client(
            cache=cache,
            breaker=breaker,
            opener=fake_opener,
            timeout=7
        )

        prefix, suffix = self.get_hash_parts()

        client.check_password(self.PASSWORD)

        assert captured["url"] == client.API_URL + prefix
        assert self.PASSWORD not in captured["url"]
        assert suffix not in captured["url"]
        assert captured["timeout"] == 7

    def test_api_request_contains_required_headers(self):
        captured = {}

        def fake_opener(request, timeout):
            captured["user_agent"] = request.get_header("User-agent")
            captured["padding"] = request.get_header("Add-padding")
            return FakeResponse(b"")

        client = self.create_client(opener=fake_opener)

        client.check_password(self.PASSWORD)

        assert captured["user_agent"] == "PassVault-Password-Checker"
        assert captured["padding"] == "true"

    # ---------------------------------------------------------
    # Cache tests
    # ---------------------------------------------------------

    def test_cache_hit_avoids_network_request(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        prefix, suffix = self.get_hash_parts()
        cache.data[prefix] = f"{suffix}:5"

        def unexpected_opener(request, timeout):
            pytest.fail("Network request should not occur on cache hit.")

        client = self.create_client(
            cache=cache,
            breaker=breaker,
            opener=unexpected_opener
        )

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 5
        assert breaker.allow_calls == 0

    def test_cache_miss_performs_network_request(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        captured = {"called": False}

        def fake_opener(request, timeout):
            captured["called"] = True
            return FakeResponse(b"")

        client = self.create_client(
            cache=cache,
            breaker=breaker,
            opener=fake_opener
        )

        client.check_password(self.PASSWORD)

        assert captured["called"] is True

    def test_successful_response_is_cached(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        prefix, suffix = self.get_hash_parts()
        response_data = f"{suffix}:10"

        client = self.create_client(
            cache=cache,
            breaker=breaker,
            opener=lambda request, timeout: FakeResponse(
                response_data.encode("utf-8")
            )
        )

        client.check_password(self.PASSWORD)

        assert cache.get(prefix) == response_data
        assert len(cache.put_calls) == 1

    def test_invalid_response_is_not_cached(self):
        cache = FakeCache()
        breaker = FakeCircuitBreaker()

        client = self.create_client(
            cache=cache,
            breaker=breaker,
            opener=lambda request, timeout: FakeResponse(
                b"INVALID RESPONSE"
            )
        )

        result = client.check_password(self.PASSWORD)

        prefix, suffix = self.get_hash_parts()

        assert result.status == BreachStatus.UNKNOWN
        assert cache.get(prefix) is None
        assert cache.put_calls == []
        assert breaker.failure_calls == 1

    # ---------------------------------------------------------
    # Breach detection tests
    # ---------------------------------------------------------

    def test_matching_hash_suffix_returns_breached(self):
        cache = FakeCache()
        prefix, suffix = self.get_hash_parts()

        cache.data[prefix] = f"{suffix}:25"

        client = self.create_client(cache=cache)

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 25
        assert result.audit_status == AuditStatus.OK

    def test_non_matching_hash_suffix_returns_clean(self):
        cache = FakeCache()
        prefix, suffix = self.get_hash_parts()

        other_suffix = "A" * 35
        cache.data[prefix] = f"{other_suffix}:25"

        client = self.create_client(cache=cache)

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.CLEAN
        assert result.breach_count == 0
        assert result.audit_status == AuditStatus.OK

    def test_zero_occurrences_returns_breached_when_suffix_matches(self):
        cache = FakeCache()
        prefix, suffix = self.get_hash_parts()

        cache.data[prefix] = f"{suffix}:0"

        client = self.create_client(cache=cache)

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 0

    # ---------------------------------------------------------
    # Circuit breaker tests
    # ---------------------------------------------------------

    def test_circuit_breaker_denial_returns_unknown(self):
        breaker = FakeCircuitBreaker(allowed=False)

        def unexpected_opener(request, timeout):
            pytest.fail("Network request should be blocked.")

        client = self.create_client(
            breaker=breaker,
            opener=unexpected_opener
        )

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.UNKNOWN
        assert result.breach_count is None
        assert result.audit_status == AuditStatus.INCOMPLETE
        assert breaker.allow_calls == 1

    def test_successful_network_request_records_success(self):
        breaker = FakeCircuitBreaker()

        client = self.create_client(
            breaker=breaker,
            opener=lambda request, timeout: FakeResponse(b"")
        )

        client.check_password(self.PASSWORD)

        assert breaker.success_calls == 1
        assert breaker.failure_calls == 0

    def test_network_error_records_failure(self):
        breaker = FakeCircuitBreaker()

        def failing_opener(request, timeout):
            raise urllib.error.URLError("Connection failed")

        client = self.create_client(
            breaker=breaker,
            opener=failing_opener
        )

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.UNKNOWN
        assert result.audit_status == AuditStatus.INCOMPLETE
        assert breaker.failure_calls == 1

    def test_timeout_records_failure(self):
        breaker = FakeCircuitBreaker()

        def timeout_opener(request, timeout):
            raise TimeoutError("Request timed out")

        client = self.create_client(
            breaker=breaker,
            opener=timeout_opener
        )

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.UNKNOWN
        assert breaker.failure_calls == 1

    def test_non_success_http_status_records_failure(self):
        breaker = FakeCircuitBreaker()

        client = self.create_client(
            breaker=breaker,
            opener=lambda request, timeout: FakeResponse(
                b"",
                status=500
            )
        )

        result = client.check_password(self.PASSWORD)

        assert result.status == BreachStatus.UNKNOWN
        assert breaker.failure_calls == 1

    # ---------------------------------------------------------
    # Response parsing tests
    # ---------------------------------------------------------

    def test_parse_response_returns_suffix_dictionary(self):
        data = (
            "A" * 35 + ":10\n"
            + "B" * 35 + ":20\n"
        )

        result = BreachClient._parse_response(data)

        assert result == {
            "A" * 35: 10,
            "B" * 35: 20
        }

    def test_parse_response_ignores_empty_lines(self):
        data = "\n" + ("A" * 35) + ":10\n\n"

        result = BreachClient._parse_response(data)

        assert result == {"A" * 35: 10}

    def test_parse_response_normalizes_suffix_to_uppercase(self):
        data = ("a" * 35) + ":10"

        result = BreachClient._parse_response(data)

        assert "A" * 35 in result

    def test_parse_response_rejects_non_string_data(self):
        with pytest.raises(TypeError):
            BreachClient._parse_response(None)

    def test_parse_response_rejects_malformed_line(self):
        with pytest.raises(ValueError):
            BreachClient._parse_response("INVALID")

    def test_parse_response_rejects_invalid_suffix_length(self):
        with pytest.raises(ValueError):
            BreachClient._parse_response("ABC:10")

    def test_parse_response_rejects_non_hexadecimal_suffix(self):
        invalid_suffix = "G" * 35

        with pytest.raises(ValueError):
            BreachClient._parse_response(f"{invalid_suffix}:10")

    def test_parse_response_rejects_negative_count(self):
        suffix = "A" * 35

        with pytest.raises(ValueError):
            BreachClient._parse_response(f"{suffix}:-1")

    def test_parse_response_rejects_non_integer_count(self):
        suffix = "A" * 35

        with pytest.raises(ValueError):
            BreachClient._parse_response(f"{suffix}:invalid")

    # ---------------------------------------------------------
    # Unknown result tests
    # ---------------------------------------------------------

    def test_unknown_result_has_no_breach_count(self):
        result = BreachClient._unknown()

        assert result.status == BreachStatus.UNKNOWN
        assert result.breach_count is None

    def test_unknown_result_has_incomplete_audit_status(self):
        result = BreachClient._unknown()

        assert result.audit_status == AuditStatus.INCOMPLETE

    def test_unknown_result_contains_timestamp(self):
        result = BreachClient._unknown()

        assert isinstance(result.last_checked_at, str)
        assert result.last_checked_at != ""
