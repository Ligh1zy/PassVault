"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

import hashlib
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .breach_cache import BreachCache
from .circuit_breaker import CircuitBreaker
from .report_models import AuditStatus, BreachResult, BreachStatus


class BreachClient:
    API_URL = "https://api.pwnedpasswords.com/range/"

    def __init__(self, cache=None, circuit_breaker=None, timeout=10, opener=None):
        self.cache = cache or BreachCache()
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _unknown():
        return BreachResult(
            status=BreachStatus.UNKNOWN,
            breach_count=None,
            audit_status=AuditStatus.INCOMPLETE,
            last_checked_at=BreachClient._now()
        )

    @staticmethod
    def _parse_response(data):
        parsed = {}
        for line in data.splitlines():
            if not line.strip():
                continue
            parts = line.strip().split(":")
            if len(parts) != 2:
                raise ValueError("Malformed HIBP response")
            suffix, count_text = parts
            suffix = suffix.upper()
            if len(suffix) != 35 or any(c not in "0123456789ABCDEF" for c in suffix):
                raise ValueError("Malformed HIBP hash suffix")
            count = int(count_text)
            if count < 0:
                raise ValueError("Invalid HIBP occurrence count")
            parsed[suffix] = count
        return parsed

    def check_password(self, password):
        # SHA-1 is used only because this is the HIBP Pwned Passwords protocol.
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:]
        data = self.cache.get(prefix)

        if data is None:
            if not self.circuit_breaker.allow_request():
                return self._unknown()

            request = urllib.request.Request(
                self.API_URL + prefix,
                headers={
                    "User-Agent": "PassVault-Password-Checker",
                    "Add-Padding": "true"
                }
            )
            try:
                with self._opener(request, timeout=self.timeout) as response:
                    if getattr(response, "status", 200) != 200:
                        raise OSError("HIBP returned a non-success status")
                    data = response.read().decode("utf-8")
                # Validate before caching; invalid responses are never cached.
                self._parse_response(data)
                self.cache.put(prefix, data)
                self.circuit_breaker.record_success()
            except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, ValueError):
                self.circuit_breaker.record_failure()
                return self._unknown()

        try:
            matches = self._parse_response(data)
        except (ValueError, TypeError):
            return self._unknown()

        if suffix in matches:
            return BreachResult(
                BreachStatus.BREACHED, matches[suffix], AuditStatus.OK, self._now()
            )
        return BreachResult(BreachStatus.CLEAN, 0, AuditStatus.OK, self._now())
