import unittest
import urllib.error

from analysis.analysis_engine import AnalysisEngine
from analysis.breach_client import BreachClient
from analysis.circuit_breaker import CircuitBreaker
from analysis.report_models import AuditStatus, BreachStatus
from tests.helpers import FakeEntry, FakeVault, StubScorer


class OfflineUnknownTests(unittest.TestCase):
    def test_offline_breach_check_is_unknown_and_report_is_partial(self):
        entry = FakeEntry("entry-1", "correct horse battery staple")
        vault = FakeVault([entry])

        def offline_opener(request, timeout):
            raise urllib.error.URLError("No network connection")

        client = BreachClient(
            opener=offline_opener,
            circuit_breaker=CircuitBreaker(failure_threshold=1)
        )
        engine = AnalysisEngine(vault, scorer=StubScorer(), breach_client=client)

        report = engine.generate_report()
        item = report.entries[0]

        self.assertEqual(item.breach_status, BreachStatus.UNKNOWN)
        self.assertIsNone(item.breach_count)
        self.assertEqual(item.audit_status, AuditStatus.INCOMPLETE)
        self.assertEqual(report.summary.incomplete_count, 1)
        self.assertEqual(report.summary.offline_entry_count, 1)
        self.assertTrue(report.is_partial)

    def test_failed_refresh_preserves_previous_successful_result(self):
        from datetime import datetime, timezone
        from analysis.report_models import BreachResult

        entry = FakeEntry("entry-1", "correct horse battery staple")
        checked_at = datetime.now(timezone.utc).isoformat()
        previous = BreachResult(
            BreachStatus.CLEAN, 0, AuditStatus.OK, checked_at
        )
        vault = FakeVault([entry], {"entry-1": previous})

        class MustNotBeCalled:
            def check_password(self, password):
                raise AssertionError("A fresh saved result should be reused.")

        engine = AnalysisEngine(
            vault, scorer=StubScorer(), breach_client=MustNotBeCalled()
        )
        report = engine.generate_report()

        self.assertEqual(report.entries[0].breach_status, BreachStatus.CLEAN)
        self.assertEqual(report.entries[0].audit_status, AuditStatus.OK)
        self.assertEqual(vault.saved_calls, [])

    def test_retry_failed_check_updates_unknown_entry_when_service_recovers(self):
        from analysis.report_models import BreachResult

        entry = FakeEntry("entry-1", "correct horse battery staple")
        vault = FakeVault([entry])

        class SequenceBreachClient:
            def __init__(self):
                self.calls = 0

            def check_password(self, password):
                self.calls += 1
                if self.calls == 1:
                    return BreachResult(
                        BreachStatus.UNKNOWN, None, AuditStatus.INCOMPLETE,
                        "2026-11-16T12:00:00+00:00"
                    )
                return BreachResult(
                    BreachStatus.BREACHED, 12, AuditStatus.OK,
                    "2026-11-16T12:05:00+00:00"
                )

        client = SequenceBreachClient()
        engine = AnalysisEngine(vault, scorer=StubScorer(), breach_client=client)

        first_report = engine.generate_report()
        self.assertEqual(first_report.entries[0].breach_status, BreachStatus.UNKNOWN)

        second_report = engine.retry_failed_checks(["entry-1"])
        self.assertEqual(second_report.entries[0].breach_status, BreachStatus.BREACHED)
        self.assertEqual(second_report.entries[0].breach_count, 12)
        self.assertEqual(second_report.entries[0].audit_status, AuditStatus.OK)
        self.assertFalse(second_report.is_partial)
        self.assertEqual(len(vault.saved_calls), 1)


if __name__ == "__main__":
    unittest.main()
