
"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |
"""

from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

from analysis.analysis_engine import AnalysisEngine
from analysis.report_models import (
    AuditStatus,
    BreachResult,
    BreachStatus,
    Security_Report
)


# -------------------------------------------------------------
# Fake dependencies
# -------------------------------------------------------------

class FakeVault:

    def __init__(self, entries=None, saved_states=None):
        self._entries = entries if entries is not None else []
        self._saved_states = saved_states if saved_states is not None else {}
        self.saved_calls = []

    def entries(self):
        return self._entries

#load_breach_states
    def loadBreachStates(self):
        return self._saved_states
#save_breach_state
    def saveBreachState(self, entry_id, result):
        self._saved_states[entry_id] = result
        self.saved_calls.append((entry_id, result))


class FakeScorer:

    def __init__(self):
        self.calls = []

    def analyze(self, password):
        self.calls.append(password)

        return {
            "score": 75,
            "label": "Strong",
            "entropy": 45.5,
            "weaknesses": []
        }


class FakeReuseDetector:

    def detect_reuse(self, entries):
        results = {}

        for entry in entries:
            results[entry.id] = {
                "is_reused": False,
                "group_id": None,
                "reuse_count": 0
            }

        return results


class FakeBreachClient:

    def __init__(self, result=None):
        self.result = result or BreachResult(
            status=BreachStatus.CLEAN,
            breach_count=0,
            audit_status=AuditStatus.OK,
            last_checked_at=datetime.now(timezone.utc).isoformat()
        )
        self.calls = []

    def check_password(self, password):
        self.calls.append(password)
        return self.result


# -------------------------------------------------------------
# Test class
# -------------------------------------------------------------

class TestAnalysisEngine:

    def create_entry(self, entry_id="entry1", password="Password123!"):
        return SimpleNamespace(
            id=entry_id,
            password=password
        )

    def create_breach_result(
        self,
        status=BreachStatus.CLEAN,
        count=0,
        audit=AuditStatus.OK,
        checked_at=None
    ):
        if checked_at is None:
            checked_at = datetime.now(timezone.utc).isoformat()

        return BreachResult(
            status=status,
            breach_count=count,
            audit_status=audit,
            last_checked_at=checked_at
        )

    def create_engine(
        self,
        entries=None,
        saved_states=None,
        scorer=None,
        reuse_detector=None,
        breach_client=None
    ):
        vault = FakeVault(entries, saved_states)
        scorer = scorer or FakeScorer()
        reuse_detector = reuse_detector or FakeReuseDetector()
        breach_client = breach_client or FakeBreachClient()

        engine = AnalysisEngine(
            vault=vault,
            scorer=scorer,
            reuse_detector=reuse_detector,
            breach_client=breach_client
        )

        return engine, vault, scorer, reuse_detector, breach_client

    # ---------------------------------------------------------
    # Initialization tests
    # ---------------------------------------------------------

    def test_engine_stores_vault(self):
        engine, vault, *_ = self.create_engine()

        assert engine.vault is vault

    def test_engine_uses_provided_dependencies(self):
        scorer = FakeScorer()
        reuse = FakeReuseDetector()
        breach = FakeBreachClient()

        engine, *_ = self.create_engine(
            scorer=scorer,
            reuse_detector=reuse,
            breach_client=breach
        )

        assert engine.scorer is scorer
        assert engine.reuse_detector is reuse
        assert engine.breach_client is breach

    def test_last_report_initially_none(self):
        engine, *_ = self.create_engine()

        assert engine.last_report is None

    # ---------------------------------------------------------
    # _parse_time tests
    # ---------------------------------------------------------

    def test_parse_time_returns_none_for_empty_value(self):
        assert AnalysisEngine._parse_time(None) is None
        assert AnalysisEngine._parse_time("") is None

    def test_parse_time_accepts_datetime(self):
        value = datetime.now(timezone.utc)

        result = AnalysisEngine._parse_time(value)

        assert result == value

    def test_parse_time_accepts_iso_string(self):
        value = "2026-11-24T12:00:00+00:00"

        result = AnalysisEngine._parse_time(value)

        assert result == datetime.fromisoformat(value)

    def test_parse_time_accepts_z_suffix(self):
        result = AnalysisEngine._parse_time("2026-11-24T12:00:00Z")

        assert result.tzinfo is not None
        assert result.utcoffset() == timedelta(0)

    def test_parse_time_assigns_utc_to_naive_datetime(self):
        value = datetime(2026, 11, 24, 12, 0, 0)

        result = AnalysisEngine._parse_time(value)

        assert result.tzinfo == timezone.utc

    def test_parse_time_rejects_invalid_string(self):
        assert AnalysisEngine._parse_time("invalid-date") is None

    def test_parse_time_rejects_unsupported_type(self):
        assert AnalysisEngine._parse_time(12345) is None

    # ---------------------------------------------------------
    # Status normalization tests
    # ---------------------------------------------------------

    def test_status_value_accepts_breach_status_enum(self):
        result = AnalysisEngine._status_value(BreachStatus.BREACHED)

        assert result == BreachStatus.BREACHED

    def test_status_value_accepts_string(self):
        result = AnalysisEngine._status_value("breached")

        assert result == BreachStatus.BREACHED

    def test_status_value_returns_unknown_for_invalid_status(self):
        result = AnalysisEngine._status_value("INVALID")

        assert result == BreachStatus.UNKNOWN

    def test_audit_value_accepts_audit_status_enum(self):
        result = AnalysisEngine._audit_value(AuditStatus.OK)

        assert result == AuditStatus.OK

    def test_audit_value_accepts_string(self):
        result = AnalysisEngine._audit_value("incomplete")

        assert result == AuditStatus.INCOMPLETE

    def test_audit_value_returns_incomplete_for_invalid_status(self):
        result = AnalysisEngine._audit_value("INVALID")

        assert result == AuditStatus.INCOMPLETE

    # ---------------------------------------------------------
    # Saved breach state normalization tests
    # ---------------------------------------------------------

    def test_normalize_saved_accepts_breach_result(self):
        saved = self.create_breach_result()

        result = AnalysisEngine._normalize_saved(saved)

        assert result is saved

    def test_normalize_saved_accepts_dictionary(self):
        saved = {
            "status": "BREACHED",
            "breach_count": 10,
            "audit_status": "OK",
            "last_checked_at": "2026-11-24T12:00:00Z"
        }

        result = AnalysisEngine._normalize_saved(saved)

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 10
        assert result.audit_status == AuditStatus.OK

    def test_normalize_saved_supports_legacy_is_breached_true(self):
        saved = {
            "is_breached": True,
            "count": 5
        }

        result = AnalysisEngine._normalize_saved(saved)

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 5

    def test_normalize_saved_supports_legacy_is_breached_false(self):
        saved = {
            "is_breached": False,
            "count": 0
        }

        result = AnalysisEngine._normalize_saved(saved)

        assert result.status == BreachStatus.CLEAN
        assert result.breach_count == 0

    def test_normalize_saved_invalid_status_becomes_unknown(self):
        saved = {
            "status": "INVALID",
            "audit_status": "INVALID"
        }

        result = AnalysisEngine._normalize_saved(saved)

        assert result.status == BreachStatus.UNKNOWN
        assert result.audit_status == AuditStatus.INCOMPLETE

    def test_normalize_saved_accepts_typed_objects(self):
        saved = SimpleNamespace(
            status=BreachStatus.BREACHED,
            breach_count=7,
            audit_status=AuditStatus.OK,
            last_checked_at="2026-11-24T12:00:00Z"
        )

        result = AnalysisEngine._normalize_saved(saved)

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 7

    # ---------------------------------------------------------
    # Breach result freshness tests
    # ---------------------------------------------------------

    def test_fresh_saved_result_does_not_call_breach_client(self):
        entry = self.create_entry()
        saved = self.create_breach_result()

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        result = engine._get_breach_result(entry, saved)

        assert result is saved
        assert client.calls == []

    def test_saved_result_older_than_30_days_is_refreshed(self):
        entry = self.create_entry()
        old_time = (
            datetime.now(timezone.utc) - timedelta(days=31)
        ).isoformat()

        saved = self.create_breach_result(checked_at=old_time)

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        result = engine._get_breach_result(entry, saved)

        assert client.calls == [entry.password]
        assert result.status == BreachStatus.CLEAN

    def test_saved_result_from_future_is_refreshed(self):
        entry = self.create_entry()
        future_time = (
            datetime.now(timezone.utc) + timedelta(days=1)
        ).isoformat()

        saved = self.create_breach_result(checked_at=future_time)

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        engine._get_breach_result(entry, saved)

        assert client.calls == [entry.password]

    def test_saved_result_without_timestamp_is_refreshed(self):
        entry = self.create_entry()
        saved = self.create_breach_result(checked_at="")

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        engine._get_breach_result(entry, saved)

        assert client.calls == [entry.password]

    def test_incomplete_saved_result_is_refreshed(self):
        entry = self.create_entry()
        saved = self.create_breach_result(
            audit=AuditStatus.INCOMPLETE
        )

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        engine._get_breach_result(entry, saved)

        assert client.calls == [entry.password]

    def test_successful_refresh_is_saved_to_vault(self):
        entry = self.create_entry()
        saved = self.create_breach_result(
            checked_at=(
                datetime.now(timezone.utc) - timedelta(days=31)
            ).isoformat()
        )

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        result = engine._get_breach_result(entry, saved)

        assert len(vault.saved_calls) == 1
        
        saved_entry_id, saved_data = vault.saved_calls[0]

        # Verify the entry ID.
        assert saved_entry_id == entry.id

        # Verify that the Vault received a dictionary.
        assert isinstance(saved_data, dict)

        # Verify the dictionary contents.
        assert saved_data == {
            "status": "CLEAN",
            "breach_count": 0,
            "audit_status": "OK",
            "last_checked_at": result.last_checked_at
        }

        # Verify that the returned result remains a BreachResult object.
        assert isinstance(result, BreachResult)


    def test_failed_refresh_preserves_previous_successful_result(self):
        entry = self.create_entry()

        previous = self.create_breach_result(
            status=BreachStatus.BREACHED,
            count=12,
            checked_at=(
                datetime.now(timezone.utc) - timedelta(days=31)
            ).isoformat()
        )

        failed = self.create_breach_result(
            status=BreachStatus.UNKNOWN,
            count=None,
            audit=AuditStatus.INCOMPLETE
        )

        engine, vault, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: previous},
            breach_client=FakeBreachClient(failed)
        )

        result = engine._get_breach_result(entry, previous)

        assert result is previous
        assert vault.saved_calls == []

    def test_failed_refresh_without_previous_result_returns_unknown(self):
        entry = self.create_entry()

        failed = self.create_breach_result(
            status=BreachStatus.UNKNOWN,
            count=None,
            audit=AuditStatus.INCOMPLETE
        )

        engine, _, _, _, client = self.create_engine(
            entries=[entry],
            breach_client=FakeBreachClient(failed)
        )

        result = engine._get_breach_result(entry, None)

        assert result.status == BreachStatus.UNKNOWN
        assert result.audit_status == AuditStatus.INCOMPLETE

    # ---------------------------------------------------------
    # generate_report tests
    # ---------------------------------------------------------

    def test_generate_report_returns_security_report(self):
        entry = self.create_entry()

        engine, *_ = self.create_engine(entries=[entry])

        report = engine.generate_report()

        assert isinstance(report, Security_Report)

    def test_generate_report_analyzes_every_entry(self):
        entries = [
            self.create_entry("1", "Password123!"),
            self.create_entry("2", "Password456!"),
            self.create_entry("3", "Password789!")
        ]

        engine, _, scorer, _, _ = self.create_engine(entries=entries)

        report = engine.generate_report()

        assert len(scorer.calls) == 3
        assert len(report.entries) == 3

    def test_generate_report_populates_entry_analysis(self):
        entry = self.create_entry()

        engine, *_ = self.create_engine(entries=[entry])

        report = engine.generate_report()
        item = report.entries[0]

        assert item.entry_id == entry.id
        assert item.strength_score == 75
        assert item.strength_label == "Strong"
        assert item.entropy == 45.5
        assert item.is_reused is False
        assert item.breach_status == BreachStatus.CLEAN
        assert item.audit_status == AuditStatus.OK

    def test_generate_report_stores_last_report(self):
        entry = self.create_entry()

        engine, *_ = self.create_engine(entries=[entry])

        report = engine.generate_report()

        assert engine.last_report is report

    def test_generate_report_handles_empty_vault(self):
        engine, *_ = self.create_engine(entries=[])

        report = engine.generate_report()

        assert report.entries == []
        assert report.summary.total_entries == 0

    def test_generate_report_uses_saved_breach_states(self):
        entry = self.create_entry()

        saved = self.create_breach_result(
            status=BreachStatus.BREACHED,
            count=20
        )

        engine, _, _, _, client = self.create_engine(
            entries=[entry],
            saved_states={entry.id: saved}
        )

        report = engine.generate_report()

        assert report.entries[0].breach_status == BreachStatus.BREACHED
        assert report.entries[0].breach_count == 20
        assert client.calls == []

    # ---------------------------------------------------------
    # retry_failed_checks tests
    # ---------------------------------------------------------

    def test_retry_without_previous_report_generates_report(self):
        entry = self.create_entry()

        engine, *_ = self.create_engine(entries=[entry])

        report = engine.retry_failed_checks([entry.id])

        assert isinstance(report, Security_Report)
        assert engine.last_report is report

    def test_retry_ignores_entries_not_in_report(self):
        entry = self.create_entry()

        engine, _, _, _, client = self.create_engine(entries=[entry])
        engine.generate_report()

        client.calls.clear()

        engine.retry_failed_checks(["unknown_entry"])

        assert client.calls == []

    def test_retry_ignores_entries_not_in_vault(self):
        entry = self.create_entry()

        engine, vault, _, _, client = self.create_engine(entries=[entry])
        engine.generate_report()

        client.calls.clear()
        vault._entries = []

        engine.retry_failed_checks([entry.id])

        assert client.calls == []

    def test_retry_ignores_entries_with_complete_audits(self):
        entry = self.create_entry()

        engine, _, _, _, client = self.create_engine(entries=[entry])
        engine.generate_report()

        client.calls.clear()

        engine.retry_failed_checks([entry.id])

        assert client.calls == []

    def test_retry_checks_incomplete_entries(self):
        entry = self.create_entry()

        failed = self.create_breach_result(
            status=BreachStatus.UNKNOWN,
            count=None,
            audit=AuditStatus.INCOMPLETE
        )

        engine, _, _, _, client = self.create_engine(
            entries=[entry],
            breach_client=FakeBreachClient(failed)
        )

        engine.generate_report()
        engine.retry_failed_checks([entry.id])

        assert client.calls == [entry.password, entry.password]

    def test_successful_retry_updates_report(self):
        entry = self.create_entry()

        failed = self.create_breach_result(
            status=BreachStatus.UNKNOWN,
            count=None,
            audit=AuditStatus.INCOMPLETE
        )

        successful = self.create_breach_result(
            status=BreachStatus.BREACHED,
            count=15,
            audit=AuditStatus.OK
        )

        client = FakeBreachClient(failed)

        engine, vault, _, _, _ = self.create_engine(
            entries=[entry],
            breach_client=client
        )

        engine.generate_report()

        client.result = successful

        report = engine.retry_failed_checks([entry.id])
        item = report.entries[0]

        assert item.breach_status == BreachStatus.BREACHED
        assert item.breach_count == 15
        assert item.audit_status == AuditStatus.OK
        assert len(vault.saved_calls) == 1

    def test_failed_retry_preserves_previous_report_result(self):
        entry = self.create_entry()

        failed = self.create_breach_result(
            status=BreachStatus.UNKNOWN,
            count=None,
            audit=AuditStatus.INCOMPLETE
        )

        client = FakeBreachClient(failed)

        engine, vault, *_ = self.create_engine(
            entries=[entry],
            breach_client=client
        )

        report = engine.generate_report()
        previous_status = report.entries[0].breach_status
        previous_count = report.entries[0].breach_count
        previous_audit = report.entries[0].audit_status

        client.result = failed

        updated_report = engine.retry_failed_checks([entry.id])
        item = updated_report.entries[0]

        assert item.breach_status == previous_status
        assert item.breach_count == previous_count
        assert item.audit_status == previous_audit
        assert vault.saved_calls == []

    def test_retry_recalculates_report_summary(self):
        entry = self.create_entry()

        failed = self.create_breach_result(
            status=BreachStatus.UNKNOWN,
            count=None,
            audit=AuditStatus.INCOMPLETE
        )

        successful = self.create_breach_result(
            status=BreachStatus.BREACHED,
            count=10,
            audit=AuditStatus.OK
        )

        client = FakeBreachClient(failed)

        engine, *_ = self.create_engine(
            entries=[entry],
            breach_client=client
        )

        initial_report = engine.generate_report()

        assert initial_report.summary.incomplete_count == 1

        client.result = successful

        updated_report = engine.retry_failed_checks([entry.id])

        assert updated_report.summary.incomplete_count == 0
        assert updated_report.summary.breached_count == 1
        assert updated_report.is_partial is False
        
        