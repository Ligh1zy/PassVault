
"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |
"""

import pytest

from dataclasses import FrozenInstanceError

from analysis.report_models import (
    AuditStatus,
    BreachStatus,
    BreachResult,
    EntryAnalysis,
    ReportSummary,
    Security_Report
)


class TestAuditStatus:

    def test_audit_status_values(self):
        assert AuditStatus.OK.value == "OK"
        assert AuditStatus.INCOMPLETE.value == "INCOMPLETE"

    def test_audit_status_members(self):
        assert len(AuditStatus) == 2


class TestBreachStatus:

    def test_breach_status_values(self):
        assert BreachStatus.BREACHED.value == "BREACHED"
        assert BreachStatus.CLEAN.value == "CLEAN"
        assert BreachStatus.UNKNOWN.value == "UNKNOWN"

    def test_breach_status_members(self):
        assert len(BreachStatus) == 3


class TestBreachResult:

    def create_result(self):
        return BreachResult(
            status=BreachStatus.BREACHED,
            breach_count=5,
            audit_status=AuditStatus.OK,
            last_checked_at="2026-11-24T14:30:00"
        )

    def test_breach_result_creation(self):
        result = self.create_result()

        assert result.status == BreachStatus.BREACHED
        assert result.breach_count == 5
        assert result.audit_status == AuditStatus.OK
        assert result.last_checked_at == "2026-11-24T14:30:00"

    def test_breach_result_accepts_none_count(self):
        result = BreachResult(
            status=BreachStatus.UNKNOWN,
            breach_count=None,
            audit_status=AuditStatus.INCOMPLETE,
            last_checked_at="2026-11-24T14:30:00"
        )

        assert result.breach_count is None

    def test_breach_result_is_immutable(self):
        result = self.create_result()

        with pytest.raises(FrozenInstanceError):
            result.status = BreachStatus.CLEAN

    def test_breach_result_equality(self):
        result_one = self.create_result()
        result_two = self.create_result()

        assert result_one == result_two


class TestEntryAnalysis:

    def create_entry_analysis(self):
        return EntryAnalysis(
            entry_id="entry-001",
            strength_score=75,
            strength_label="Strong",
            entropy=45.5,
            weakness_reasons=["Password contains a repeated pattern."],
            is_reused=True,
            reuse_group_id="Group - 1",
            reuse_count=2,
            breach_status=BreachStatus.BREACHED,
            breach_count=3,
            audit_status=AuditStatus.OK,
            last_checked_at="2026-11-24T14:30:00"
        )

    def test_entry_analysis_creation(self):
        entry = self.create_entry_analysis()

        assert entry.entry_id == "entry-001"
        assert entry.strength_score == 75
        assert entry.strength_label == "Strong"
        assert entry.entropy == 45.5
        assert entry.weakness_reasons == [
            "Password contains a repeated pattern."
        ]
        assert entry.is_reused is True
        assert entry.reuse_group_id == "Group - 1"
        assert entry.reuse_count == 2
        assert entry.breach_status == BreachStatus.BREACHED
        assert entry.breach_count == 3
        assert entry.audit_status == AuditStatus.OK
        assert entry.last_checked_at == "2026-11-24T14:30:00"

    def test_entry_analysis_accepts_optional_none_values(self):
        entry = EntryAnalysis(
            entry_id="entry-002",
            strength_score=100,
            strength_label="Very Strong",
            entropy=60.0,
            weakness_reasons=[],
            is_reused=False,
            reuse_group_id=None,
            reuse_count=0,
            breach_status=BreachStatus.UNKNOWN,
            breach_count=None,
            audit_status=AuditStatus.INCOMPLETE,
            last_checked_at=None
        )

        assert entry.reuse_group_id is None
        assert entry.breach_count is None
        assert entry.last_checked_at is None

    def test_entry_analysis_is_mutable(self):
        entry = self.create_entry_analysis()

        entry.strength_score = 90

        assert entry.strength_score == 90

    def test_entry_analysis_weakness_list_can_be_modified(self):
        entry = self.create_entry_analysis()

        entry.weakness_reasons.append("Password is too predictable.")

        assert len(entry.weakness_reasons) == 2


class TestReportSummary:

    def create_summary(self):
        return ReportSummary(
            total_entries=10,
            weak_count=2,
            reused_count=3,
            breached_count=1,
            incomplete_count=2,
            offline_entry_count=1,
            vault_health_score=85
        )

    def test_report_summary_creation(self):
        summary = self.create_summary()

        assert summary.total_entries == 10
        assert summary.weak_count == 2
        assert summary.reused_count == 3
        assert summary.breached_count == 1
        assert summary.incomplete_count == 2
        assert summary.offline_entry_count == 1
        assert summary.vault_health_score == 85

    def test_report_summary_is_mutable(self):
        summary = self.create_summary()

        summary.vault_health_score = 95

        assert summary.vault_health_score == 95


class TestSecurity_Report:

    def create_security_report(self):
        entry = EntryAnalysis(
            entry_id="entry-001",
            strength_score=90,
            strength_label="Very Strong",
            entropy=55.0,
            weakness_reasons=[],
            is_reused=False,
            reuse_group_id=None,
            reuse_count=0,
            breach_status=BreachStatus.CLEAN,
            breach_count=0,
            audit_status=AuditStatus.OK,
            last_checked_at="2026-11-24T14:30:00"
        )

        summary = ReportSummary(
            total_entries=1,
            weak_count=0,
            reused_count=0,
            breached_count=0,
            incomplete_count=0,
            offline_entry_count=0,
            vault_health_score=100
        )

        return Security_Report(
            entries=[entry],
            summary=summary,
            checked_at="2026-11-24T14:30:00",
            is_partial=False
        )

    def test_security_report_creation(self):
        report = self.create_security_report()

        assert len(report.entries) == 1
        assert report.summary.total_entries == 1
        assert report.checked_at == "2026-11-24T14:30:00"
        assert report.is_partial is False

    def test_security_report_accepts_partial_status(self):
        report = self.create_security_report()

        report.is_partial = True

        assert report.is_partial is True

    def test_security_report_accepts_empty_entries(self):
        report = Security_Report(
            entries=[],
            summary=ReportSummary(
                total_entries=0,
                weak_count=0,
                reused_count=0,
                breached_count=0,
                incomplete_count=0,
                offline_entry_count=0,
                vault_health_score=100
            ),
            checked_at="2026-11-24T14:30:00",
            is_partial=False
        )

        assert report.entries == []
        assert report.summary.total_entries == 0


