
"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |
"""

import pytest

from datetime import datetime, timezone

from analysis.report_aggregator import ReportAggregator
from analysis.report_models import (
    AuditStatus,
    BreachStatus,
    EntryAnalysis,
    ReportSummary,
    Security_Report
)


class TestReportAggregator:

    def create_entry(
        self,
        entry_id,
        strength_label="Strong",
        is_reused=False,
        breach_status=BreachStatus.CLEAN,
        audit_status=AuditStatus.OK
    ):
        return EntryAnalysis(
            entry_id=entry_id,
            strength_score=75,
            strength_label=strength_label,
            entropy=45.5,
            weakness_reasons=[],
            is_reused=is_reused,
            reuse_group_id="Group - 1" if is_reused else None,
            reuse_count=2 if is_reused else 0,
            breach_status=breach_status,
            breach_count=1 if breach_status == BreachStatus.BREACHED else 0,
            audit_status=audit_status,
            last_checked_at="2026-11-24T14:30:00"
        )

    # ---------------------------------------------------------
    # calculate_summary() tests
    # ---------------------------------------------------------

    def test_empty_results_returns_zero_summary(self):
        summary = ReportAggregator.calculate_summary([])

        assert summary.total_entries == 0
        assert summary.weak_count == 0
        assert summary.reused_count == 0
        assert summary.breached_count == 0
        assert summary.incomplete_count == 0
        assert summary.offline_entry_count == 0
        assert summary.vault_health_score == 100

    def test_total_entries_is_calculated_correctly(self):
        results = [
            self.create_entry("1"),
            self.create_entry("2"),
            self.create_entry("3")
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.total_entries == 3

    def test_weak_passwords_are_counted_correctly(self):
        results = [
            self.create_entry("1", strength_label="Very Weak"),
            self.create_entry("2", strength_label="Weak"),
            self.create_entry("3", strength_label="Fair"),
            self.create_entry("4", strength_label="Strong"),
            self.create_entry("5", strength_label="Very Strong")
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.weak_count == 2

    def test_reused_passwords_are_counted_correctly(self):
        results = [
            self.create_entry("1", is_reused=True),
            self.create_entry("2", is_reused=True),
            self.create_entry("3", is_reused=False)
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.reused_count == 2

    def test_breached_passwords_are_counted_correctly(self):
        results = [
            self.create_entry("1", breach_status=BreachStatus.BREACHED),
            self.create_entry("2", breach_status=BreachStatus.CLEAN),
            self.create_entry("3", breach_status=BreachStatus.BREACHED)
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.breached_count == 2

    def test_incomplete_audits_are_counted_correctly(self):
        results = [
            self.create_entry("1", audit_status=AuditStatus.OK),
            self.create_entry("2", audit_status=AuditStatus.INCOMPLETE),
            self.create_entry("3", audit_status=AuditStatus.INCOMPLETE)
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.incomplete_count == 2

    def test_flagged_entries_are_not_double_counted(self):
        results = [
            self.create_entry(
                "1",
                strength_label="Weak",
                is_reused=True,
                breach_status=BreachStatus.BREACHED
            ),
            self.create_entry(
                "2",
                strength_label="Strong",
                is_reused=False,
                breach_status=BreachStatus.CLEAN
            )
        ]

        summary = ReportAggregator.calculate_summary(results)

        # Entry 1 has three security problems,
        # but must only count once when calculating health.
        assert summary.vault_health_score == 50

    def test_vault_health_score_is_calculated_correctly(self):
        results = [
            self.create_entry("1"),
            self.create_entry("2"),
            self.create_entry("3"),
            self.create_entry("4", strength_label="Weak")
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.vault_health_score == 75

    def test_vault_health_score_rounds_correctly(self):
        results = [
            self.create_entry("1"),
            self.create_entry("2"),
            self.create_entry("3", strength_label="Weak")
        ]

        summary = ReportAggregator.calculate_summary(results)

        # 100 * (3 - 1) / 3 = 66.666...
        assert summary.vault_health_score == 67

    def test_offline_entry_count_matches_incomplete_count(self):
        results = [
            self.create_entry("1", audit_status=AuditStatus.OK),
            self.create_entry("2", audit_status=AuditStatus.INCOMPLETE),
            self.create_entry("3", audit_status=AuditStatus.INCOMPLETE)
        ]

        summary = ReportAggregator.calculate_summary(results)

        assert summary.offline_entry_count == 2
        assert summary.offline_entry_count == summary.incomplete_count

    # ---------------------------------------------------------
    # build_report() tests
    # ---------------------------------------------------------

    def test_build_report_returns_security_report(self):
        results = [
            self.create_entry("1"),
            self.create_entry("2")
        ]

        report = ReportAggregator.build_report(results)

        assert isinstance(report, Security_Report)

    def test_build_report_preserves_entries_and_summary(self):
        results = [
            self.create_entry("1"),
            self.create_entry("2", strength_label="Weak")
        ]

        report = ReportAggregator.build_report(results)

        assert report.entries is results
        assert isinstance(report.summary, ReportSummary)
        assert report.summary.total_entries == 2
        assert report.summary.weak_count == 1

    def test_build_report_timestamp_is_timezone_aware(self):
        results = []

        report = ReportAggregator.build_report(results)

        timestamp = datetime.fromisoformat(report.checked_at)

        assert timestamp.tzinfo is not None
        assert timestamp.utcoffset() == timezone.utc.utcoffset(timestamp)

    def test_build_report_is_partial_when_audits_are_incomplete(self):
        results = [
            self.create_entry(
                "1",
                audit_status=AuditStatus.INCOMPLETE
            )
        ]

        report = ReportAggregator.build_report(results)

        assert report.is_partial is True

    def test_build_report_is_not_partial_when_audits_are_complete(self):
        results = [
            self.create_entry("1", audit_status=AuditStatus.OK),
            self.create_entry("2", audit_status=AuditStatus.OK)
        ]

        report = ReportAggregator.build_report(results)

        assert report.is_partial is False
