import unittest

from analysis.report_aggregator import ReportAggregator
from analysis.report_models import (
    AuditStatus, BreachStatus, EntryAnalysis
)


def make_entry(
    entry_id,
    label="Strong",
    reused=False,
    breached=False,
    audit=AuditStatus.OK
):
    return EntryAnalysis(
        entry_id=entry_id,
        strength_score=75,
        strength_label=label,
        entropy=40.0,
        weakness_reasons=[],
        is_reused=reused,
        reuse_group_id="GROUP-1" if reused else None,
        reuse_count=2 if reused else 0,
        breach_status=BreachStatus.BREACHED if breached else BreachStatus.CLEAN,
        breach_count=4 if breached else 0,
        audit_status=audit,
        last_checked_at="2026-11-16T12:00:00+00:00"
    )


class SecurityReportTests(unittest.TestCase):
    def test_summary_counts_each_metric(self):
        entries = [
            make_entry("a", label="Very Weak"),
            make_entry("b", label="Weak", reused=True),
            make_entry("c", reused=True, breached=True),
            make_entry("d", audit=AuditStatus.INCOMPLETE)
        ]

        summary = ReportAggregator.calculate_summary(entries)

        self.assertEqual(summary.total_entries, 4)
        self.assertEqual(summary.weak_count, 2)
        self.assertEqual(summary.reused_count, 2)
        self.assertEqual(summary.breached_count, 1)
        self.assertEqual(summary.incomplete_count, 1)
        self.assertEqual(summary.offline_entry_count, 1)
        # a, b, and c are flagged; d is incomplete but not assumed breached.
        self.assertEqual(summary.vault_health_score, 25)

    def test_report_is_partial_when_any_check_is_incomplete(self):
        entries = [make_entry("a", audit=AuditStatus.INCOMPLETE)]
        report = ReportAggregator.build_report(entries)

        self.assertTrue(report.is_partial)
        self.assertEqual(report.summary.incomplete_count, 1)
        self.assertTrue(report.checked_at)

    def test_report_is_complete_when_all_checks_succeed(self):
        report = ReportAggregator.build_report([make_entry("a")])
        self.assertFalse(report.is_partial)

    def test_empty_vault_has_full_health_and_no_partial_report(self):
        report = ReportAggregator.build_report([])

        self.assertEqual(report.summary.total_entries, 0)
        self.assertEqual(report.summary.vault_health_score, 100)
        self.assertEqual(report.summary.weak_count, 0)
        self.assertEqual(report.summary.incomplete_count, 0)
        self.assertFalse(report.is_partial)


if __name__ == "__main__":
    unittest.main()
