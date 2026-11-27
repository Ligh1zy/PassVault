"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

from .report_models import (
    AuditStatus, BreachStatus, ReportSummary, Security_Report
)
from datetime import datetime, timezone

class ReportAggregator:
    @staticmethod
    def calculate_summary(results):
        total = len(results)
        
        weak_labels = {"Very Weak", "Weak"}
        weak = sum(
            item.strength_label in weak_labels
            for item in results)
        reused = sum(
            item.is_reused 
            for item in results)
        breached = sum(
            item.breach_status == BreachStatus.BREACHED 
            for item in results)
        incomplete = sum(
            item.audit_status != AuditStatus.OK 
            for item in results)
        flagged = sum(
            item.strength_label in weak_labels
            or item.is_reused
            or item.breach_status == BreachStatus.BREACHED
            for item in results
        )
        health = (100 if total == 0 else round(100 * (total - flagged) / total)
        )

        return ReportSummary(
            total_entries=total,
            weak_count=weak,
            reused_count=reused,
            breached_count=breached,
            incomplete_count=incomplete,
            offline_entry_count=incomplete,
            vault_health_score=health
        )

    @staticmethod
    def build_report(results):
        summary = ReportAggregator.calculate_summary(results)
        return Security_Report(
            entries=results,
            summary=summary,
            checked_at=datetime.now(timezone.utc).isoformat(),
            is_partial=summary.incomplete_count > 0
        )
        
        SecurityReport
