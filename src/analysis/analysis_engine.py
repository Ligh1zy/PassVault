"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

#Imports
from datetime import datetime, timezone, timedelta 
from .report_models import (
    AuditStatus, BreachResult, BreachStatus, EntryAnalysis
)
from .strength_scorer import StrengthScorer
from .reuse_detector import ReuseDetector
from .breach_client import BreachClient
from .report_aggregator import ReportAggregator


class AnalysisEngine:
    """
    Orchestrates analysis. Vault contract expected by this implementation:
      entries() -> iterable of immutable objects with id and password
      load_breach_states() -> dict {entry_id: BreachResult-like object}
      save_breach_state(entry_id, BreachResult) -> None
    """

    def __init__(self, vault, scorer=None, reuse_detector=None, breach_client=None):
        self.vault = vault
        self.scorer = scorer or StrengthScorer()
        self.reuse_detector = reuse_detector or ReuseDetector()
        self.breach_client = breach_client or BreachClient()
        self.last_report = None

    @staticmethod
    def _parse_time(value):
        if not value:
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except (ValueError, AttributeError):
            return None

    @staticmethod
    def _normalize_saved(saved):
        """Accept milestone-style BreachResult objects or equivalent dict records."""
        if isinstance(saved, BreachResult):
            return saved
        if isinstance(saved, dict):
            raw_status = saved.get("status")
            if raw_status is None and saved.get("is_breached") is not None:
                raw_status = "BREACHED" if saved["is_breached"] else "CLEAN"
            if isinstance(raw_status, BreachStatus):
                status = raw_status
            else:
                try:
                    status = BreachStatus(str(raw_status).upper())
                except ValueError:
                    status = BreachStatus.UNKNOWN
            raw_audit = saved.get("audit_status", "OK")
            audit = raw_audit if isinstance(raw_audit, AuditStatus) else AuditStatus(str(raw_audit).upper())
            return BreachResult(status, saved.get("breach_count", saved.get("count")), audit,
                                saved.get("last_checked_at", ""))
        # Support typed objects from a separately implemented Vault module.
        raw_status = getattr(saved, "status", None)
        if raw_status is None:
            old_flag = getattr(saved, "is_breached", None)
            raw_status = "BREACHED" if old_flag is True else "CLEAN" if old_flag is False else "UNKNOWN"
        if isinstance(raw_status, BreachStatus):
            status = raw_status
        else:
            status = BreachStatus(str(getattr(raw_status, "value", raw_status)).upper())
        raw_audit = getattr(saved, "audit_status", AuditStatus.OK)
        audit = raw_audit if isinstance(raw_audit, AuditStatus) else AuditStatus(str(getattr(raw_audit, "value", raw_audit)).upper())
        return BreachResult(status, getattr(saved, "breach_count", getattr(saved, "count", None)),
                            audit, getattr(saved, "last_checked_at", ""))

    def _get_breach_result(self, entry, saved):
        now = datetime.now(timezone.utc)
        previous = self._normalize_saved(saved) if saved is not None else None
        checked_at = self._parse_time(previous.last_checked_at) if previous else None
        fresh = previous is not None and checked_at is not None and now - checked_at <= timedelta(days=30)
        if fresh and previous.audit_status == AuditStatus.OK:
            return previous

        new_result = self.breach_client.check_password(entry.password)
        if new_result.audit_status == AuditStatus.OK:
            self.vault.save_breach_state(entry.id, new_result)
            return new_result

        # Failed refresh: preserve an earlier successful result. If none exists,
        # return UNKNOWN so failure is never mistaken for CLEAN.
        if previous is not None and previous.audit_status == AuditStatus.OK:
            return previous
        return new_result

    def generate_report(self):
        entries = self.vault.entries()  # VaultLockedError should propagate; no partial report.
        saved_states = self.vault.load_breach_states()
        reuse_results = self.reuse_detector.detect_reuse(entries)
        results = []

        for entry in entries:
            strength = self.scorer.analyze(entry.password)
            reuse = reuse_results[entry.id]
            breach = self._get_breach_result(entry, saved_states.get(entry.id))
            results.append(EntryAnalysis(
                entry_id=entry.id,
                strength_score=strength["score"],
                strength_label=strength["label"],
                entropy=strength["entropy"],
                weakness_reasons=list(strength["weaknesses"]),
                is_reused=reuse["is_reused"],
                reuse_group_id=reuse["group_id"],
                reuse_count=reuse["reuse_count"],
                breach_status=breach.status,
                breach_count=breach.breach_count,
                audit_status=breach.audit_status,
                last_checked_at=breach.last_checked_at
            ))

        self.last_report = ReportAggregator.build_report(results)
        return self.last_report

    def retry_failed_checks(self, entry_ids):
        if self.last_report is None:
            return self.generate_report()

        selected = set(entry_ids)
        entries = self.vault.entries()
        by_id = {entry.id: entry for entry in entries}
        report_by_id = {item.entry_id: item for item in self.last_report.entries}

        for entry_id in selected:
            item = report_by_id.get(entry_id)
            entry = by_id.get(entry_id)
            if item is None or entry is None or item.audit_status != AuditStatus.INCOMPLETE:
                continue

            fresh = self.breach_client.check_password(entry.password)
            if fresh.audit_status == AuditStatus.OK:
                self.vault.save_breach_state(entry_id, fresh)
                item.breach_status = fresh.status
                item.breach_count = fresh.breach_count
                item.audit_status = fresh.audit_status
                item.last_checked_at = fresh.last_checked_at
            # On failure, keep the previous report result unchanged.

        self.last_report = ReportAggregator.build_report(self.last_report.entries)
        return self.last_report
