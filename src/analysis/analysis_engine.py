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
        self.scorer = scorer if scorer is not None else StrengthScorer()
        self.reuse_detector = reuse_detector if reuse_detector is not None else ReuseDetector()
        self.breach_client = breach_client if breach_client is not None else BreachClient()
        self.last_report = None

    @staticmethod
    def _to_vault_dict(result):
        """The vault stores breach results as plain JSON data, so enums become their text value."""
        return {
            "status": result.status.value,
            "breach_count": result.breach_count,
            "audit_status": result.audit_status.value,
            "last_checked_at": result.last_checked_at,
        }

    @staticmethod
    def _parse_time(value):
        if not value:
            return None
        try:
            if isinstance(value, datetime):
                parsed = value
            elif isinstance(value, str):
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            else:
                return None

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed
        except (ValueError, TypeError, AttributeError):
            return None

    @staticmethod
    def _status_value(raw_status):
        if isinstance(raw_status, BreachStatus):
            return raw_status

        try:
            return BreachStatus(str(getattr(raw_status, "value", raw_status)).upper())
        except (ValueError, TypeError):
            return BreachStatus.UNKNOWN

    @staticmethod
    def _audit_value(raw_audit):
        if isinstance(raw_audit, AuditStatus):
            return raw_audit

        try:
            return AuditStatus(str(getattr(raw_audit, "value", raw_audit)).upper())
        except (ValueError, TypeError):
            return AuditStatus.INCOMPLETE

    @staticmethod
    def _normalize_saved(saved):
        #Accept milestone-style BreachResult objects or equivalent dict records.
        if isinstance(saved, BreachResult):
            return saved
        
        if isinstance(saved, dict):
            raw_status = saved.get("status")
            if raw_status is None and saved.get("is_breached") is not None:
                raw_status = "BREACHED" if saved["is_breached"] else "CLEAN"
                
            status = AnalysisEngine._status_value(raw_status)
            audit = AnalysisEngine._audit_value(saved.get("audit_status", "INCOMPLETE")) #states 'INCOMPLETE' as the default
            
            return BreachResult(
                status, 
                saved.get("breach_count", saved.get("count")), 
                audit,
                saved.get("last_checked_at", "")
            )
            
        # Support typed objects from a separately implemented Vault module.
        raw_status = getattr(saved, "status", None)
        if raw_status is None:
            old_flag = getattr(saved, "is_breached", None)
            raw_status = (
                "BREACHED" if old_flag is True 
                else "CLEAN" if old_flag is False 
                else "UNKNOWN"
            )
            
        status = AnalysisEngine._status_value(raw_status)
        audit = AnalysisEngine._audit_value(
            getattr(saved, "audit_status", AuditStatus.OK)
        )

        return BreachResult(
            status,
            getattr(saved, "breach_count", getattr(saved, "count", None)),
            audit,
            getattr(saved, "last_checked_at", "") or ""
        )

    def _get_breach_result(self, entry, saved):
        now = datetime.now(timezone.utc)
        
        previous = (
            self._normalize_saved(saved) 
            if saved is not None 
            else None
        )
        
        checked_at = (
            self._parse_time(previous.last_checked_at)
            if previous 
            else None
        )
        
        age = now - checked_at if checked_at is not None else None
        
        fresh = (
            previous is not None 
            and checked_at is not None 
            and timedelta(0) <= age <= timedelta(days=30)
        )
        
        if fresh and previous.audit_status == AuditStatus.OK:
            return previous

        new_result = self.breach_client.check_password(entry.password)
        
        if new_result.audit_status == AuditStatus.OK:
            self.vault.saveBreachState(entry.id, self._to_vault_dict(new_result))
            return new_result

        # Failed refresh: preserve an earlier successful result. If none exists,
        # return UNKNOWN so failure is never mistaken for CLEAN.
        if previous is not None and previous.audit_status == AuditStatus.OK:
            return previous
        return new_result

    def generate_report(self):
        #Generate once
        entries = list(self.vault.entries())
        saved_states = self.vault.loadBreachStates() or {}
        
        reuse_results = self.reuse_detector.detect_reuse(entries)
        results = []

        for entry in entries:
            strength = self.scorer.analyze(entry.password)
            reuse = reuse_results[entry.id]
            breach = self._get_breach_result(
                entry, 
                saved_states.get(entry.id)
            )
            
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
        report_by_id = {
            item.entry_id: item for item in self.last_report.entries
        }

        for entry_id in selected:
            item = report_by_id.get(entry_id)
            entry = by_id.get(entry_id)
            
            if (
                item is None 
                or entry is None 
                or item.audit_status != AuditStatus.INCOMPLETE
            ):
                continue

            fresh = self.breach_client.check_password(entry.password)
            
            if fresh.audit_status == AuditStatus.OK:
                self.vault.saveBreachState(entry_id, self._to_vault_dict(fresh))
                item.breach_status = fresh.status
                item.breach_count = fresh.breach_count
                item.audit_status = fresh.audit_status
                item.last_checked_at = fresh.last_checked_at
            # On failure, keep the previous report result unchanged.

        self.last_report = ReportAggregator.build_report(self.last_report.entries)
        return self.last_report
    
    


