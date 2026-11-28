"""Isolate background analysis from the live vault and adapt its report."""
from .contracts import Finding, SecurityReport


class AuditSnapshot:
    """Engine-compatible snapshot; writes are buffered for session validation."""

    def __init__(self, entries, states):
        self._entries = list(entries)
        self._states = dict(states)
        self.pending = {}

    def entries(self):
        return list(self._entries)

    def loadBreachStates(self):
        return dict(self._states)

    def saveBreachState(self, entry_id, result):
        self.pending[entry_id] = dict(result)

    def clear(self):
        self._entries.clear()
        self._states.clear()
        self.pending.clear()


def display_report(report, service_names=None):
    service_names = service_names or {}
    summary = report.summary
    status = (
        f'{"Partial audit" if report.is_partial else "Audit complete"}. '
        f'Weak: {summary.weak_count}; reused: {summary.reused_count}; '
        f'breached: {summary.breached_count}; incomplete: {summary.incomplete_count}. '
        f'Vault health: {summary.vault_health_score}/100. '
        f'Checked: {report.checked_at}'
    )
    findings = []
    for item in report.entries:
        details = [f'Strength: {item.strength_label} ({item.strength_score}/100)']
        details.extend(item.weakness_reasons)
        if item.is_reused:
            details.append(f'Reused across {item.reuse_count} entries')
        details.append(f'Breach status: {item.breach_status.value}')
        if item.breach_count is not None:
            details.append(f'Occurrences: {item.breach_count}')
        if item.audit_status.value != 'OK':
            details.append('Breach check incomplete; retry the audit')
        findings.append(Finding(item.entry_id, '; '.join(details),
                                service_names.get(item.entry_id, '')))
    return SecurityReport(status, tuple(findings))
