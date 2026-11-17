from dataclasses import dataclass

from analysis.report_models import BreachResult, AuditStatus, BreachStatus


@dataclass
class FakeEntry:
    id: str
    password: str


class FakeVault:
    def __init__(self, entries, saved_states=None):
        self._entries = list(entries)
        self._saved_states = dict(saved_states or {})
        self.saved_calls = []

    def entries(self):
        # Return a generator to exercise AnalysisEngine's iterable handling.
        return (entry for entry in self._entries)

    def load_breach_states(self):
        return dict(self._saved_states)

    def save_breach_state(self, entry_id, result):
        self._saved_states[entry_id] = result
        self.saved_calls.append((entry_id, result))


class StubScorer:
    def analyze(self, password, user_inputs=None):
        return {
            "score": 80,
            "label": "Strong",
            "entropy": 40.0,
            "weaknesses": []
        }


class StubBreachClient:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def check_password(self, password):
        self.calls.append(password)
        if not self.results:
            return BreachResult(
                BreachStatus.UNKNOWN, None, AuditStatus.INCOMPLETE,
                "2026-01-01T00:00:00+00:00"
            )
        return self.results.pop(0)
