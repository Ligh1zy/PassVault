"""Explicitly insecure, ephemeral backend for GUI development only."""
from dataclasses import asdict
from time import monotonic
from uuid import uuid4
from .contracts import Entry, EntrySummary


class DemoVault:
    def __init__(self):
        self._entries = {
            'demo-gitlab': Entry(id='demo-gitlab', service='GitLab', username='student@example.com',
                                 password='demo-only', category='School', notes='Fictional credential'),
            'demo-mail': Entry(id='demo-mail', service='Example Mail', username='student',
                               password='example-only', category='Personal'),
        }
        self._unlocked = False
        self._activity = monotonic()

    def create(self, password):
        if len(password) < 12:
            raise ValueError('The master password must be at least 12 characters long.')
        self.unlock(password)

    def unlock(self, password):
        # Deliberately does not authenticate or retain the submitted password.
        self._unlocked = True
        self.record_activity()

    def lock(self):
        self._unlocked = False

    def record_activity(self):
        self._activity = monotonic()

    def lock_if_idle(self):
        if self._unlocked and monotonic() - self._activity >= 300:
            self.lock()
            return True
        return False

    def _require_open(self):
        if not self._unlocked:
            raise ValueError('The demo vault is locked.')

    def list_summaries(self):
        self._require_open()
        return [EntrySummary(e.id, e.service, e.username, e.category) for e in self._entries.values()]

    def get_entry(self, entry_id):
        self._require_open()
        return self._entries[entry_id]

    def _validate(self, draft):
        self._require_open()
        if not draft.service.strip() or not draft.password:
            raise ValueError('Service and password are required.')

    def add_entry(self, draft):
        self._validate(draft)
        entry_id = str(uuid4())
        self._entries[entry_id] = Entry(id=entry_id, **asdict(draft))
        return entry_id

    def update_entry(self, entry_id, draft):
        self._validate(draft)
        self.get_entry(entry_id)
        self._entries[entry_id] = Entry(id=entry_id, **asdict(draft))

    def delete_entry(self, entry_id):
        self._require_open()
        del self._entries[entry_id]
