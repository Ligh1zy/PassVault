"""GUI integration contracts; adapters must map these to the backend models.

Kept independent of the unfinished vault package, whose __init__ cannot import.
These are presentation DTOs, not a second persistent data model.
"""
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True, kw_only=True)
class EntryDraft:
    service: str
    password: str = field(repr=False)
    username: str = ""
    category: str = ""
    notes: str = field(default="", repr=False)


@dataclass(frozen=True, kw_only=True)
class Entry(EntryDraft):
    id: str


@dataclass(frozen=True)
class EntrySummary:
    id: str
    service: str
    username: str
    category: str


@dataclass(frozen=True)
class Finding:
    entry_id: str
    message: str


@dataclass(frozen=True)
class SecurityReport:
    """Provisional display contract; map the eventual analysis report to it."""
    status: str
    findings: tuple[Finding, ...] = ()


class VaultBackend(Protocol):
    def create(self, password: str) -> None: ...
    def unlock(self, password: str) -> None: ...
    def lock(self) -> None: ...
    def record_activity(self) -> None: ...
    def lock_if_idle(self) -> bool: ...
    def list_summaries(self) -> list[EntrySummary]: ...
    def get_entry(self, entry_id: str) -> Entry: ...
    def add_entry(self, draft: EntryDraft) -> str: ...
    def update_entry(self, entry_id: str, draft: EntryDraft) -> None: ...
    def delete_entry(self, entry_id: str) -> None: ...
