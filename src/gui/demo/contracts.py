"""Legacy demo credential models."""
from dataclasses import dataclass, field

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


