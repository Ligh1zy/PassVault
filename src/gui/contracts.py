"""Presentation models for the pending analysis integration."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Finding:
    entry_id: str
    message: str


@dataclass(frozen=True)
class SecurityReport:
    """Provisional display contract; map the eventual analysis report to it."""
    status: str
    findings: tuple[Finding, ...] = ()
