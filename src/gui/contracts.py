"""Presentation models adapted from Analysis reports."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Finding:
    entry_id: str
    message: str


@dataclass(frozen=True)
class SecurityReport:
    """Display contract populated by the Analysis adapter."""
    status: str
    findings: tuple[Finding, ...] = ()
