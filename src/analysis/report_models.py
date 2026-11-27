"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |

"""

#Imports
from dataclasses import dataclass 
# --- To automatically generate the constructor of every class
from enum import Enum
# --- To import a fixed collection of possible values
from typing import List, Optional 
# --- To indicate if a value contains a list or no value at all


#Class to verify that the Audit was fully excecuted or parcially excecuted
class AuditStatus(Enum):
    OK = "OK"
    INCOMPLETE = "INCOMPLETE"

#Class to verify if the input password has been breached after comparing the local databases
class BreachStatus(Enum):
    BREACHED = "BREACHED"
    CLEAN = "CLEAN"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True) 
# <frozen=True> makes sure that once the Breach Result is created, the value cannot be reassigned
class BreachResult:
#This class construct how the user will see the Breach Result after executing the program 
    status: BreachStatus
    breach_count: Optional[int]
    audit_status: AuditStatus
    last_checked_at: str


@dataclass
class EntryAnalysis:
#-->Structures the complete Analysis Breakdown with the input data
    entry_id: str
    strength_score: int
    strength_label: str
    entropy: float
    weakness_reasons: List[str]
    is_reused: bool
    reuse_group_id: Optional[str]
    reuse_count: int
    breach_status: BreachStatus
    breach_count: Optional[int]
    audit_status: AuditStatus
    last_checked_at: Optional[str]


@dataclass
class ReportSummary:
#-->Presents the overall results for the vault
    total_entries: int
    weak_count: int
    reused_count: int
    breached_count: int
    incomplete_count: int
    offline_entry_count: int
    vault_health_score: int


@dataclass
class Security_Report:
#-->Brings the report together
    entries: List[EntryAnalysis]
    summary: ReportSummary
    checked_at: str
    is_partial: bool
    
    
