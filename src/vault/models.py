from dataclasses import dataclass, field, fields
from datetime import datetime
from enum import Enum

# An inclusive range functions that knows how to check a value against itself
@dataclass(frozen = True, slots = True)
class valueRange:
    low: int
    high: int

    # True if value is a real whole number (not True/False) between low and high, inclusive
    def contains(self, value: object) -> bool:
        return (isinstance(value, int) and not isinstance(value, bool)
                and self.low <= value <= self.high)

# Fixed facts about the vault file format, shared by crypto.py, payload.py, and vault.py.
@dataclass(frozen = True, slots = True)
class vaultFormat:
    version: int = 1
    salt_bytes: int = 16                                    # Argon2id salt
    nonce_bytes: int = 12                                   # AES-GCM nonce
    key_bytes: int = 32                                     # AES-256 key
    verifier_plaintext: bytes = b"PassVault verifier v1"
    text_encoding: str = "utf-8"
    
# The vault's lifecycle state
class vaultState(Enum):
    SEALED = "sealed" # locked: no key and no decrypted entries in memory
    UNLOCKING = "unlocking" # create() or unlock() is deriving the key
    UNLOCKED = "unlocked" # key and decrypted entries are held in memory.
    
# kw_only = True forces callers to name every field, so for example entryDraft(service="GitLab", password="...", username="jomuel"), 
# so two string fields can never be swapped by accident.
@dataclass(frozen = True, slots = True, kw_only = True)
class entryDraft:
    service: str
    username: str = ""
    password: str = field(repr = False) # never shown by print() or logs
    category: str = ""
    notes: str = field(default = "", repr = False)
    
    # The names of the fields above, read from the class itself so the list can never fall out of date
    @classmethod
    def fieldNames(cls) -> tuple[str, ...]:
        return tuple(draftField.name for draftField in fields(cls))

# The full, decrypted credentials so that analysis module and the GUI can read it
@dataclass(frozen = True, slots = True, kw_only = True)
class entry:
    id: str
    service: str
    username: str
    password: str = field(repr = False)
    category: str
    notes: str = field(repr = False)
    created_at: datetime
    modified_at: datetime
    
    def toSummary(self) -> "entrySummary":
        return entrySummary(
            id = self.id,
            service = self.service,
            username = self.username,
            category = self.category,
            modified_at = self.modified_at
        )
    
# What the vault list, search, and category filter work with.
@dataclass(frozen = True, slots = True, kw_only = True)
class entrySummary:
    id: str
    service: str
    username: str
    category: str
    modified_at: datetime

# Field names match the SQLite columns so the repository can map them one to one
# These move to the storage module
@dataclass(frozen = True, slots = True)
class metadataRow:  
    format_version: int
    kdf_salt: bytes             # 16 bytes
    kdf_time_cost: int
    kdf_memory_cost: int        # KiB
    kdf_parallelism: int
    verifier_nonce: bytes       # 12 bytes
    verifier_ciphertext: bytes
    created_at: str             # ISO 8601, UTC
    
@dataclass(frozen=True, slots=True)
class entryRow:
    id: str
    nonce: bytes            # 12 bytes
    ciphertext: bytes       # encrypted JSON payload
    created_at: str
    modified_at: str
    
@dataclass(frozen=True, slots=True)
class breachStateRow:
    entry_id: str           # same id as the entry it belongs to
    nonce: bytes            # 12 bytes
    ciphertext: bytes       # encrypted breach-result dictionary
    last_updated_at: str