"""Public Vault package exports."""

from .generator import generatePassword
from .models import vaultState, entry, entryDraft, entrySummary
from .vault import vault
from .errors import (vaultError, vaultNotFoundError, vaultAlreadyExistsError, weakMasterPasswordError,
    vaultStateError, vaultError, authenticationFailedError, vaultCorruptedError,
    vaultLockedError, entryNotFoundError, invalidEntryError, vaultStorageError)

# Names other modules may import; listing them also stops "unused import" lint errors
__all__ = [
    "authenticationFailedError", "entry", "entryDraft", "entryNotFoundError",
    "entrySummary", "generatePassword", "invalidEntryError", "vault",
    "vaultAlreadyExistsError", "vaultCorruptedError", "vaultError",
    "vaultLockedError", "vaultNotFoundError", "vaultState", "vaultStateError",
    "vaultStorageError", "weakMasterPasswordError",
]
