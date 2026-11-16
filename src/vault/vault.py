import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Protocol
from . import crypto
from .payload import decodeBreachState, decodePayload, encodeBreachState, encodePayload
from .models import (breachStateRow, entry, entryDraft, entryRow, entrySummary, metadataRow, vaultFormat, vaultState)
from .errors import (authenticationFailedError, entryNotFoundError, invalidEntryError, vaultAlreadyExistsError,
                    vaultCorruptedError, vaultLockedError, vaultNotFoundError, vaultStateError,
                    vaultStorageError, weakMasterPasswordError)

# PassVault's single entry point for creating, unlocking, and locking the encrypted credential store (logic layer).
# The GUI and the analysis module talk only to a vault object. The vault talks
# only to the Repository (data layer), and only ever hands it encrypted values, identifiers, and timestamps.

# The class which calls from Repository
class repositoryProtocol(Protocol):
    def load_metadata(self) -> metadataRow | None: ...
    def save_metadata(self, row: metadataRow) -> None: ...
    def load_all_entries(self) -> list[entryRow]: ...
    def insert_entry(self, row: entryRow) -> None: ...
    def update_entry(self, row: entryRow) -> None: ...
    def delete_entry(self, entry_id: str) -> None: ...
    def load_breach_states(self) -> list[breachStateRow]: ...
    def save_breach_state(self, row: breachStateRow) -> None: ...
    def delete_breach_state(self, entry_id: str) -> None: ...
    
# Small module level functions for basic information
# The current time
def now() -> datetime:
    return datetime.now(timezone.utc)

# Datetime -> ISO 8601 text, the format is then stored in the database
def toIso(moment: datetime) -> str:
    return moment.isoformat()

#ISO 8601 text from the database
def fromIso(text: str) -> datetime:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise vaultCorruptedError() from None
    if moment.tzinfo is None:
        raise vaultCorruptedError()
    return moment

@contextmanager
# Function to turn any database or file error inside the with-block into vaultStorageError
def storageErrors() -> Iterator[None]:
    storageFailures = (sqlite3.Error, OSError)     # what the Repository raises when the database cannot be used
    try:
        yield
    except storageFailures as error:
        raise vaultStorageError() from error
    
# The three Argon2id settings stored in the metadata row, as one value
def kdfParametersFor(metadata: metadataRow) -> crypto.kdfParameters:
    return crypto.kdfParameters(
        time_cost = metadata.kdf_time_cost,
        memory_cost_kib = metadata.kdf_memory_cost,
        parallelism = metadata.kdf_parallelism,
    )

# Function to reject vault metadata that PassVault could not have written, before any key derivation
def validateMetadata(metadata: metadataRow) -> None:
    fileFormat = vaultFormat()
    valid = (
        metadata.format_version == fileFormat.version
        and isinstance(metadata.kdf_salt, bytes)
        and len(metadata.kdf_salt) == fileFormat.salt_bytes
        and isinstance(metadata.verifier_nonce, bytes)
        and len(metadata.verifier_nonce) == fileFormat.nonce_bytes
        and isinstance(metadata.verifier_ciphertext, bytes)
        and kdfParametersFor(metadata).isWithinLimits()
    )
    if not valid:
        raise vaultCorruptedError()
    
# Build function that ties the verifier to the stored key derivation settings 
def headerFor(metadata: metadataRow) -> bytes:
    return crypto.encodeHeader(metadata.format_version, metadata.kdf_salt, kdfParametersFor(metadata))

# Function to decrypt one stored row into an entry
def decryptEntry(key: bytearray, row: entryRow) -> entry:
    textColumns = (row.id, row.created_at, row.modified_at)
    if not all(isinstance(value, str) for value in textColumns):
        raise vaultCorruptedError()
    if not isinstance(row.nonce, bytes) or not isinstance(row.ciphertext, bytes):
        raise vaultCorruptedError()

    associatedData = crypto.encodeEntryAad(row.id, row.created_at, row.modified_at)
    plaintext = crypto.decrypt(key, row.nonce, row.ciphertext, associatedData)
    fields = decodePayload(plaintext)
    return entry(
        id = row.id,
        service = fields.service,
        username = fields.username,
        password = fields.password,
        category = fields.category,
        notes = fields.notes,
        created_at = fromIso(row.created_at),
        modified_at = fromIso(row.modified_at),
    )
# Function to encrypt an entry's fields into the row the repository stores
def encryptEntry(key: bytearray, entryId: str, draft: entryDraft,
                 createdAt: str, modifiedAt: str) -> entryRow:
    associatedData = crypto.encodeEntryAad(entryId, createdAt, modifiedAt)
    nonce, ciphertext = crypto.encrypt(key, encodePayload(draft), associatedData)
    return entryRow(entryId, nonce, ciphertext, createdAt, modifiedAt)

# Function to reject a draft the GUI should not have sent: every field must be text,
# and the service name and password cannot be empty (raises invalidEntryError(field))
def validateDraft(draft: entryDraft) -> None:
    if not isinstance(draft, entryDraft):
        raise TypeError("Entries must be saved from an entryDraft.")
    requiredFields = ("service", "password")      # May never be empty or only spaces
    for name in entryDraft.fieldNames():
        if not isinstance(getattr(draft, name), str):
            raise invalidEntryError(name)
    for name in requiredFields:
        if not getattr(draft, name).strip():
            raise invalidEntryError(name)
        
# Function to decrypt one stored breach-state row back into the analysis module's dictionary
def decryptBreachState(key: bytearray, row: breachStateRow) -> dict:
    if not isinstance(row.entry_id, str) or not isinstance(row.last_updated_at, str):
        raise vaultCorruptedError()
    if not isinstance(row.nonce, bytes) or not isinstance(row.ciphertext, bytes):
        raise vaultCorruptedError()
    associatedData = crypto.encodeBreachAad(row.entry_id, row.last_updated_at)
    return decodeBreachState(crypto.decrypt(key, row.nonce, row.ciphertext, associatedData))

# Function to order entries the way the vault list shows them: by service, then username
def sortKey(item: entry) -> tuple[str, str]:
    return (item.service.casefold(), item.username.casefold())

# The vault class
# Owns the vault state machine, the derived key, and the decrypted entries
class vault:
    # auto_lock: how long the vault may sit idle before lockIfIdle() locks it
    def __init__(self, repository: repositoryProtocol, auto_lock: timedelta = timedelta(minutes = 5)) -> None:
        self.repository = repository
        self.auto_lock = auto_lock
        self.state_lock = threading.Lock()
        self._state = vaultState.SEALED
        self.attempt = 0                       # increases on every create/unlock/lock
        self.key: bytearray | None = None
        self._entries: dict[str, entry] = {}
        self.last_activity = 0.0               # time.monotonic() of the last user action
        
    @property
    # The GUI will call this function to show progress
    def state(self) -> vaultState:
        with self.state_lock:
            return self._state
    
    # Bool to verify if the vault really exist
    def exists(self) -> bool:
        with storageErrors():
            return self.repository.load_metadata() is not None
    
    # The public lifecycle methods
    # First, the creation of a new vault
    def create(self, master_password: str) -> None:
        myAttempt = self.beginAttempt()
        self.finishAttempt(myAttempt, lambda: self.createNew(master_password))
        
    # Second, unlocking an existing one
    def unlock(self, master_password: str) -> None:
        myAttempt = self.beginAttempt()
        self.finishAttempt(myAttempt, lambda: self.openExisting(master_password))
        
    # Third, sealing the vault if necessary
    def lock(self) -> None:
        with self.state_lock:
            self.sealNow()

    # Function that does the actual sealing: wipes the key and forgets every entry (call while holding state_lock)
    def sealNow(self) -> None:
        self._state = vaultState.SEALED
        self.attempt += 1
        crypto.wipe(self.key)
        self.key = None
        self._entries = {}
        
    # The attempt protocol functions for the lifecycle
    def beginAttempt(self) -> int:
        with self.state_lock:
            if self._state is not vaultState.SEALED:
                raise vaultStateError()
            self._state = vaultState.UNLOCKING
            self.attempt += 1
            return self.attempt
        
    def finishAttempt(self, myAttempt: int, work: Callable[[], tuple[bytearray, dict[str, entry]]]) -> None:
        key: bytearray | None = None
        success = False
        try:
            with storageErrors():
                key, decrypted = work()
            with self.state_lock:
                if self._state is not vaultState.UNLOCKING or self.attempt != myAttempt:
                    raise vaultLockedError()        # lock() was called during the attempt
                self.key = key
                self._entries = decrypted
                self.last_activity = time.monotonic()
                self._state = vaultState.UNLOCKED
                success = True
        finally: 
            if not success:
                crypto.wipe(key)
                with self.state_lock:
                    if self.attempt == myAttempt and self._state is vaultState.UNLOCKING:
                        self._state = vaultState.SEALED
    
    # Function to derive the key for a brand-new vault and save its metadata
    def createNew(self, masterPassword: str) -> tuple[bytearray, dict[str, entry]]:
        minimumLength = 12
        if len(masterPassword) < minimumLength:
            raise weakMasterPasswordError(minimumLength)
        if self.repository.load_metadata() is not None:
            raise vaultAlreadyExistsError()
        formatVersion = vaultFormat().version
        settings = crypto.calibrateKDF()
        salt = crypto.newSalt()
        key = crypto.deriveKey(masterPassword, salt, settings)
        try:
            header = crypto.encodeHeader(formatVersion, salt, settings)
            verifierNonce, verifierCiphertext = crypto.makeVerifier(key, header)
            self.repository.save_metadata(metadataRow(
                format_version = formatVersion,
                kdf_salt = salt,
                kdf_time_cost = settings.time_cost,
                kdf_memory_cost = settings.memory_cost_kib,
                kdf_parallelism = settings.parallelism,
                verifier_nonce = verifierNonce,
                verifier_ciphertext = verifierCiphertext,
                created_at = toIso(now()),
            ))
        except BaseException:
            crypto.wipe(key)
            raise
        return key, {}
    # Checking the master password with the verifier and decrypt every stored entry
    def openExisting(self, masterPassword: str) -> tuple[bytearray, dict[str, entry]]:
        metadata = self.repository.load_metadata()
        if metadata is None:
            raise vaultNotFoundError()
        validateMetadata(metadata)
        key = crypto.deriveKey(masterPassword, metadata.kdf_salt, kdfParametersFor(metadata))
        try:
            if not crypto.checkVerifier(key, metadata.verifier_nonce,
                                        metadata.verifier_ciphertext, headerFor(metadata)):
                raise authenticationFailedError()

            decrypted: dict[str, entry] = {}
            for row in self.repository.load_all_entries():
                if row.id in decrypted:
                    raise vaultCorruptedError()
                decrypted[row.id] = decryptEntry(key, row)
        except BaseException:
            crypto.wipe(key)
            raise
        return key, decrypted
    # Function to raise vaultLockedError unless the vault is open (calls while holding state_lock)
    def requireUnlocked(self) -> bytearray:
        if self._state is not vaultState.UNLOCKED or self.key is None:
            raise vaultLockedError()
        return self.key

    # Function to find one decrypted entry or raise entryNotFoundError (calls while holding state_lock)
    def findEntry(self, entry_id: str) -> entry:
        found = self._entries.get(entry_id)
        if found is None:
            raise entryNotFoundError()
        return found
    
    # Reading entries fucntions
    # The password free list the GUI shows, searches, and filters by category
    def listSummaries(self) -> list[entrySummary]:
        with self.state_lock:
            self.requireUnlocked()
            return [item.toSummary() for item in sorted(self._entries.values(), key=sortKey)]
        
    # One full entry, for the detail view or copying a password
    def getEntry(self, entry_id: str) -> entry:
        with self.state_lock:
            self.requireUnlocked()
            return self.findEntry(entry_id)

    # Every decrypted entry, for the analysis module's security report
    def entries(self) -> list[entry]:
        with self.state_lock:
            self.requireUnlocked()
            return sorted(self._entries.values(), key=sortKey)
        
    # Changing entries functions
    # Function to add a new entry and return it with its new id and timestamps
    def addEntry(self, draft: entryDraft) -> entry:
        validateDraft(draft)
        with self.state_lock:
            key = self.requireUnlocked()
            entryId = str(uuid.uuid4())
            createdAt = now()
            createdText = toIso(createdAt)
            row = encryptEntry(key, entryId, draft, createdText, createdText)
            with storageErrors():
                self.repository.insert_entry(row)
            newEntry = entry(id = entryId, service = draft.service, username = draft.username,
                             password = draft.password, category = draft.category, notes = draft.notes,
                             created_at = createdAt, modified_at = createdAt)
            self._entries[entryId] = newEntry
            return newEntry

    # Function to replace an entry's fields, keeping its id and creation time
    def updateEntry(self, entry_id: str, draft: entryDraft) -> entry:
        validateDraft(draft)
        with self.state_lock:
            key = self.requireUnlocked()
            oldEntry = self.findEntry(entry_id)
            modifiedAt = now()
            row = encryptEntry(key, entry_id, draft, toIso(oldEntry.created_at), toIso(modifiedAt))
            with storageErrors():
                # A saved breach result belongs to the old password, so it is removed first.
                # If the update then fails, the worst case is one extra breach re-check.
                if draft.password != oldEntry.password:
                    self.repository.delete_breach_state(entry_id)
                self.repository.update_entry(row)
            newEntry = entry(id = entry_id, service = draft.service, username = draft.username,
                             password = draft.password, category = draft.category, notes = draft.notes,
                             created_at = oldEntry.created_at, modified_at =  modifiedAt)
            self._entries[entry_id] = newEntry
            return newEntry
        
    # Function to delete an entry and its saved breach result
    def deleteEntry(self, entry_id: str) -> None:
        with self.state_lock:
            self.requireUnlocked()
            self.findEntry(entry_id)
            with storageErrors():
                # Deleted explicitly instead of relying only on ON DELETE CASCADE,
                self.repository.delete_breach_state(entry_id)
                self.repository.delete_entry(entry_id)
            del self._entries[entry_id]
    
    # Breach state fucntions
    # Function to encrypt and save the analysis module's breach result for one entry
    def saveBreachState(self, entry_id: str, result: dict) -> None:
        payload = encodeBreachState(result)          # TypeError if result is not plain JSON data
        with self.state_lock:
            key = self.requireUnlocked()
            self.findEntry(entry_id)
            updatedText = toIso(now())
            associatedData = crypto.encodeBreachAad(entry_id, updatedText)
            nonce, ciphertext = crypto.encrypt(key, payload, associatedData)
            with storageErrors():
                self.repository.save_breach_state(breachStateRow(entry_id, nonce, ciphertext, updatedText))

    # Function to return every saved breach result as {entry_id: dictionary}
    def loadBreachStates(self) -> dict[str, dict]:
        with self.state_lock:
            key = self.requireUnlocked()
            with storageErrors():
                rows = self.repository.load_breach_states()
            results: dict[str, dict] = {}
            for row in rows:
                if row.entry_id in results:
                    raise vaultCorruptedError()
                decoded = decryptBreachState(key, row)
                if row.entry_id in self._entries:    # ignore results left over from deleted entries
                    results[row.entry_id] = decoded
            return results
    
    # Automatic locking functions (If idle)
    # Function the GUI calls on any user input, to restart the inactivity timer
    def recordActivity(self) -> None:
        with self.state_lock:
            if self._state is vaultState.UNLOCKED:
                self.last_activity = time.monotonic()

    # Function the GUI calls on a timer; locks the vault and returns True once the timeout has passed
    def lockIfIdle(self) -> bool:
        with self.state_lock:
            if self._state is not vaultState.UNLOCKED:
                return False
            if time.monotonic() - self.last_activity < self.auto_lock.total_seconds():
                return False
            self.sealNow()
            return True