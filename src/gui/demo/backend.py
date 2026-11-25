"""Persistent demo Vault built from the real Vault crypto helpers.

This backend authenticates and encrypts entries and persists encrypted rows in
SQLite. It is a legacy integration demo; application startup uses the real Vault.
"""
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from uuid import uuid4

from vault import crypto
from vault.errors import (
    authenticationFailedError,
    entryNotFoundError,
    invalidEntryError,
    vaultAlreadyExistsError,
    vaultCorruptedError,
    vaultLockedError,
    vaultNotFoundError,
    weakMasterPasswordError,
)
from vault.models import entryDraft as VaultEntryDraft
from vault.models import entryRow, metadataRow
from vault.payload import decodePayload, encodePayload

from .contracts import Entry, EntryDraft, EntrySummary
from .repository import DemoRepository


class DemoVault:
    """Authenticated, encrypted Vault backed by a local SQLite database."""

    IDLE_SECONDS = 300
    DEFAULT_DB_PATH = (
        Path(__file__).resolve().parents[3] / "passvault-demo.sqlite3"
    )

    def __init__(self, db_path=None, *, kdf_parameters=None):
        self._repository = DemoRepository(db_path or self.DEFAULT_DB_PATH)
        self._entries = {}
        self._key = None
        self._activity = monotonic()
        self._kdf_parameters = kdf_parameters

    @property
    def exists(self):
        return self._repository.load_metadata() is not None

    def create(self, password):
        if self.exists:
            raise vaultAlreadyExistsError()
        if len(password) < 12:
            raise weakMasterPasswordError()

        time_cost, memory_cost, parallelism = (
            self._kdf_parameters or crypto.calibrateKDF()
        )
        salt = crypto.newSalt()
        key = crypto.deriveKey(
            password, salt, time_cost, memory_cost, parallelism
        )
        header = crypto.encodeHeader(
            crypto.FORMAT_VERSION,
            salt,
            time_cost,
            memory_cost,
            parallelism,
        )
        verifier_nonce, verifier_ciphertext = crypto.makeVerifier(key, header)
        metadata = metadataRow(
            crypto.FORMAT_VERSION,
            salt,
            time_cost,
            memory_cost,
            parallelism,
            verifier_nonce,
            verifier_ciphertext,
            self._now_text(),
        )
        try:
            self._repository.save_metadata(metadata)
        except Exception:
            crypto.wipe(key)
            raise
        self._key = key
        self._entries = {}
        self.record_activity()

    def unlock(self, password):
        if not self.exists:
            raise vaultNotFoundError()
        if self._key is not None:
            return

        metadata = self._repository.load_metadata()
        candidate = crypto.deriveKey(
            password,
            metadata.kdf_salt,
            metadata.kdf_time_cost,
            metadata.kdf_memory_cost,
            metadata.kdf_parallelism,
        )
        header = crypto.encodeHeader(
            metadata.format_version,
            metadata.kdf_salt,
            metadata.kdf_time_cost,
            metadata.kdf_memory_cost,
            metadata.kdf_parallelism,
        )
        if not crypto.checkVerifier(
            candidate,
            metadata.verifier_nonce,
            metadata.verifier_ciphertext,
            header,
        ):
            crypto.wipe(candidate)
            raise authenticationFailedError()

        try:
            entries = {
                row.id: self._decrypt_row(candidate, row)
                for row in self._repository.load_all_entries()
            }
        except Exception:
            crypto.wipe(candidate)
            raise

        self._key = candidate
        self._entries = entries
        self.record_activity()

    def lock(self):
        crypto.wipe(self._key)
        self._key = None
        self._entries.clear()

    def record_activity(self):
        if self._key is not None:
            self._activity = monotonic()

    def lock_if_idle(self):
        if self._key is not None and monotonic() - self._activity >= self.IDLE_SECONDS:
            self.lock()
            return True
        return False

    def list_summaries(self):
        self._require_open()
        return [
            EntrySummary(item.id, item.service, item.username, item.category)
            for item in self._entries.values()
        ]

    def get_entry(self, entry_id):
        self._require_open()
        try:
            return self._entries[entry_id]
        except KeyError:
            raise entryNotFoundError() from None

    def add_entry(self, draft):
        self._validate(draft)
        entry_id = str(uuid4())
        timestamp = self._now_text()
        row = self._encrypt_draft(entry_id, timestamp, timestamp, draft)
        item = self._entry_from_draft(entry_id, draft)
        self._repository.insert_entry(row)
        self._entries[entry_id] = item
        self.record_activity()
        return entry_id

    def update_entry(self, entry_id, draft):
        self._validate(draft)
        self.get_entry(entry_id)
        current_row = self._repository.load_entry(entry_id)
        modified_at = self._now_text()
        row = self._encrypt_draft(
            entry_id, current_row.created_at, modified_at, draft
        )
        item = self._entry_from_draft(entry_id, draft)
        self._repository.update_entry(row)
        self._entries[entry_id] = item
        self.record_activity()

    def delete_entry(self, entry_id):
        self._require_open()
        self.get_entry(entry_id)
        self._repository.delete_entry(entry_id)
        del self._entries[entry_id]
        self.record_activity()

    def _require_open(self):
        if self._key is None:
            raise vaultLockedError()

    def _validate(self, draft):
        self._require_open()
        if not isinstance(draft, EntryDraft):
            raise TypeError("draft must be a GUI EntryDraft")
        if not draft.service.strip():
            raise invalidEntryError("service")
        if not draft.password:
            raise invalidEntryError("password")

    def _encrypt_draft(self, entry_id, created_at, modified_at, draft):
        vault_draft = VaultEntryDraft(
            service=draft.service,
            username=draft.username,
            password=draft.password,
            category=draft.category,
            notes=draft.notes,
        )
        plaintext = encodePayload(vault_draft)
        aad = crypto.encodeEntryAad(entry_id, created_at, modified_at)
        nonce, ciphertext = crypto.encrypt(self._key, plaintext, aad)
        return entryRow(entry_id, nonce, ciphertext, created_at, modified_at)

    def _decrypt_row(self, key, row):
        aad = crypto.encodeEntryAad(row.id, row.created_at, row.modified_at)
        try:
            plaintext = crypto.decrypt(key, row.nonce, row.ciphertext, aad)
            draft = decodePayload(plaintext)
        except vaultCorruptedError:
            raise
        return Entry(
            id=row.id,
            service=draft.service,
            username=draft.username,
            password=draft.password,
            category=draft.category,
            notes=draft.notes,
        )

    @staticmethod
    def _entry_from_draft(entry_id, draft):
        return Entry(
            id=entry_id,
            service=draft.service,
            username=draft.username,
            password=draft.password,
            category=draft.category,
            notes=draft.notes,
        )

    @staticmethod
    def _now_text():
        return datetime.now(timezone.utc).isoformat()
