"""SQLite repository implementing the Vault repository protocol."""
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from vault.errors import vaultStorageError
from vault.models import breachStateRow, entryRow, metadataRow


SCHEMA = """
CREATE TABLE IF NOT EXISTS VaultMetadata (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    format_version INTEGER NOT NULL,
    kdf_salt BLOB NOT NULL,
    kdf_time_cost INTEGER NOT NULL,
    kdf_memory_cost INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    verifier_nonce BLOB NOT NULL,
    verifier_ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS Entry (
    id TEXT PRIMARY KEY,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL,
    modified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS BreachCheckState (
    entry_id TEXT PRIMARY KEY,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    last_updated_at TEXT NOT NULL,
    FOREIGN KEY (entry_id) REFERENCES Entry(id) ON DELETE CASCADE
);
"""


class SQLiteRepository:
    """Maps Vault row models to a local SQLite file using parameterized SQL."""

    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with closing(self._connect()) as connection, connection:
                connection.executescript(SCHEMA)
            if os.name == "posix":
                os.chmod(self.db_path, 0o600)       # M2: on Linux only the owner may read the vault file
        except (OSError, sqlite3.Error):
            raise vaultStorageError() from None

    def _connect(self):
        connection = sqlite3.connect(self.db_path)
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def load_metadata(self):
        row = self._fetchone(
            """SELECT format_version, kdf_salt, kdf_time_cost,
                      kdf_memory_cost, kdf_parallelism, verifier_nonce,
                      verifier_ciphertext, created_at
                 FROM VaultMetadata WHERE singleton_id = 1"""
        )
        return metadataRow(*row) if row is not None else None

    def save_metadata(self, row):
        self._execute(
            """INSERT INTO VaultMetadata (
                   singleton_id, format_version, kdf_salt, kdf_time_cost,
                   kdf_memory_cost, kdf_parallelism, verifier_nonce,
                   verifier_ciphertext, created_at
               ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                row.format_version,
                row.kdf_salt,
                row.kdf_time_cost,
                row.kdf_memory_cost,
                row.kdf_parallelism,
                row.verifier_nonce,
                row.verifier_ciphertext,
                row.created_at,
            ),
        )

    def load_all_entries(self):
        rows = self._fetchall(
            """SELECT id, nonce, ciphertext, created_at, modified_at
                 FROM Entry ORDER BY created_at, id"""
        )
        return [entryRow(*row) for row in rows]

    def load_entry(self, entry_id):
        row = self._fetchone(
            """SELECT id, nonce, ciphertext, created_at, modified_at
                 FROM Entry WHERE id = ?""",
            (entry_id,),
        )
        return entryRow(*row) if row is not None else None

    def insert_entry(self, row):
        self._execute(
            """INSERT INTO Entry (id, nonce, ciphertext, created_at, modified_at)
               VALUES (?, ?, ?, ?, ?)""",
            (row.id, row.nonce, row.ciphertext, row.created_at, row.modified_at),
        )

    def update_entry(self, row):
        changed = self._execute(
            """UPDATE Entry
                  SET nonce = ?, ciphertext = ?, modified_at = ?
                WHERE id = ?""",
            (row.nonce, row.ciphertext, row.modified_at, row.id),
        )
        if changed != 1:
            raise vaultStorageError()

    def delete_entry(self, entry_id):
        changed = self._execute("DELETE FROM Entry WHERE id = ?", (entry_id,))
        if changed != 1:
            raise vaultStorageError()

    def load_breach_states(self):
        rows = self._fetchall(
            """SELECT entry_id, nonce, ciphertext, last_updated_at
                 FROM BreachCheckState ORDER BY entry_id"""
        )
        return [breachStateRow(*row) for row in rows]

    def save_breach_state(self, row):
        self._execute(
            """INSERT INTO BreachCheckState (
                   entry_id, nonce, ciphertext, last_updated_at
               ) VALUES (?, ?, ?, ?)
               ON CONFLICT(entry_id) DO UPDATE SET
                   nonce = excluded.nonce,
                   ciphertext = excluded.ciphertext,
                   last_updated_at = excluded.last_updated_at""",
            (row.entry_id, row.nonce, row.ciphertext, row.last_updated_at),
        )

    def delete_breach_state(self, entry_id):
        self._execute(
            "DELETE FROM BreachCheckState WHERE entry_id = ?", (entry_id,)
        )

    def _execute(self, sql, parameters=()):
        try:
            with closing(self._connect()) as connection, connection:
                cursor = connection.execute(sql, parameters)
                return cursor.rowcount
        except sqlite3.Error:
            raise vaultStorageError() from None

    def _fetchone(self, sql, parameters=()):
        try:
            with self._connect() as connection:
                return connection.execute(sql, parameters).fetchone()
        except sqlite3.Error:
            raise vaultStorageError() from None

    def _fetchall(self, sql, parameters=()):
        try:
            with self._connect() as connection:
                return connection.execute(sql, parameters).fetchall()
        except sqlite3.Error:
            raise vaultStorageError() from None
