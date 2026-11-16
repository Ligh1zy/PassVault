import sqlite3
from vault.models import breachStateRow, entryRow, metadataRow

# Provides the same nine methods the vault calls (see repositoryProtocol in vault.py)
class fakeRepository:
    def __init__(self) -> None:
        self.metadata: metadataRow | None = None
        self.entry_rows: dict[str, entryRow] = {}
        self.breach_rows: dict[str, breachStateRow] = {}
        self.failing_methods: set[str] = set()     # methods that should raise a database error
        self.calls: list[str] = []                 # every method called, in order

# Test helpers
# Make the named methods raise a database error, like a full disk or a locked file would
    def failOn(self, *methodNames: str) -> None:
        self.failing_methods.update(methodNames)

# Make every method work normally again
    def stopFailing(self) -> None:
        self.failing_methods.clear()

# Remember the call, and raise if this method was told to fail
    def recordCall(self, methodName: str) -> None:
        self.calls.append(methodName)
        if methodName in self.failing_methods:
            raise sqlite3.OperationalError("simulated database failure")

# Metadata (the single row that describes the vault)
    def load_metadata(self) -> metadataRow | None:
        self.recordCall("load_metadata")
        return self.metadata

    def save_metadata(self, row: metadataRow) -> None:
        self.recordCall("save_metadata")
        self.metadata = row

# Entries
    def load_all_entries(self) -> list[entryRow]:
        self.recordCall("load_all_entries")
        return list(self.entry_rows.values())

    def insert_entry(self, row: entryRow) -> None:
        self.recordCall("insert_entry")
        if row.id in self.entry_rows:
            raise sqlite3.IntegrityError("duplicate entry id")     # what a PRIMARY KEY would do
        self.entry_rows[row.id] = row

    def update_entry(self, row: entryRow) -> None:
        self.recordCall("update_entry")
        self.entry_rows[row.id] = row

    def delete_entry(self, entry_id: str) -> None:
        self.recordCall("delete_entry")
        self.entry_rows.pop(entry_id, None)
        self.breach_rows.pop(entry_id, None)       # what ON DELETE CASCADE would do

# Breach states
    def load_breach_states(self) -> list[breachStateRow]:
        self.recordCall("load_breach_states")
        return list(self.breach_rows.values())

    def save_breach_state(self, row: breachStateRow) -> None:
        self.recordCall("save_breach_state")
        self.breach_rows[row.entry_id] = row        # insert or replace

    def delete_breach_state(self, entry_id: str) -> None:
        self.recordCall("delete_breach_state")
        self.breach_rows.pop(entry_id, None)        # no error when there is nothing to delete