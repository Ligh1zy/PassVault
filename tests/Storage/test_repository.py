"""Production SQLite storage checks using disposable database files."""
from dataclasses import replace

import pytest

from storage.repository import SQLiteRepository
from vault.errors import vaultStorageError
from vault.models import entryRow, breachStateRow, metadataRow


@pytest.fixture
def repository(tmp_path):
    return SQLiteRepository(tmp_path / 'nested' / 'vault.sqlite3')


def row(entry_id='entry-1'):
    return entryRow(entry_id, b'n' * 12, b'encrypted-payload', '2026-11-16', '2026-11-16')


def test_metadata_survives_reopen_and_rejects_second_singleton(repository):
    assert repository.load_metadata() is None
    metadata = metadataRow(1, b's' * 16, 1, 19456, 1, b'n' * 12, b'verifier', '2026-11-16')
    repository.save_metadata(metadata)
    assert SQLiteRepository(repository.db_path).load_metadata() == metadata
    with pytest.raises(vaultStorageError):
        repository.save_metadata(metadata)
    assert repository.load_metadata() == metadata


def test_crud_parameter_binding_and_persistence(repository):
    original = row("id'); DROP TABLE Entry; --")
    other = row('other')
    repository.insert_entry(original)
    repository.insert_entry(other)
    assert repository.load_entry(original.id) == original
    assert repository.load_entry("' OR 1=1 --") is None
    changed = replace(original, nonce=b'x' * 12, ciphertext=b'new-ciphertext', modified_at='2026-11-17')
    repository.update_entry(changed)
    reopened = SQLiteRepository(repository.db_path)
    assert reopened.load_entry(original.id) == changed
    assert reopened.load_entry(other.id) == other
    reopened.delete_entry(original.id)
    assert repository.load_entry(original.id) is None
    assert repository.load_all_entries() == [other]


@pytest.mark.parametrize('operation', ['update', 'delete', 'duplicate'])
def test_invalid_mutations_preserve_existing_rows(repository, operation):
    existing = row()
    repository.insert_entry(existing)
    with pytest.raises(vaultStorageError):
        if operation == 'update':
            repository.update_entry(row('missing'))
        elif operation == 'delete':
            repository.delete_entry('missing')
        else:
            repository.insert_entry(existing)
    assert repository.load_all_entries() == [existing]


def test_breach_state_upsert_delete_and_foreign_key_cascade(repository):
    repository.insert_entry(row())
    state = breachStateRow('entry-1', b'n' * 12, b'encrypted-state', '2026-11-16')
    repository.save_breach_state(state)
    updated = replace(state, ciphertext=b'updated-state')
    repository.save_breach_state(updated)
    assert repository.load_breach_states() == [updated]
    repository.delete_breach_state('entry-1')
    assert repository.load_breach_states() == []
    repository.save_breach_state(state)
    # A separate connection must also enable foreign keys for deletion.
    SQLiteRepository(repository.db_path).delete_entry('entry-1')
    assert repository.load_breach_states() == []
    with pytest.raises(vaultStorageError):
        repository.save_breach_state(state)


@pytest.mark.parametrize('operation', ['single_read', 'list_read', 'write'])
def test_database_failures_are_translated_without_private_details(repository, monkeypatch, operation):
    import sqlite3

    def unavailable(*args):
        raise sqlite3.OperationalError('private database details')

    monkeypatch.setattr(repository, '_connect', unavailable)
    with pytest.raises(vaultStorageError) as error:
        if operation == 'single_read':
            repository.load_entry('entry-1')
        elif operation == 'list_read':
            repository.load_all_entries()
        else:
            repository.insert_entry(row())
    assert 'private' not in str(error.value)
