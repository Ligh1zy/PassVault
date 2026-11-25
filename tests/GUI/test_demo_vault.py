"""Behavior checks for the crypto-backed in-memory demo Vault."""
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import pytest

from gui.demo.contracts import EntryDraft
from gui.demo import DemoVault
from vault.errors import (
    authenticationFailedError,
    vaultCorruptedError,
    vaultLockedError,
)


@pytest.fixture
def demo(tmp_path):
    # Fast parameters keep this integration test focused on behavior. Normal
    # demo creation uses crypto.calibrateKDF().
    backend = DemoVault(
        tmp_path / "demo.sqlite3", kdf_parameters=(1, 8192, 1)
    )
    backend.create("fictional-password")
    return backend


def test_crud_rows_are_encrypted_and_survive_lock_unlock(demo):
    draft = EntryDraft(
        service="Example",
        username="student",
        password="never-store-this-plaintext",
        category="School",
        notes="fictional note",
    )
    entry_id = demo.add_entry(draft)
    row = demo._repository.load_entry(entry_id)

    assert b"never-store-this-plaintext" not in row.ciphertext
    assert demo.get_entry(entry_id).password == draft.password

    demo.lock()
    with pytest.raises(vaultLockedError):
        demo.get_entry(entry_id)

    demo.unlock("fictional-password")
    assert demo.get_entry(entry_id).service == "Example"

    changed = EntryDraft(
        service="Changed",
        username="student",
        password="replacement-password",
    )
    demo.update_entry(entry_id, changed)
    assert demo.get_entry(entry_id).service == "Changed"
    demo.delete_entry(entry_id)
    assert demo.list_summaries() == []


def test_wrong_password_does_not_unlock(demo):
    demo.lock()
    with pytest.raises(authenticationFailedError):
        demo.unlock("incorrect-password")
    with pytest.raises(vaultLockedError):
        demo.list_summaries()


def test_database_persists_across_backend_instances(demo):
    entry_id = demo.add_entry(
        EntryDraft(service="Persistent", password="fictional-password")
    )
    database_path = demo._repository.db_path
    demo.lock()

    reopened = DemoVault(database_path, kdf_parameters=(1, 8192, 1))
    assert reopened.exists
    reopened.unlock("fictional-password")
    assert reopened.get_entry(entry_id).service == "Persistent"


def test_database_file_contains_no_plaintext_credentials(demo):
    demo.add_entry(EntryDraft(
        service="Secret Service Label",
        username="private-user-name",
        password="never-store-this-plaintext",
        notes="private fictional note",
    ))
    database_bytes = demo._repository.db_path.read_bytes()
    for secret in (
        b"Secret Service Label",
        b"private-user-name",
        b"never-store-this-plaintext",
        b"private fictional note",
    ):
        assert secret not in database_bytes


def test_tampered_ciphertext_blocks_unlock(demo):
    entry_id = demo.add_entry(
        EntryDraft(service="Example", password="fictional-password")
    )
    row = demo._repository.load_entry(entry_id)
    tampered = type(row)(
        row.id,
        row.nonce,
        row.ciphertext[:-1] + bytes([row.ciphertext[-1] ^ 1]),
        row.created_at,
        row.modified_at,
    )
    demo._repository.update_entry(tampered)
    demo.lock()

    with pytest.raises(vaultCorruptedError):
        demo.unlock("fictional-password")
    with pytest.raises(vaultLockedError):
        demo.list_summaries()
