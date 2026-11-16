import dataclasses
import threading
import time
import pytest
from fakes import fakeRepository
from datetime import timedelta, timezone
from vault import (authenticationFailedError, crypto, entryDraft, entryNotFoundError, invalidEntryError, vault,
     vaultAlreadyExistsError, vaultCorruptedError, vaultLockedError, vaultNotFoundError, vaultState, vaultStateError,
     vaultStorageError, weakMasterPasswordError,
)

# Fake master password used only by these tests. Never used by the app.
@pytest.fixture
def masterPassword() -> str:
    return "Pa$$Vault-Test#2026-contraseña"

# A fresh, empty in-memory repository for each test
@pytest.fixture
def repository() -> fakeRepository:
    return fakeRepository()

@pytest.fixture(autouse = True)
def fastKeyDerivation(monkeypatch: pytest.MonkeyPatch) -> None:
    cheapestSettings = crypto.kdfParameters(time_cost = 1, memory_cost_kib = 19456, parallelism = 1)
    monkeypatch.setattr(crypto, "calibrateKDF", lambda: cheapestSettings)

# A vault that was just created, so it is UNLOCKED and empty
@pytest.fixture
def openVault(repository: fakeRepository, masterPassword: str) -> vault:
    createdVault = vault(repository)
    createdVault.create(masterPassword)
    return createdVault

# A vault that exists but is locked, like when the application starts
@pytest.fixture
def sealedVault(openVault: vault) -> vault:
    openVault.lock()
    return openVault

# An entry the way the GUI would send it
@pytest.fixture
def sampleDraft() -> entryDraft:
    return entryDraft(service = "GitLab", username = "jomuel", password = "S3cret-GitLab!pw",
                      category = "Work", notes = "recovery codes are in the drawer")


# Function to stop a key derivation halfway, so a test can act while the vault is UNLOCKING.
def pauseKeyDerivation(monkeypatch: pytest.MonkeyPatch):
    derivationStarted = threading.Event()
    allowFinish = threading.Event()
    derivedKeys: list[bytearray] = []
    realDeriveKey = crypto.deriveKey

    def pausedDeriveKey(masterPassword, salt, settings):
        key = realDeriveKey(masterPassword, salt, settings)
        derivedKeys.append(key)
        derivationStarted.set()
        allowFinish.wait(timeout = 10)
        return key
    monkeypatch.setattr(crypto, "deriveKey", pausedDeriveKey)
    return derivationStarted, allowFinish, derivedKeys


# Function to run unlock() on a second thread, like the GUI's worker thread does.
def unlockInBackground(targetVault: vault, masterPassword: str):
    outcome: list[str] = []

    def runUnlock() -> None:
        try:
            targetVault.unlock(masterPassword)
            outcome.append("unlocked")
        except Exception as error:
            outcome.append(type(error).__name__)
    worker = threading.Thread(target = runUnlock)
    worker.start()
    return worker, outcome


# Lifecycle tests - exists, create, unlock, lock
def test_newVaultIsSealedAndDoesNotExist(repository: fakeRepository):
    newVault = vault(repository)
    assert newVault.state is vaultState.SEALED
    assert newVault.exists() is False

def test_vaultExistsAfterCreate(openVault: vault):
    assert openVault.exists() is True

def test_createLeavesVaultUnlockedAndEmpty(openVault: vault):
    assert openVault.state is vaultState.UNLOCKED
    assert openVault.listSummaries() == []

def test_createStoresMetadataWithoutThePassword(openVault: vault, repository: fakeRepository,
                                                masterPassword: str):
    metadata = repository.metadata
    assert metadata is not None
    assert metadata.format_version == 1
    assert len(metadata.kdf_salt) == 16
    assert len(metadata.verifier_nonce) == 12
    assert masterPassword.encode() not in metadata.verifier_ciphertext
    assert masterPassword.encode() not in metadata.kdf_salt

def test_createRejectsShortMasterPassword(repository: fakeRepository):
    newVault = vault(repository)
    with pytest.raises(weakMasterPasswordError) as raised:
        newVault.create("elevenChars")
    assert raised.value.minimum_length == 12
    assert "12" in str(raised.value)
    assert newVault.state is vaultState.SEALED
    assert repository.metadata is None

def test_createAcceptsTwelveCharacterMasterPassword(repository: fakeRepository):
    newVault = vault(repository)
    newVault.create("twelve-chars")
    assert newVault.state is vaultState.UNLOCKED

def test_createFailsWhenVaultAlreadyExists(sealedVault: vault, masterPassword: str):
    with pytest.raises(vaultAlreadyExistsError):
        sealedVault.create(masterPassword)
    assert sealedVault.state is vaultState.SEALED

def test_createFailsWhileVaultIsOpen(openVault: vault, masterPassword: str):
    with pytest.raises(vaultStateError):
        openVault.create(masterPassword)
    assert openVault.state is vaultState.UNLOCKED

def test_unlockWithCorrectPasswordOpensTheVault(sealedVault: vault, masterPassword: str):
    sealedVault.unlock(masterPassword)
    assert sealedVault.state is vaultState.UNLOCKED

def test_unlockFailsWhileVaultIsOpen(openVault: vault, masterPassword: str):
    with pytest.raises(vaultStateError):
        openVault.unlock(masterPassword)
    assert openVault.state is vaultState.UNLOCKED

def test_unlockFailsWhenNoVaultExists(repository: fakeRepository, masterPassword: str):
    newVault = vault(repository)
    with pytest.raises(vaultNotFoundError):
        newVault.unlock(masterPassword)
    assert newVault.state is vaultState.SEALED

def test_unlockWithWrongPasswordFails(sealedVault: vault):
    with pytest.raises(authenticationFailedError):
        sealedVault.unlock("not-the-right-password")
    assert sealedVault.state is vaultState.SEALED

def test_unlockAfterWrongPasswordStillWorks(sealedVault: vault, masterPassword: str):
    with pytest.raises(authenticationFailedError):
        sealedVault.unlock("not-the-right-password")
    sealedVault.unlock(masterPassword)
    assert sealedVault.state is vaultState.UNLOCKED

@pytest.mark.parametrize("tamperedFields", [
    {"format_version": 2},                      # a format this version does not know
    {"kdf_salt": b"x" * 15},                    # salt too short
    {"kdf_salt": "s" * 16},                     # text where bytes belong
    {"verifier_nonce": b"n" * 11},              # nonce too short
    {"verifier_nonce": "n" * 12},               # text where bytes belong
    {"verifier_ciphertext": "not bytes"},
    {"kdf_time_cost": 0},                       # below the allowed range
    {"kdf_time_cost": 11},                      # above the allowed range
    {"kdf_time_cost": True},                    # True is not a whole number
    {"kdf_memory_cost": 1024},                  # too little memory
    {"kdf_memory_cost": 10**9},                 # would ask Argon2id for about 1000 GiB
    {"kdf_parallelism": 9},
])

def test_unlockRejectsInvalidMetadata(sealedVault: vault, repository: fakeRepository,
                                      masterPassword: str, tamperedFields: dict):
    repository.metadata = dataclasses.replace(repository.metadata, **tamperedFields)
    with pytest.raises(vaultCorruptedError):
        sealedVault.unlock(masterPassword)
    assert sealedVault.state is vaultState.SEALED

# The metadata is checked first, so a tampered file can never make Argon2id use huge amounts of memory
def test_invalidMetadataIsRejectedBeforeAnyKeyDerivation(sealedVault: vault, repository: fakeRepository,
                                                         masterPassword: str,
                                                         monkeypatch: pytest.MonkeyPatch):
    def failIfCalled(*arguments):
        raise AssertionError("deriveKey must not run on invalid metadata")
    monkeypatch.setattr(crypto, "deriveKey", failIfCalled)
    repository.metadata = dataclasses.replace(repository.metadata, kdf_memory_cost = 10**9)
    with pytest.raises(vaultCorruptedError):
        sealedVault.unlock(masterPassword)

# Changing a setting to another allowed value changes the derived key, so the verifier no longer opens
def test_unlockFailsWhenKdfSettingsWereEdited(sealedVault: vault, repository: fakeRepository,
                                              masterPassword: str):
    repository.metadata = dataclasses.replace(repository.metadata, kdf_time_cost = 2)
    with pytest.raises(authenticationFailedError):
        sealedVault.unlock(masterPassword)
    assert sealedVault.state is vaultState.SEALED

def test_unlockFailsWhenVerifierWasModified(sealedVault: vault, repository: fakeRepository,
                                            masterPassword: str):
    original = repository.metadata.verifier_ciphertext
    flipped = bytes([original[0] ^ 1]) + original[1:]
    repository.metadata = dataclasses.replace(repository.metadata, verifier_ciphertext = flipped)
    with pytest.raises(authenticationFailedError):
        sealedVault.unlock(masterPassword)

def test_unlockRejectsModifiedEntryCiphertext(openVault: vault, repository: fakeRepository,
                                              masterPassword: str, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.lock()
    row = repository.entry_rows[saved.id]
    flipped = bytes([row.ciphertext[0] ^ 1]) + row.ciphertext[1:]
    repository.entry_rows[saved.id] = dataclasses.replace(row, ciphertext = flipped)
    with pytest.raises(vaultCorruptedError):
        openVault.unlock(masterPassword)
    assert openVault.state is vaultState.SEALED

@pytest.mark.parametrize("tamperedColumn", ["created_at", "modified_at"])
def test_unlockRejectsModifiedEntryTimestamp(openVault: vault, repository: fakeRepository,
                                             masterPassword: str, sampleDraft: entryDraft,
                                             tamperedColumn: str):
    saved = openVault.addEntry(sampleDraft)
    openVault.lock()
    row = repository.entry_rows[saved.id]
    changes = {tamperedColumn: "2001-01-01T00:00:00+00:00"}
    repository.entry_rows[saved.id] = dataclasses.replace(row, **changes)
    with pytest.raises(vaultCorruptedError):
        openVault.unlock(masterPassword)

# The ciphertext is tied to its own id, so copying it onto another row is detected
def test_unlockRejectsEntryCopiedUnderAnotherId(openVault: vault, repository: fakeRepository,
                                                masterPassword: str, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.lock()
    row = repository.entry_rows[saved.id]
    repository.entry_rows["another-id"] = dataclasses.replace(row, id = "another-id")
    with pytest.raises(vaultCorruptedError):
        openVault.unlock(masterPassword)

def test_unlockRejectsDuplicateEntryIdentifier(openVault: vault, repository: fakeRepository,
                                               masterPassword: str, sampleDraft: entryDraft,
                                               monkeypatch: pytest.MonkeyPatch):
    saved = openVault.addEntry(sampleDraft)
    openVault.lock()
    row = repository.entry_rows[saved.id]
    monkeypatch.setattr(repository, "load_all_entries", lambda: [row, row])
    with pytest.raises(vaultCorruptedError):
        openVault.unlock(masterPassword)

def test_unlockRejectsTextWhereEntryBytesBelong(openVault: vault, repository: fakeRepository,
                                                masterPassword: str, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.lock()
    row = repository.entry_rows[saved.id]
    repository.entry_rows[saved.id] = dataclasses.replace(row, nonce = "n" * 12)
    with pytest.raises(vaultCorruptedError):
        openVault.unlock(masterPassword)

def test_unlockRejectsNumberWhereEntryTextBelongs(openVault: vault, repository: fakeRepository,
                                                  masterPassword: str, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.lock()
    row = repository.entry_rows[saved.id]
    repository.entry_rows[saved.id] = dataclasses.replace(row, created_at = 20261112)
    with pytest.raises(vaultCorruptedError):
        openVault.unlock(masterPassword)

def test_unlockReportsDatabaseFailure(sealedVault: vault, repository: fakeRepository,
                                      masterPassword: str):
    repository.failOn("load_metadata")
    with pytest.raises(vaultStorageError):
        sealedVault.unlock(masterPassword)
    assert sealedVault.state is vaultState.SEALED

def test_existsReportsDatabaseFailure(sealedVault: vault, repository: fakeRepository):
    repository.failOn("load_metadata")
    with pytest.raises(vaultStorageError):
        sealedVault.exists()

def test_createReportsDatabaseFailure(repository: fakeRepository, masterPassword: str):
    newVault = vault(repository)
    repository.failOn("save_metadata")
    with pytest.raises(vaultStorageError):
        newVault.create(masterPassword)
    assert newVault.state is vaultState.SEALED

# An error nobody planned for is passed on unchanged, and the vault still ends up sealed
def test_unexpectedErrorLeavesVaultSealed(sealedVault: vault, masterPassword: str,
                                          monkeypatch: pytest.MonkeyPatch):
    def outOfMemory(*arguments):
        raise MemoryError()

    monkeypatch.setattr(crypto, "deriveKey", outOfMemory)
    with pytest.raises(MemoryError):
        sealedVault.unlock(masterPassword)
    assert sealedVault.state is vaultState.SEALED

def test_lockSealsTheVaultAndWipesTheKey(openVault: vault, sampleDraft: entryDraft):
    openVault.addEntry(sampleDraft)
    keyBuffer = openVault.key
    assert any(keyBuffer)                       # a real key is in memory while unlocked
    openVault.lock()
    assert openVault.state is vaultState.SEALED
    assert not any(keyBuffer)                   # the same buffer is now all zeros
    assert openVault.key is None
    with pytest.raises(vaultLockedError):
        openVault.listSummaries()

def test_lockOnASealedVaultIsHarmless(sealedVault: vault):
    sealedVault.lock()
    sealedVault.lock()
    assert sealedVault.state is vaultState.SEALED

def test_lockDuringUnlockLeavesVaultSealed(sealedVault: vault, masterPassword: str,
                                           monkeypatch: pytest.MonkeyPatch):
    derivationStarted, allowFinish, derivedKeys = pauseKeyDerivation(monkeypatch)
    worker, outcome = unlockInBackground(sealedVault, masterPassword)

    assert derivationStarted.wait(timeout = 10)
    assert sealedVault.state is vaultState.UNLOCKING
    sealedVault.lock()                          # the user locks while the key is still being derived
    allowFinish.set()
    worker.join(timeout = 10)

    assert outcome == ["vaultLockedError"]
    assert sealedVault.state is vaultState.SEALED
    assert sealedVault.key is None
    assert not any(derivedKeys[0])              # the key that was derived got wiped

def test_secondUnlockWhileUnlockingIsRejected(sealedVault: vault, masterPassword: str,
                                              monkeypatch: pytest.MonkeyPatch):
    derivationStarted, allowFinish, derivedKeys = pauseKeyDerivation(monkeypatch)
    worker, outcome = unlockInBackground(sealedVault, masterPassword)

    assert derivationStarted.wait(timeout = 10)
    with pytest.raises(vaultStateError):
        sealedVault.unlock(masterPassword)
    allowFinish.set()
    worker.join(timeout = 10)

    assert outcome == ["unlocked"]              # the first unlock was not disturbed
    assert sealedVault.state is vaultState.UNLOCKED

# Entries tests - add, read, update, delete
def test_addEntryReturnsTheSavedEntry(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    assert saved.id
    assert saved.service == "GitLab"
    assert saved.username == "jomuel"
    assert saved.password == "S3cret-GitLab!pw"
    assert saved.category == "Work"
    assert saved.notes == "recovery codes are in the drawer"
    assert saved.created_at == saved.modified_at
    assert saved.created_at.tzinfo == timezone.utc

def test_addEntryGivesEachEntryItsOwnId(openVault: vault, sampleDraft: entryDraft):
    first = openVault.addEntry(sampleDraft)
    second = openVault.addEntry(sampleDraft)
    assert first.id != second.id
    assert len(openVault.entries()) == 2

def test_addEntryStoresOnlyEncryptedData(openVault: vault, repository: fakeRepository,
                                         sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    row = repository.entry_rows[saved.id]
    for secretText in ("GitLab", "jomuel", "S3cret-GitLab!pw", "Work", "recovery codes"):
        assert secretText.encode() not in row.ciphertext
    assert len(row.nonce) == 12

def test_addEntryUsesAFreshNonceForEveryEntry(openVault: vault, repository: fakeRepository,
                                              sampleDraft: entryDraft):
    first = openVault.addEntry(sampleDraft)
    second = openVault.addEntry(sampleDraft)
    assert repository.entry_rows[first.id].nonce != repository.entry_rows[second.id].nonce
    assert repository.entry_rows[first.id].ciphertext != repository.entry_rows[second.id].ciphertext

@pytest.mark.parametrize("badDraft, expectedField", [
    (entryDraft(service = "", password = "pw"), "service"),
    (entryDraft(service = "   ", password = "pw"), "service"),
    (entryDraft(service = "GitLab", password = ""), "password"),
    (entryDraft(service = "GitLab", password = "pw", notes = 5), "notes"),
    (entryDraft(service = None, password = "pw"), "service"),
])

def test_addEntryRejectsInvalidDraft(openVault: vault, repository: fakeRepository,
                                     badDraft: entryDraft, expectedField: str):
    with pytest.raises(invalidEntryError) as raised:
        openVault.addEntry(badDraft)
    assert raised.value.field == expectedField
    assert openVault.entries() == []
    assert repository.entry_rows == {}

def test_addEntryRejectsSomethingThatIsNotADraft(openVault: vault):
    with pytest.raises(TypeError):
        openVault.addEntry({"service": "GitLab", "password": "pw"})

def test_getEntryReturnsTheFullEntry(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    assert openVault.getEntry(saved.id) == saved

def test_getEntryFailsForUnknownId(openVault: vault):
    with pytest.raises(entryNotFoundError):
        openVault.getEntry("no-such-id")

def test_listSummariesNeverContainsPasswordsOrNotes(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    summary = openVault.listSummaries()[0]
    assert (summary.id, summary.service, summary.username, summary.category) == \
           (saved.id, "GitLab", "jomuel", "Work")
    assert summary.modified_at == saved.modified_at
    assert not hasattr(summary, "password")
    assert not hasattr(summary, "notes")

def test_entriesAreSortedByServiceIgnoringCase(openVault: vault):
    for serviceName in ("gitlab", "Banco Popular", "amazon", "Zoom"):
        openVault.addEntry(entryDraft(service = serviceName, password = "pw"))
    expectedOrder = ["amazon", "Banco Popular", "gitlab", "Zoom"]
    assert [item.service for item in openVault.listSummaries()] == expectedOrder
    assert [item.service for item in openVault.entries()] == expectedOrder

def test_entriesCannotBeModifiedByTheCaller(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    with pytest.raises(dataclasses.FrozenInstanceError):
        saved.password = "changed-from-outside"
    openVault.entries().clear()                 # changing the returned list does not touch the vault
    assert len(openVault.entries()) == 1

def test_printingAnEntryHidesPasswordAndNotes(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    for printed in (repr(saved), repr(sampleDraft)):
        assert "S3cret-GitLab!pw" not in printed
        assert "recovery codes" not in printed

def test_entriesSurviveLockAndUnlock(openVault: vault, masterPassword: str, sampleDraft: entryDraft):
    openVault.addEntry(sampleDraft)
    openVault.addEntry(entryDraft(service = "Café Ñandú", password = "contraseña-ñ", notes = "línea 1\nlínea 2"))
    before = openVault.entries()
    openVault.lock()
    openVault.unlock(masterPassword)

    assert openVault.entries() == before

def test_updateEntryKeepsIdAndCreationTime(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    updated = openVault.updateEntry(saved.id, entryDraft(service = "GitLab EE", username = "jomuel",
                                                         password = "a-new-password"))
    assert updated.id == saved.id
    assert updated.created_at == saved.created_at
    assert updated.modified_at >= saved.modified_at
    assert updated.service == "GitLab EE"
    assert updated.password == "a-new-password"
    assert updated.category == ""
    assert openVault.getEntry(saved.id) == updated

def test_updateEntryIsStillThereAfterRelock(openVault: vault, masterPassword: str,
                                            sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    updated = openVault.updateEntry(saved.id, entryDraft(service = "GitLab", password = "a-new-password"))
    openVault.lock()
    openVault.unlock(masterPassword)
    assert openVault.getEntry(saved.id) == updated

def test_updateEntryFailsForUnknownId(openVault: vault, sampleDraft: entryDraft):
    with pytest.raises(entryNotFoundError):
        openVault.updateEntry("no-such-id", sampleDraft)

def test_updateEntryRejectsInvalidDraft(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    with pytest.raises(invalidEntryError) as raised:
        openVault.updateEntry(saved.id, entryDraft(service = "GitLab", password = "  "))
    assert raised.value.field == "password"
    assert openVault.getEntry(saved.id) == saved

def test_deleteEntryRemovesItEverywhere(openVault: vault, repository: fakeRepository,
                                        sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.deleteEntry(saved.id)
    assert openVault.listSummaries() == []
    assert saved.id not in repository.entry_rows
    with pytest.raises(entryNotFoundError):
        openVault.getEntry(saved.id)

def test_deleteEntryFailsForUnknownId(openVault: vault):
    with pytest.raises(entryNotFoundError):
        openVault.deleteEntry("no-such-id")

# Database failure tests
@pytest.mark.parametrize("failingMethod", ["insert_entry", "update_entry", "delete_entry",
                                           "delete_breach_state"])
def test_databaseFailureLeavesEntriesUnchanged(openVault: vault, repository: fakeRepository,
                                               sampleDraft: entryDraft, failingMethod: str):
    saved = openVault.addEntry(sampleDraft)
    before = openVault.entries()
    repository.failOn(failingMethod)
    changedPassword = entryDraft(service = "GitLab", password = "a-new-password")
    attempts = {
        "insert_entry": lambda: openVault.addEntry(sampleDraft),
        "update_entry": lambda: openVault.updateEntry(saved.id, changedPassword),
        "delete_entry": lambda: openVault.deleteEntry(saved.id),
        "delete_breach_state": lambda: openVault.deleteEntry(saved.id),
    }
    with pytest.raises(vaultStorageError):
        attempts[failingMethod]()

    assert openVault.entries() == before
    assert openVault.state is vaultState.UNLOCKED

@pytest.mark.parametrize("operationName", ["listSummaries", "entries", "getEntry", "addEntry",
                                           "updateEntry", "deleteEntry", "saveBreachState",
                                           "loadBreachStates"])
def test_dataOperationsFailWhileLocked(sealedVault: vault, sampleDraft: entryDraft, operationName: str):
    operations = {
        "listSummaries": lambda: sealedVault.listSummaries(),
        "entries": lambda: sealedVault.entries(),
        "getEntry": lambda: sealedVault.getEntry("any-id"),
        "addEntry": lambda: sealedVault.addEntry(sampleDraft),
        "updateEntry": lambda: sealedVault.updateEntry("any-id", sampleDraft),
        "deleteEntry": lambda: sealedVault.deleteEntry("any-id"),
        "saveBreachState": lambda: sealedVault.saveBreachState("any-id", {"status": "CLEAN"}),
        "loadBreachStates": lambda: sealedVault.loadBreachStates(),
    }
    with pytest.raises(vaultLockedError):
        operations[operationName]()

# Breach state tests
def test_breachStateRoundTrip(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    result = {"status": "BREACHED", "count": 1532, "audit_status": "OK",
              "last_checked_at": "2026-11-12T04:00:00+00:00"}
    openVault.saveBreachState(saved.id, result)
    assert openVault.loadBreachStates() == {saved.id: result}

def test_loadBreachStatesIsEmptyWhenNothingWasSaved(openVault: vault, sampleDraft: entryDraft):
    openVault.addEntry(sampleDraft)
    assert openVault.loadBreachStates() == {}

def test_loadBreachStatesReturnsCopies(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN", "count": 0})
    openVault.loadBreachStates()[saved.id]["count"] = 999
    assert openVault.loadBreachStates()[saved.id]["count"] == 0

def test_savingAgainReplacesTheOldResult(openVault: vault, repository: fakeRepository,
                                         sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "UNKNOWN"})
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    assert openVault.loadBreachStates() == {saved.id: {"status": "CLEAN"}}
    assert len(repository.breach_rows) == 1

def test_breachStateIsStoredEncrypted(openVault: vault, repository: fakeRepository,
                                      sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "BREACHED", "count": 1532})
    row = repository.breach_rows[saved.id]
    assert b"BREACHED" not in row.ciphertext
    assert b"1532" not in row.ciphertext

def test_breachStateSurvivesLockAndUnlock(openVault: vault, masterPassword: str,
                                          sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN", "count": 0})
    openVault.lock()
    openVault.unlock(masterPassword)
    assert openVault.loadBreachStates() == {saved.id: {"status": "CLEAN", "count": 0}}

def test_saveBreachStateFailsForUnknownEntry(openVault: vault):
    with pytest.raises(entryNotFoundError):
        openVault.saveBreachState("no-such-id", {"status": "CLEAN"})

@pytest.mark.parametrize("notPlainJson", [
    {"checked": threading.Event()},     # an object the vault cannot store as JSON
    {"count": float("nan")},
    {1: "number as key"},
    ["a", "list"],
    "just text",
])
def test_saveBreachStateRejectsNonJsonResults(openVault: vault, repository: fakeRepository,
                                              sampleDraft: entryDraft, notPlainJson):
    saved = openVault.addEntry(sampleDraft)
    with pytest.raises(TypeError):
        openVault.saveBreachState(saved.id, notPlainJson)
    assert repository.breach_rows == {}

# A result belongs to one password: changing the password removes it
def test_passwordChangeDeletesTheBreachState(openVault: vault, sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "BREACHED"})
    openVault.updateEntry(saved.id, entryDraft(service = "GitLab", password = "a-new-password"))
    assert openVault.loadBreachStates() == {}

# The result is removed before the entry is rewritten, so a failed update can never keep a stale result
def test_breachStateIsDeletedBeforeTheEntryIsUpdated(openVault: vault, repository: fakeRepository,
                                                     sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "BREACHED"})
    repository.calls.clear()
    openVault.updateEntry(saved.id, entryDraft(service = "GitLab", password = "a-new-password"))
    assert repository.calls == ["delete_breach_state", "update_entry"]

def test_editWithoutPasswordChangeKeepsTheBreachState(openVault: vault, repository: fakeRepository,
                                                      sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    repository.calls.clear()
    sameSecret = dataclasses.replace(sampleDraft, service = "GitLab (renamed)", notes = "")
    openVault.updateEntry(saved.id, sameSecret)
    assert openVault.loadBreachStates() == {saved.id: {"status": "CLEAN"}}
    assert "delete_breach_state" not in repository.calls
    
def test_deleteEntryAlsoDeletesItsBreachState(openVault: vault, repository: fakeRepository,
                                              sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "BREACHED"})
    repository.calls.clear()
    openVault.deleteEntry(saved.id)
    assert repository.breach_rows == {}
    assert repository.calls == ["delete_breach_state", "delete_entry"]

# The ciphertext is tied to its entry, so a "clean" result cannot be copied onto a breached entry
def test_breachStateCannotBeMovedToAnotherEntry(openVault: vault, repository: fakeRepository,
                                                sampleDraft: entryDraft):
    cleanEntry = openVault.addEntry(sampleDraft)
    breachedEntry = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(cleanEntry.id, {"status": "CLEAN"})
    cleanRow = repository.breach_rows[cleanEntry.id]
    repository.breach_rows[breachedEntry.id] = dataclasses.replace(cleanRow, entry_id = breachedEntry.id)
    with pytest.raises(vaultCorruptedError):
        openVault.loadBreachStates()

def test_modifiedBreachStateIsRejected(openVault: vault, repository: fakeRepository,
                                       sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "BREACHED"})
    row = repository.breach_rows[saved.id]
    flipped = bytes([row.ciphertext[0] ^ 1]) + row.ciphertext[1:]
    repository.breach_rows[saved.id] = dataclasses.replace(row, ciphertext = flipped)
    with pytest.raises(vaultCorruptedError):
        openVault.loadBreachStates()

def test_modifiedBreachTimestampIsRejected(openVault: vault, repository: fakeRepository,
                                           sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    row = repository.breach_rows[saved.id]
    repository.breach_rows[saved.id] = dataclasses.replace(row, last_updated_at = "2030-01-01T00:00:00+00:00")
    with pytest.raises(vaultCorruptedError):
        openVault.loadBreachStates()

@pytest.mark.parametrize("tamperedFields", [
    {"nonce": "n" * 12},                # text where bytes belong
    {"ciphertext": "not bytes"},
    {"last_updated_at": 20261112},      # a number where text belongs
])
def test_breachStateWithWrongColumnTypesIsRejected(openVault: vault, repository: fakeRepository,
                                                   sampleDraft: entryDraft, tamperedFields: dict):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    row = repository.breach_rows[saved.id]
    repository.breach_rows[saved.id] = dataclasses.replace(row, **tamperedFields)
    with pytest.raises(vaultCorruptedError):
        openVault.loadBreachStates()

def test_twoBreachStatesForOneEntryAreRejected(openVault: vault, repository: fakeRepository,
                                               sampleDraft: entryDraft,
                                               monkeypatch: pytest.MonkeyPatch):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    row = repository.breach_rows[saved.id]
    monkeypatch.setattr(repository, "load_breach_states", lambda: [row, row])
    with pytest.raises(vaultCorruptedError):
        openVault.loadBreachStates()

# A result whose entry no longer exists is skipped instead of being returned
def test_breachStateOfAMissingEntryIsIgnored(openVault: vault, repository: fakeRepository,
                                             masterPassword: str, sampleDraft: entryDraft):
    kept = openVault.addEntry(sampleDraft)
    removed = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(kept.id, {"status": "CLEAN"})
    openVault.saveBreachState(removed.id, {"status": "BREACHED"})
    openVault.lock()
    del repository.entry_rows[removed.id]       # the entry disappears but its result stays behind
    openVault.unlock(masterPassword)
    assert openVault.loadBreachStates() == {kept.id: {"status": "CLEAN"}}

def test_saveBreachStateReportsDatabaseFailure(openVault: vault, repository: fakeRepository,
                                               sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    repository.failOn("save_breach_state")
    with pytest.raises(vaultStorageError):
        openVault.saveBreachState(saved.id, {"status": "CLEAN"})

def test_loadBreachStatesReportsDatabaseFailure(openVault: vault, repository: fakeRepository,
                                                sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    repository.failOn("load_breach_states")
    with pytest.raises(vaultStorageError):
        openVault.loadBreachStates()

# Automatic lock tests

# Function to replace the clock the vault reads with one the test moves forward by hand.
def controlClock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    currentTime = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: currentTime[0])
    return currentTime

def test_defaultAutoLockIsFiveMinutes(repository: fakeRepository):
    assert vault(repository).auto_lock == timedelta(minutes = 5)

def test_vaultStaysOpenBeforeTheTimeout(repository: fakeRepository, masterPassword: str,
                                        monkeypatch: pytest.MonkeyPatch):
    currentTime = controlClock(monkeypatch)
    timedVault = vault(repository, auto_lock = timedelta(minutes = 5))
    timedVault.create(masterPassword)
    currentTime[0] += 299
    assert timedVault.lockIfIdle() is False
    assert timedVault.state is vaultState.UNLOCKED

def test_vaultLocksOnceTheTimeoutHasPassed(repository: fakeRepository, masterPassword: str,
                                           monkeypatch: pytest.MonkeyPatch):
    currentTime = controlClock(monkeypatch)
    timedVault = vault(repository, auto_lock = timedelta(minutes = 5))
    timedVault.create(masterPassword)
    keyBuffer = timedVault.key
    currentTime[0] += 300
    assert timedVault.lockIfIdle() is True
    assert timedVault.state is vaultState.SEALED
    assert not any(keyBuffer)
    with pytest.raises(vaultLockedError):
        timedVault.listSummaries()

def test_recordActivityRestartsTheTimer(repository: fakeRepository, masterPassword: str,
                                        monkeypatch: pytest.MonkeyPatch):
    currentTime = controlClock(monkeypatch)
    timedVault = vault(repository, auto_lock = timedelta(minutes = 5))
    timedVault.create(masterPassword)
    currentTime[0] += 299
    timedVault.recordActivity()                 # the user did something just before the timeout
    currentTime[0] += 299
    assert timedVault.lockIfIdle() is False
    currentTime[0] += 1
    assert timedVault.lockIfIdle() is True

def test_lockIfIdleDoesNothingOnASealedVault(sealedVault: vault):
    assert sealedVault.lockIfIdle() is False
    sealedVault.recordActivity()                # harmless while sealed
    assert sealedVault.state is vaultState.SEALED

def test_unlockingRestartsTheTimer(repository: fakeRepository, masterPassword: str,
                                   monkeypatch: pytest.MonkeyPatch):
    currentTime = controlClock(monkeypatch)
    timedVault = vault(repository, auto_lock = timedelta(minutes = 5))
    timedVault.create(masterPassword)
    timedVault.lock()
    currentTime[0] += 3600                      # an hour passes while the vault is locked
    timedVault.unlock(masterPassword)
    assert timedVault.lockIfIdle() is False

#  Thread safety tests
# The analysis thread keeps reading while the GUI thread locks and unlocks
def test_readingWhileLockingAndUnlockingIsSafe(openVault: vault, masterPassword: str,
                                               sampleDraft: entryDraft):
    saved = openVault.addEntry(sampleDraft)
    openVault.saveBreachState(saved.id, {"status": "CLEAN"})
    stopReading = threading.Event()
    unexpectedErrors: list[Exception] = []
    
    def keepReading() -> None:
        while not stopReading.is_set():
            try:
                assert len(openVault.entries()) == 1
                assert openVault.loadBreachStates() == {saved.id: {"status": "CLEAN"}}
            except vaultLockedError:
                pass
            except Exception as error:
                unexpectedErrors.append(error)
    reader = threading.Thread(target = keepReading)
    reader.start()
    for lockCycle in range(15):
        openVault.lock()
        openVault.unlock(masterPassword)
    stopReading.set()
    reader.join(timeout = 10)
    assert unexpectedErrors == []
    assert openVault.state is vaultState.UNLOCKED