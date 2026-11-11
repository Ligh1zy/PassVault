import time
import unicodedata
import pytest
from vault import crypto
from vault.errors import vaultCorruptedError
from vault.models import entryDraft
from vault.payload import (
    decodeBreachState,
    decodePayload,
    encodeBreachState,
    encodePayload,
)

# Settings for tests only: 1 pass, 1 MiB, 1 lane. Never used by the app.
FAST = (1, 1024, 1)
PASSWORD = "Pa$$Vault-Test#2026-contraseña"

# Fixture that gives each test a fresh random salt
@pytest.fixture
def salt() -> bytes:
    return crypto.newSalt()

# Fixture that gives each test a key derived from PASSWORD and that salt
@pytest.fixture
def key(salt: bytes) -> bytearray:
    return crypto.deriveKey(PASSWORD, salt, *FAST)

# Salt tests
def test_newSaltHasCorrectLengthAndIsRandom():
    first, second = crypto.newSalt(), crypto.newSalt()
    assert len(first) == crypto.SALT_LENGTH == 16
    assert first != second
    
 # Key derivation tests
def test_deriveKeyReturns32ByteBytearray(key: bytearray):
    assert isinstance(key, bytearray)
    assert len(key) == crypto.KEY_LENGTH == 32

def test_deriveKeyIsDeterministic(salt: bytes, key: bytearray):
    assert crypto.deriveKey(PASSWORD, salt, *FAST) == key

def test_deriveKeyChangesWithPassword(salt: bytes, key: bytearray):
    assert crypto.deriveKey(PASSWORD + "!", salt, *FAST) != key

def test_deriveKeyChangesWithSalt(key: bytearray):
    assert crypto.deriveKey(PASSWORD, crypto.newSalt(), *FAST) != key

def test_deriveKeyChangesWithParameters(salt: bytes, key: bytearray):
    assert crypto.deriveKey(PASSWORD, salt, 2, 1024, 1) != key
    
def test_deriveKeyNormalizesUnicode(salt: bytes):
    composed = unicodedata.normalize("NFC", "contraseña segura")      # ñ as one character
    decomposed = unicodedata.normalize("NFD", "contraseña segura")    # n + combining tilde
    assert composed != decomposed
    assert crypto.deriveKey(composed, salt, *FAST) == crypto.deriveKey(decomposed, salt, *FAST)
    
# Calibration tests
def fakeTimer(monkeypatch: pytest.MonkeyPatch, secondsPerPass: float) -> list[tuple[int, int]]:
    calls: list[tuple[int, int]] = []

    def fakeTimeDerivation(timeCost: int, memoryCost: int, parallelism: int) -> float:
        calls.append((timeCost, memoryCost))
        return secondsPerPass * timeCost * (memoryCost / crypto.DEFAULT_MEMORY_COST)

    monkeypatch.setattr(crypto, "timeDerivation", fakeTimeDerivation)
    return calls

def test_calibrationKeepsDefaultsWhenAlreadyInRange(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=0.15)         # 3 passes = 0.45 s
    assert crypto.calibrateKDF() == (3, 65536, 4)    

def test_calibrationAddsPassesOnFastComputer(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=0.06)         # 3 passes = 0.18 s, too fast
    timeCost, memoryCost, _ = crypto.calibrateKDF()
    assert timeCost > crypto.DEFAULT_TIME_COST
    assert memoryCost == crypto.DEFAULT_MEMORY_COST

def test_calibrationAddsMemoryWhenPassesAreMaxedOut(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=0.01)         # even 10 passes = 0.1 s
    timeCost, memoryCost, _ = crypto.calibrateKDF()
    assert timeCost == crypto.TIME_COST_RANGE[1]
    assert memoryCost > crypto.DEFAULT_MEMORY_COST
    assert memoryCost <= crypto.MAX_CALIBRATED_MEMORY

def test_calibrationRemovesPassesOnSlowComputer(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=1.0)          # 3 passes = 3 s, too slow
    timeCost, _, _ = crypto.calibrateKDF()
    assert timeCost < crypto.DEFAULT_TIME_COST

def test_calibrationMeasuresAtMostFourTimes(monkeypatch: pytest.MonkeyPatch):
    calls = fakeTimer(monkeypatch, secondsPerPass=0.0001)   # absurdly fast machine
    crypto.calibrateKDF()
    assert len(calls) <= 4
    
def test_calibratedSettingsAreInsideValidationBounds():
    timeCost, memoryCost, parallelism = crypto.calibrateKDF()
    assert crypto.TIME_COST_RANGE[0] <= timeCost <= crypto.TIME_COST_RANGE[1]
    assert crypto.MEMORY_COST_RANGE[0] <= memoryCost <= crypto.MEMORY_COST_RANGE[1]
    assert crypto.PARALLELISM_RANGE[0] <= parallelism <= crypto.PARALLELISM_RANGE[1]

# AES-GCM tests
def test_encryptDecryptRoundTrip(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    assert crypto.decrypt(key, nonce, ciphertext, b"aad") == b"secret data"

def test_encryptUsesFreshNonceEveryTime(key: bytearray):
    first = crypto.encrypt(key, b"same", b"aad")
    second = crypto.encrypt(key, b"same", b"aad")
    assert len(first[0]) == crypto.NONCE_LENGTH == 12
    assert first[0] != second[0]
    assert first[1] != second[1]
    
def test_ciphertextDoesNotContainPlaintext(key: bytearray):
    _, ciphertext = crypto.encrypt(key, b"hunter2-password", b"aad")
    assert b"hunter2" not in ciphertext

def test_decryptRejectsModifiedCiphertext(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(key, nonce, tampered, b"aad")

def test_decryptRejectsModifiedAssociatedData(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(key, nonce, ciphertext, b"other")

def test_decryptRejectsWrongKey(salt: bytes, key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    wrongKey = crypto.deriveKey("wrong password", salt, *FAST)
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(wrongKey, nonce, ciphertext, b"aad")

def test_decryptRejectsWrongNonceLength(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(key, nonce[:8], ciphertext, b"aad")
        
# Verifier tests
def test_verifierAcceptsCorrectKey(salt: bytes, key: bytearray):
    header = crypto.encodeHeader(crypto.FORMAT_VERSION, salt, *FAST)
    nonce, ciphertext = crypto.makeVerifier(key, header)
    assert crypto.checkVerifier(key, nonce, ciphertext, header) is True

def test_verifierRejectsWrongPassword(salt: bytes, key: bytearray):
    header = crypto.encodeHeader(crypto.FORMAT_VERSION, salt, *FAST)
    nonce, ciphertext = crypto.makeVerifier(key, header)
    wrongKey = crypto.deriveKey("wrong password", salt, *FAST)
    assert crypto.checkVerifier(wrongKey, nonce, ciphertext, header) is False

def test_verifierRejectsChangedKdfSettings(salt: bytes, key: bytearray):
    header = crypto.encodeHeader(crypto.FORMAT_VERSION, salt, *FAST)
    nonce, ciphertext = crypto.makeVerifier(key, header)
    weakerHeader = crypto.encodeHeader(crypto.FORMAT_VERSION, salt, 1, 1024, 2)
    assert crypto.checkVerifier(key, nonce, ciphertext, weakerHeader) is False
    
# Associated Data tests
def test_entryAadDependsOnEveryField():
    base = crypto.encodeEntryAad("id-1", "2026-01-01", "2026-01-02")
    assert crypto.encodeEntryAad("id-2", "2026-01-01", "2026-01-02") != base
    assert crypto.encodeEntryAad("id-1", "2026-01-09", "2026-01-02") != base
    assert crypto.encodeEntryAad("id-1", "2026-01-01", "2026-01-09") != base
    
def test_aadFieldBoundariesCannotBeShifted():
    # Without length prefixes both of these would encode as "abcd".
    assert crypto.encodeEntryAad("ab", "c", "d") != crypto.encodeEntryAad("a", "bc", "d")

def test_entryCiphertextIsNotAcceptedAsBreachState(key: bytearray):
    entryAad = crypto.encodeEntryAad("id-1", "2026-01-01", "2026-01-01")
    nonce, ciphertext = crypto.encrypt(key, b"{}", entryAad)
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(key, nonce, ciphertext, crypto.encodeBreachAad("id-1", "2026-01-01"))

def test_breachStateCannotMoveToAnotherEntry(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"{}", crypto.encodeBreachAad("id-1", "t"))
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(key, nonce, ciphertext, crypto.encodeBreachAad("id-2", "t"))

# Wipe tests
def test_wipeOverwritesKeyWithZeros(key: bytearray):
    crypto.wipe(key)
    assert key == bytearray(crypto.KEY_LENGTH)

def test_wipeAcceptsNone():
    crypto.wipe(None)       # must not raise
    
# Payload tests
# Entry payload tests
def test_entryPayloadRoundTrip():
    draft = entryDraft(service="Banco Popular", username="jomuel", password="jomueltests!12",
                       category="Bank", notes='PIN "1234"\nsecond line')
    assert decodePayload(encodePayload(draft)) == draft
    
def test_entryPayloadIsUtf8Json():
    draft = entryDraft(service="Café", password="pw")
    assert "Café".encode() in encodePayload(draft)
    
@pytest.mark.parametrize("badBytes", [
    b"\xff\xfe",                                    # not UTF-8
    b"not json",                                    # not JSON
    b"[1, 2]",                                      # JSON, but not a dictionary
    b'{"service": "x"}',                            # missing fields
    b'{"service": 1, "username": "", "password": "p", "category": "", "notes": ""}',
    b'{"service": "a", "username": "", "password": "p", "category": "", "notes": "", "extra": "x"}',
])

def test_decodePayloadRejectsBadData(badBytes: bytes):
    with pytest.raises(vaultCorruptedError):
        decodePayload(badBytes)

# Breach state payload tests
def test_breachStateRoundTripReturnsNewDictionary():
    result = {"status": "BREACHED", "count": 42, "last_checked_at": "2026-11-06T00:00:00+00:00",
              "details": [1, None, True, {"nested": 1.5}]}
    decoded = decodeBreachState(encodeBreachState(result))
    assert decoded == result
    assert decoded is not result
    
@pytest.mark.parametrize("badResult", [
    {"when": time},                     # a module is not a JSON value
    {"count": float("nan")},            # NaN is not valid JSON
    {1: "number key"},                  # keys must be text
    ["not", "a", "dictionary"],
])
def test_encodeBreachStateRejectsNonJsonValues(badResult):
    with pytest.raises(TypeError):
        encodeBreachState(badResult)

def test_decodeBreachStateRejectsNonDictionary():
    with pytest.raises(vaultCorruptedError):
        decodeBreachState(b"[]")