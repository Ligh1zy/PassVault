import time
import unicodedata
import pytest
import dataclasses
from vault import crypto
from vault.errors import vaultCorruptedError
from vault.models import entryDraft, valueRange, vaultFormat
from vault.payload import (
    decodeBreachState,
    decodePayload,
    encodeBreachState,
    encodePayload,
)

# Settings for tests only: 1 pass, 1 MiB, 1 lane. Never used by the app.
FAST = crypto.kdfParameters(time_cost = 1, memory_cost_kib = 1024, parallelism = 1)
PASSWORD = "Pa$$Vault-Test#2026-contraseña"

# Fixture that gives each test a fresh random salt
@pytest.fixture
def salt() -> bytes:
    return crypto.newSalt()

# Fixture that gives each test a key derived from PASSWORD and that salt
@pytest.fixture
def key(salt: bytes) -> bytearray:
    return crypto.deriveKey(PASSWORD, salt, FAST)

# Salt tests
def test_newSaltHasCorrectLengthAndIsRandom():
    first, second = crypto.newSalt(), crypto.newSalt()
    assert len(first) == vaultFormat().salt_bytes == 16
    assert first != second
    
 # Key derivation tests
def test_deriveKeyReturns32ByteBytearray(key: bytearray):
    assert isinstance(key, bytearray)
    assert len(key) == vaultFormat().key_bytes == 32

def test_deriveKeyIsDeterministic(salt: bytes, key: bytearray):
    assert crypto.deriveKey(PASSWORD, salt, FAST) == key

def test_deriveKeyChangesWithPassword(salt: bytes, key: bytearray):
    assert crypto.deriveKey(PASSWORD + "!", salt, FAST) != key

def test_deriveKeyChangesWithSalt(key: bytearray):
    assert crypto.deriveKey(PASSWORD, crypto.newSalt(), FAST) != key

def test_deriveKeyChangesWithParameters(salt: bytes, key: bytearray):
    assert crypto.deriveKey(PASSWORD, salt, crypto.kdfParameters(2, 1024, 1)) != key

def test_deriveKeyNormalizesUnicode(salt: bytes):
    composed = unicodedata.normalize("NFC", "contraseña segura")      # ñ as one character
    decomposed = unicodedata.normalize("NFD", "contraseña segura")    # n + combining tilde
    assert composed != decomposed
    assert crypto.deriveKey(composed, salt, FAST) == crypto.deriveKey(decomposed, salt, FAST)
    
# Calibration tests
def fakeTimer(monkeypatch: pytest.MonkeyPatch, secondsPerPass: float) -> list[crypto.kdfParameters]:
    calls: list[crypto.kdfParameters] = []

    def fakeTimeDerivation(settings: crypto.kdfParameters) -> float:
        calls.append(settings)
        memoryFactor = settings.memory_cost_kib / crypto.kdfParameters().memory_cost_kib
        return secondsPerPass * settings.time_cost * memoryFactor

    monkeypatch.setattr(crypto, "timeDerivation", fakeTimeDerivation)
    return calls

def test_calibrationKeepsDefaultsWhenAlreadyInRange(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=0.15)         # 3 passes = 0.45 s
    assert crypto.calibrateKDF() == crypto.kdfParameters()

def test_calibrationAddsPassesOnFastComputer(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=0.06)         # 3 passes = 0.18 s, too fast
    settings = crypto.calibrateKDF()
    assert settings.time_cost > crypto.kdfParameters().time_cost
    assert settings.memory_cost_kib == crypto.kdfParameters().memory_cost_kib

def test_calibrationAddsMemoryWhenPassesAreMaxedOut(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=0.01)         # even 10 passes = 0.1 s
    settings = crypto.calibrateKDF()
    assert settings.time_cost == crypto.kdfLimits().time_cost.high
    assert settings.memory_cost_kib > crypto.kdfParameters().memory_cost_kib
    assert settings.memory_cost_kib <= crypto.calibrationPolicy().max_memory_cost_kib

def test_calibrationRemovesPassesOnSlowComputer(monkeypatch: pytest.MonkeyPatch):
    fakeTimer(monkeypatch, secondsPerPass=1.0)          # 3 passes = 3 s, too slow
    settings = crypto.calibrateKDF()
    assert settings.time_cost < crypto.kdfParameters().time_cost

def test_calibrationRespectsMeasurementLimit(monkeypatch: pytest.MonkeyPatch):
    calls = fakeTimer(monkeypatch, secondsPerPass=0.0001)   # absurdly fast machine
    crypto.calibrateKDF()
    assert len(calls) <= crypto.calibrationPolicy().max_measurements

def test_calibrationAcceptsACustomPolicy(monkeypatch: pytest.MonkeyPatch):
    calls = fakeTimer(monkeypatch, secondsPerPass=0.0001)
    onePass = crypto.calibrationPolicy(max_measurements=1)
    crypto.calibrateKDF(onePass)
    assert len(calls) == 1

def test_calibratedSettingsAreInsideValidationBounds():
    assert crypto.calibrateKDF().isWithinLimits()

# Value type tests (kdfParameters, valueRange)
def test_valueRangeIncludesBothEnds():
    limits = valueRange(1, 10)
    assert limits.contains(1) and limits.contains(10)
    assert not limits.contains(0) and not limits.contains(11)

@pytest.mark.parametrize("notAWholeNumber", [True, 5.0, "5", None])
def test_valueRangeRejectsNonIntegers(notAWholeNumber):
    assert not valueRange(1, 10).contains(notAWholeNumber)

def test_defaultKdfIsWithinLimits():
    assert crypto.kdfParameters().isWithinLimits()

@pytest.mark.parametrize("outOfLimits", [
    crypto.kdfParameters(0, 65536, 4),          # too few passes
    crypto.kdfParameters(3, 10**9, 4),          # far too much memory
    crypto.kdfParameters(3, 65536, 9),          # too many lanes
    crypto.kdfParameters("3", 65536, 4),        # text where a number belongs
])
def test_kdfParametersOutsideLimitsAreRejected(outOfLimits):
    assert not outOfLimits.isWithinLimits()

def test_kdfParametersCannotBeChanged():
    with pytest.raises(dataclasses.FrozenInstanceError):
        crypto.kdfParameters().time_cost = 1

def test_vaultFormatCannotBeChanged():
    with pytest.raises(dataclasses.FrozenInstanceError):
        vaultFormat().nonce_bytes = 8

# AES-GCM tests
def test_encryptDecryptRoundTrip(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    assert crypto.decrypt(key, nonce, ciphertext, b"aad") == b"secret data"

def test_encryptUsesFreshNonceEveryTime(key: bytearray):
    first = crypto.encrypt(key, b"same", b"aad")
    second = crypto.encrypt(key, b"same", b"aad")
    assert len(first[0]) == vaultFormat().nonce_bytes == 12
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
    wrongKey = crypto.deriveKey("wrong password", salt, FAST)
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(wrongKey, nonce, ciphertext, b"aad")

def test_decryptRejectsWrongNonceLength(key: bytearray):
    nonce, ciphertext = crypto.encrypt(key, b"secret data", b"aad")
    with pytest.raises(vaultCorruptedError):
        crypto.decrypt(key, nonce[:8], ciphertext, b"aad")
        
# Verifier tests
def test_verifierAcceptsCorrectKey(salt: bytes, key: bytearray):
    header = crypto.encodeHeader(vaultFormat().version, salt, FAST)
    nonce, ciphertext = crypto.makeVerifier(key, header)
    assert crypto.checkVerifier(key, nonce, ciphertext, header) is True

def test_verifierRejectsWrongPassword(salt: bytes, key: bytearray):
    header = crypto.encodeHeader(vaultFormat().version, salt, FAST)
    nonce, ciphertext = crypto.makeVerifier(key, header)
    wrongKey = crypto.deriveKey("wrong password", salt, FAST)
    assert crypto.checkVerifier(wrongKey, nonce, ciphertext, header) is False

def test_verifierRejectsChangedKdfSettings(salt: bytes, key: bytearray):
    header = crypto.encodeHeader(vaultFormat().version, salt, FAST)
    nonce, ciphertext = crypto.makeVerifier(key, header)
    weakerHeader = crypto.encodeHeader(vaultFormat().version, salt, crypto.kdfParameters(1, 1024, 2))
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
    assert key == bytearray(vaultFormat().key_bytes)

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