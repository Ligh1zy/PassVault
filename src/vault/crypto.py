import hmac
import math
import secrets
import struct
import time
import unicodedata
from dataclasses import dataclass, replace
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .errors import vaultCorruptedError
from .models import valueRange, vaultFormat

# Allowed Argon2id settings
@dataclass(frozen = True, slots = True)
class kdfLimits:
    time_cost: valueRange = valueRange(1, 10)                   # passes over memory
    memory_cost_kib: valueRange = valueRange(19456, 1048576)    # 19 MiB to 1 GiB
    parallelism: valueRange = valueRange(1, 8)                  # lanes / threads

# The three Argon2id settings travel together as one immutable value.
@dataclass(frozen = True, slots = True)
class kdfParameters:
    time_cost: int = 3
    memory_cost_kib: int = 65536        # 64 MiB
    parallelism: int = 4

    # True if every setting is inside the allowed limits (a file outside them was damaged or tampered with)
    def isWithinLimits(self, limits: kdfLimits = kdfLimits()) -> bool:
        return (limits.time_cost.contains(self.time_cost)
                and limits.memory_cost_kib.contains(self.memory_cost_kib)
                and limits.parallelism.contains(self.parallelism))
        
# calibrationPolicy() with no arguments gives the values PassVault uses.
@dataclass(frozen = True, slots = True)
class calibrationPolicy:
    target_seconds: float = 0.5
    min_seconds: float = 0.3
    max_seconds: float = 1.5
    max_memory_cost_kib: int = 262144       # 256 MiB
    max_measurements: int = 4               # how many test derivations at most

# Random values (always from the OS's secure generator, never `random`)
def newSalt() -> bytes:
    return secrets.token_bytes(vaultFormat().salt_bytes)

def newNonce() -> bytes:
    return secrets.token_bytes(vaultFormat().nonce_bytes)

# Key derivation functions 
# Derive the 256-bit vault key from the master password with Argon2id
def deriveKey(masterPassword: str, salt: bytes, timeCost: int, memoryCost: int, parallelism: int) -> bytearray:
    normalized = unicodedata.normalize("NFC", masterPassword)
    rawKey = hash_secret_raw(
        secret = normalized.encode("utf-8"),
        salt = salt,
        time_cost = settings.time_cost,
        memory_cost = settings.memory_cost_kib,
        parallelism = settings.parallelism,
        hash_len = fileFormat.key_bytes,
        type = Type.ID
    )
    return bytearray(rawKey)

# Function for one throwaway derivation and returns how long it took in seconds.
def timeDerivation(timeCost: int, memoryCost: int, parallelism: int) ->float:
    start = time.perf_counter()
    sampleKey = deriveKey("calibration-sample", newSalt(), settings)
    elapsed = time.perf_counter() - start
    wipe(sampleKey)
    return elapsed

# Calibration function that measures a derivation with the defaults, then scales the number of passes toward TARGET_SECONDS.
# Called once by create(); the chosen values are stored in VaultMetadata, so unlock() always reuses them.
def calibrateKDF(policy: calibrationPolicy = calibrationPolicy()) -> kdfParameters:
    timeCostLimits = kdfLimits().time_cost
    settings = kdfParameters()
    for _ in range(policy.max_measurements):
        elapsed = timeDerivation(settings)
        if policy.min_seconds <= elapsed <= policy.max_seconds:
            break
        scale = policy.target_seconds / elapsed
        if elapsed < policy.min_seconds:
            if settings.time_cost < timeCostLimits.high:
                newTimeCost = min(timeCostLimits.high, math.ceil(settings.time_cost * scale))
                settings = replace(settings, time_cost = newTimeCost)
            elif settings.memory_cost_kib < policy.max_memory_cost_kib:
                newMemory = min(policy.max_memory_cost_kib, settings.memory_cost_kib * 2)
                settings = replace(settings, memory_cost_kib = newMemory)
            else:
                break       # Already at the strongest settings
        else:
            if settings.time_cost > timeCostLimits.low:
                newTimeCost = max(timeCostLimits.low, math.floor(settings.time_cost * scale))
                settings = replace(settings, time_cost = newTimeCost)
            else:
                break       # Cannot be lower without weakening memory
    return settings

# Athenticated encryption functions
# Encrypt plaintext with AES-256-GCM under a brand-new nonce.
def encrypt(key: bytearray, plaintext: bytes, associatedData: bytes) -> tuple[bytes, bytes]: 
    nonce = newNonce()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associatedData)
    return nonce, ciphertext

# Decrypt and verify. Raises vaultCorruptedError if anything was changed.
def decrypt(key: bytearray, nonce: bytes, ciphertext: bytes, associatedData: bytes) -> bytes:
    if len(nonce) != NONCE_LENGTH:
        raise vaultCorruptedError()
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associatedData)
    except InvalidTag:
        raise vaultCorruptedError from None

# The verifier functions
# Encrypt the fixed verifier plaintext. Returns (nonce, ciphertext).
def makeVerifier(key: bytearray, header: bytes) -> tuple[bytes, bytes]:
    return encrypt(key, vaultFormat().verifier_plaintext, header)

# Checker function, returns True if the key opens the verifier, False otherwise.
def checkVerifier(key: bytearray, nonce: bytes, ciphertext: bytes, header: bytes) -> bool:
    try:
        plaintext = decrypt(key, nonce, ciphertext, header)
    except vaultCorruptedError:
        return False
    return hmac.compare_digest(plaintext, vaultFormat().verifier_plaintext)

# Associated-data encoder functions
# Each field is written as a 4-byte length followed by its bytes, so two different sets of values can never produce the same encoding.
def encodeFields(*fields: bytes) -> bytes:
    lengthPrefix = struct.Struct(">I")      # ">" = big-endian, "I" = unsigned 4-byte number
    return b"".join(lengthPrefix.pack(len(part)) + part for part in fields)

# Same as encodeFields, for a label followed by text values
def encodeTextFields(label: bytes, *texts: str) -> bytes:
    encoding = vaultFormat().text_encoding
    return encodeFields(label, *(text.encode(encoding) for text in texts))

# Associated data for the verifier: binds the KDF settings to the key check
def encodeHeader(formatVersion: int, salt: bytes, settings: kdfParameters) -> bytes:
    versionLayout = struct.Struct(">I")         # one unsigned 4-byte number
    settingsLayout = struct.Struct(">III")      # three unsigned 4-byte numbers
    return encodeFields(
        b"header",      # label, so one kind of ciphertext can never pass as another
        versionLayout.pack(formatVersion),
        salt,
        settingsLayout.pack(settings.time_cost, settings.memory_cost_kib, settings.parallelism)
    )

# Associated data for an entry row: its id and both timestamps
def encodeEntryAad(entryId: str, createdAt: str, modifiedAt: str) -> bytes:
    return encodeTextFields(b"entry", entryId, createdAt, modifiedAt)
    
# Associated data for a breach-state row: the entry it belongs to and its timestamp
def encodeBreachAad(entryId: str, lastUpdateAt: str) -> bytes:
    return encodeTextFields(b"breach", entryId, lastUpdateAt)
    
# Function for clearing the key from memory (used by lock())
def wipe(buffer: bytearray | None) -> None:
    if buffer is None:
        return
    for index in range(len(buffer)):
        buffer[index] = 0
    
    

