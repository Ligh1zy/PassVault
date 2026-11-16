import secrets
import struct
from argon2.low_level import hash_secret_raw, Type
import math
import hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from .errors import vaultCorruptedError
import time
import unicodedata

# Constants for the cryptographic module
FORMAT_VERSION = 1      # Stored in VaultMetadata.format_version
SALT_LENGTH = 16        # bytes, Argon2id salt
NONCE_LENGTH = 12       # bytes, standard AES-GCM nonce
KEY_LENGTH = 32         # bytes -> AES-256

# Argon2id starting point for new vaults (argon2-cffi's RFC 9106 low-memory profile).
DEFAULT_TIME_COST = 3           # passes over memory
DEFAULT_MEMORY_COST = 65536     # KiB = 64 MiB
DEFAULT_PARALLELISIM = 4        # lanes / threads
TARGET_SECONDS = 0.5            # what calibration aims for
MIN_SECONDS = 0.3
MAX_SECONDS = 1.5
MAX_CALIBRATED_MEMORY = 262144 # KiB = 256 MiB, ceiling calibration may use

# Bounds from validate_metadata()
TIME_COST_RANGE = (1, 10)
MEMORY_COST_RANGE = (19456, 1048576)    # KiB: 19 MiB to 1 GiB
PARALLELISM_RANGE = (1, 8)

# Fixed plaintext encrypted under the key at vault creation. 
VERIFIER_PLAINTEXT = b"PassVault verifier v1"

# Random values (always from the OS's secure generator, never `random`)
def newSalt() -> bytes:
    return secrets.token_bytes(SALT_LENGTH)

def newNonce() -> bytes:
    return secrets.token_bytes(NONCE_LENGTH)

# Key derivation functions 
# Derive the 256-bit vault key from the master password with Argon2id
def deriveKey(masterPassword: str, salt: bytes, timeCost: int, memoryCost: int, parallelism: int) -> bytearray:
    normalized = unicodedata.normalize("NFC", masterPassword)
    rawKey = hash_secret_raw(
        secret = normalized.encode("utf-8"),
        salt = salt,
        time_cost = timeCost,
        memory_cost = memoryCost,
        parallelism = parallelism,
        hash_len = KEY_LENGTH,
        type = Type.ID
    )
    return bytearray(rawKey)

# Function for one throwaway derivation and returns how long it took in seconds.
def timeDerivation(timeCost: int, memoryCost: int, parallelism: int) ->float:
    start = time.perf_counter()
    sampleKey = deriveKey("calibration-sample", newSalt(), timeCost, memoryCost, parallelism)
    elapsed = time.perf_counter() - start
    wipe(sampleKey)
    return elapsed

# Calibration function that measures a derivation with the defaults, then scales the number of passes toward TARGET_SECONDS.
# Called once by create(); the chosen values are stored in VaultMetadata, so unlock() always reuses them.
def calibrateKDF() -> tuple[int, int, int]:
    timeCost = DEFAULT_TIME_COST
    memoryCost = DEFAULT_MEMORY_COST
    parallelism = DEFAULT_PARALLELISIM
    maxTimeCost = TIME_COST_RANGE[1]
    
    for measurement in range(4):
        elapsed = timeDerivation(timeCost, memoryCost, parallelism)
        if MIN_SECONDS <= elapsed <= MAX_SECONDS:
            break
        scale = TARGET_SECONDS / elapsed
        if elapsed < MIN_SECONDS:
            if timeCost < maxTimeCost:
                timeCost = min(maxTimeCost, math.ceil(timeCost * scale))
            elif memoryCost < MAX_CALIBRATED_MEMORY:
                memoryCost = min(MAX_CALIBRATED_MEMORY, memoryCost * 2)
            else:
                break       # Already at the strongest settings
        else:
            if timeCost > TIME_COST_RANGE[0]:
                timeCost = max(TIME_COST_RANGE[0], math.floor(timeCost * scale))
            else:
                break       # Cannot be lower without weakening memory
    return timeCost, memoryCost, parallelism

# Athenticated encryption functions
def encrypt(key: bytearray, plaintext: bytes, associatedData: bytes) -> tuple[bytes, bytes]: 
# Encrypt plaintext with AES-256-GCM under a brand-new nonce.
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
    return encrypt(key, VERIFIER_PLAINTEXT, header)

# Checker function, returns True if the key opens the verifier, False otherwise.
def checkVerifier(key: bytearray, nonce: bytes, ciphertext: bytes, header: bytes) -> bool:
    try:
        plaintext = decrypt(key, nonce, ciphertext, header)
    except vaultCorruptedError:
        return False
    return hmac.compare_digest(plaintext, VERIFIER_PLAINTEXT)

# Associated-data encoder functions
# Each field is written as a 4-byte length followed by its bytes, so two different sets of values can never produce the same encoding.
def encodeFields(*fields: bytes) -> bytes:
    return b"".join(struct.pack(">I", len(part)) + part for part in fields)

# Associated data for the verifier: binds the KDF settings to the key check
def encodeHeader(formatVersion: int, salt: bytes, timeCost: int, memoryCost: int, parallelism: int) -> bytes:
    return encodeFields(
        b"header",
        struct.pack(">I", formatVersion),
        salt,
        struct.pack(">III", timeCost, memoryCost, parallelism)
    )

# Associated data for an entry row: its id and both timestamps
def encodeEntryAad(entryId: str, createdAt: str, modifiedAt: str) -> bytes:
    return encodeFields(
        b"entry",
        entryId.encode("utf-8"),
        createdAt.encode("utf-8"),
        modifiedAt.encode("utf-8")
    )
    
# Associated data for a breach-state row: the entry it belongs to and its timestamp
def encodeBreachAad(entryId: str, lastUpdateAt: str) -> bytes:
    return encodeFields(
        b"breach",
        entryId.encode("utf-8"),
        lastUpdateAt.encode("utf-8")
    )
    
# Function for clearing the key from memory (used by lock())
def wipe(buffer: bytearray | None) -> None:
    if buffer is None:
        return
    for index in range(len(buffer)):
        buffer[index] = 0
    
    
