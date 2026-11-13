import json
from .models import entryDraft, vaultFormat
from .errors import vaultCorruptedError

# Shared JSON helper functions
# Serializing a dictionary to compact UTF-8 JSON bytes
def toJSONBytes(data: dict) -> bytes:
    compactSeparators = (",", ":")
    # Both permissions are false to ensure valid JSON files and allowing accents (like ñ and é)
    text = json.dumps(data, ensure_ascii = False, allow_nan = False, separators = compactSeparators)
    return text.encode("utf-8")

# Parses UTF-8 JSON bytes that must contain a dictionary
def fromJSONBytes(data: bytes) -> dict:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise vaultCorruptedError() from None
    if not isinstance(parsed, dict):
        raise vaultCorruptedError()
    return parsed

# Entry payload functions
# Serialize an entry's five fields into the bytes that get encrypted
def encodePayload(draft: entryDraft) -> bytes:
    fields = {name: getattr(draft, name) for name in entryDraft.fieldNames()}
    return toJSONBytes(fields)

# Parses decrypted entry bytes back into an entryDraft
def decodePayload(data: bytes) -> entryDraft:
    parsed = fromJSONBytes(data)
    fieldNames = entryDraft.fieldNames()
    if set(parsed) != set(fieldNames):
        raise vaultCorruptedError()
    if not all(isinstance(parsed[name], str) for name in fieldNames):
        raise vaultCorruptedError()
    return entryDraft(**parsed)

# Breach-state payload functions (the analysis module's dictionary)
# Serialize the analysis module's breach-result dictionary
def encodeBreachState(result: dict) -> bytes:
    if not isinstance(result, dict) or not all(isinstance(key, str) for key in result):
        raise TypeError("A breach result must be a dictionary with text keys.")
    try:
        return toJSONBytes(result)
    except (TypeError, ValueError):
        raise TypeError("A breach result may only contain JSON values") from None
    
# Parse decrypted breach-state bytes back into a new dictionary
def decodeBreachState(data: bytes) -> dict:
    return fromJSONBytes(data)
