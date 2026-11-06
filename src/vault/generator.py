import secrets
import string

# Limits and character classes constants
MIN_LENGTH = 12
MAX_LENGTH = 128
DEFAULT_LENGTH = 20
CHARACTER_CLASES = (
    string.ascii_uppercase,     # A - Z
    string.ascii_lowercase,     # a - z
    string.digits,              # 0 - 9
    string.punctuation          # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
)
ALPHABET = "".join(CHARACTER_CLASES) # 94 characters in total

# The generator function
# Returns a random password of the given length (12 to 128, default 20).
# Raises TypeError if length is not a whole number, and ValueError if it is outside 12-128.
def generatePassword(length: int =  DEFAULT_LENGTH) -> str:
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("The password length must be a whole number.")
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"The password length must be between {MIN_LENGTH} and {MAX_LENGTH}.")
    while True:
        password = "".join(secrets.choice(ALPHABET) for measurement in range(length))
        if all(any(char in charClass for char in password) for charClass in CHARACTER_CLASES):
            return password
