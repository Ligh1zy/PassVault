import secrets
import string
from .models import valueRange

# The generator function
# Returns a random password of the given length (12 to 128 characters, default 20).
# Raises TypeError if length is not a whole number, and ValueError if it is outside the limits.
def generatePassword(length: int = 20) -> str:
    lengthLimits = valueRange(12, 128)
    characterClasses = (
        string.ascii_uppercase,     # A - Z
        string.ascii_lowercase,     # a - z
        string.digits,              # 0 - 9
        string.punctuation          # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
    )
    alphabet = "".join(characterClasses)    # 94 characters in total
    
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("The password length must be a whole number.")
    if not lengthLimits.contains(length):
        raise ValueError(f"The password length must be between {lengthLimits.low} "f"and {lengthLimits.high}.")
    while True:
        password = "".join(secrets.choice(alphabet) for characterPosition in range(length))
        if all(any(char in charClass for char in password) for charClass in characterClasses):
            return password
