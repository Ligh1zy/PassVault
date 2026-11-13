import secrets
import string
import pytest
from vault import generatePassword

# Fixture with the four character classes every generated password must contain
@pytest.fixture
def characterClasses() -> tuple[str, ...]:
    return (string.ascii_uppercase, string.ascii_lowercase, string.digits, string.punctuation)

# Length tests
def test_defaultLengthIsTwenty():
    assert len(generatePassword()) == 20
 
@pytest.mark.parametrize("requestedLength", [12, 13, 20, 64, 127, 128])
def test_passwordHasRequestedLength(requestedLength: int):
    assert len(generatePassword(requestedLength)) == requestedLength
 
@pytest.mark.parametrize("outOfRangeLength", [-5, 0, 11, 129, 1000])
def test_lengthOutsideLimitsIsRejected(outOfRangeLength: int):
    with pytest.raises(ValueError):
        generatePassword(outOfRangeLength)
 
def test_lengthErrorMessageNamesTheLimits():
    with pytest.raises(ValueError, match="12.*128"):
        generatePassword(11)
 
@pytest.mark.parametrize("notAWholeNumber", [20.0, "20", None, True, [20]])
def test_lengthThatIsNotAWholeNumberIsRejected(notAWholeNumber):
    with pytest.raises(TypeError):
        generatePassword(notAWholeNumber)
        
# Password content tests        
def test_everyPasswordContainsAllFourClasses(characterClasses: tuple[str, ...]):
    for sampleNumber in range(300):
        password = generatePassword(12)
        for characterClass in characterClasses:
            assert any(character in characterClass for character in password), password
 
def test_passwordUsesOnlyAllowedCharacters(characterClasses: tuple[str, ...]):
    allowedCharacters = set("".join(characterClasses))
    assert len(allowedCharacters) == 94
    for sampleNumber in range(50):
        assert set(generatePassword(128)) <= allowedCharacters
 
def test_passwordsAreNotRepeated():
    generated = {generatePassword(12) for sampleNumber in range(500)}
    assert len(generated) == 500
    
# Randomness tests
def scriptedChoice(monkeypatch: pytest.MonkeyPatch, script: str) -> list[str]:
    remaining = list(script)
    calls: list[str] = []
 
    def fakeChoice(alphabet: str) -> str:
        calls.append(alphabet)
        return remaining.pop(0)
 
    monkeypatch.setattr(secrets, "choice", fakeChoice)
    return calls
 
def test_everyCharacterComesFromTheSecretsModule(monkeypatch: pytest.MonkeyPatch):
    calls = scriptedChoice(monkeypatch, "Aa1!" * 3)
    assert generatePassword(12) == "Aa1!Aa1!Aa1!"
    assert len(calls) == 12
 
def test_passwordMissingAClassIsThrownAwayAndRedrawn(monkeypatch: pytest.MonkeyPatch):
    onlyLowercase = "a" * 12            # first: no uppercase, digit, or symbol
    validPassword = "Bb2?" * 3          # second: all four classes
    calls = scriptedChoice(monkeypatch, onlyLowercase + validPassword)
    assert generatePassword(12) == validPassword
    assert len(calls) == 24