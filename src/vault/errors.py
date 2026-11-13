# Base class for every error raised by the vault module.
class vaultError(Exception):
    message = "The vault operation could not be completed."
    def __init__(self) -> None:
        super().__init__(self.message)

# Vault Lifecycle errors
class vaultNotFoundError(vaultError): # unlock() was called but no vault file exists.
    message = "No vault was found."
    
class vaultAlreadyExistsError(vaultError): # create() was called but a vault already exists.
    message = "A vault already exists."
    
class weakMasterPasswordError(vaultError): # The master password is shorter than 12 characters at creation.
    def __init__(self, minimum_length: int) -> None:
        self.message = f"The master password must be at least {minimum_length} characters long."
        super().__init__()
        self.minimum_length = minimum_length
    
class vaultStateError(vaultError): # create() or unlock() was called while the vault was not sealed.
    message = "The vault is busy or already open."
    
# Authentication and integrity errors
class authenticationFailedError(vaultError): # Either the master password is wrong or the verifier was modified
    message = "Incorrect master password."
    
class vaultCorruptedError(vaultError): # The vault metadata is invalid, or an entry failed authentication, could not be parsed,
                                       # or has a duplicate identifier.
    message = "The vault file appears to be damaged or modified."
    
# Operations on entries erros
class vaultLockedError(vaultError): # A data operation was attempted while the vault was not unlocked, 
                                    # most commonly after an automatic lock.
    message = "The vault is locked."
    
class entryNotFoundError(vaultError): # The requested entry identifier does not exist.
    message = "The requested entry does not exist."

class invalidEntryError(vaultError): # An EntryDraft failed validation, such as an empty service name or password.
    message = "The entry is missing a required field."
    def __init__(self, field: str) -> None:
        super().__init__()
        self.field = field

class vaultStorageError(vaultError): # The repository could not read or write the database, for example
                                     # because of insufficient disk space or restrictive file permissions.
    message = "The vault could not be read or saved."