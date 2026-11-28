"""Application coordinator. Default startup uses the Vault backend.

The package is normally launched through ``src/main.py``. The import fallback
also supports running this file directly during GUI development.
"""
import sys
from pathlib import Path

from PyQt6.QtCore import QEvent, QTimer
from PyQt6.QtWidgets import QApplication, QMainWindow, QStackedWidget, QVBoxLayout, QWidget

if __package__:
    from storage.repository import SQLiteRepository
    from .views import (LoginView, FirstRunSetupScreen, VaultListView,
                        CredentialDetailView, PasswordGeneratorDialog,
                        SecurityDashboard)
    from .session import VaultSession
else:
    # Direct execution does not establish the ``gui`` package. Add ``src`` to
    # the module path, then import through the package so internal relative
    # imports in views keep working.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from storage.repository import SQLiteRepository
    from gui.views import (LoginView, FirstRunSetupScreen, VaultListView,
                           CredentialDetailView, PasswordGeneratorDialog,
                           SecurityDashboard)
    from gui.session import VaultSession


from analysis.strength_scorer import StrengthScorer
from vault import vault, generatePassword
from vault.errors import (authenticationFailedError, weakMasterPasswordError,
                          vaultAlreadyExistsError, vaultNotFoundError,
                          vaultCorruptedError, vaultStorageError)


class MainWindow(QMainWindow):
    def __init__(self, backend: vault | None = None, generator=generatePassword):
        super().__init__()
        backend = backend if backend is not None else vault(
            SQLiteRepository(Path(__file__).resolve().parents[2] / "passvault.sqlite3"))
        self.session = VaultSession(backend, generator, self)
        self._closing = False
        self._copied = None
        self.setWindowTitle('PassVault')
        self.resize(900, 600)
        root = QWidget()
        layout = QVBoxLayout(root)
        self.pages = QStackedWidget()
        layout.addWidget(self.pages)
        self.setCentralWidget(root)
        self.login = LoginView()
        self.setup = FirstRunSetupScreen()
        self.vault = VaultListView()
        self.editor = CredentialDetailView()
        self.dashboard = SecurityDashboard()
        self.generatorDialog = PasswordGeneratorDialog(self)
        for page in (self.login, self.setup, self.vault, self.editor, self.dashboard):
            self.pages.addWidget(page)
        self.login.submit.setText('Unlock')
        self.setup.submit.setText('Create vault')
        try:
            if not backend.exists():
                self.pages.setCurrentWidget(self.setup)
        except vaultStorageError:
            self.login.showError('Unable to read the vault.')
        self.login.setupRequested.connect(self.showSetup)
        self.setup.backRequested.connect(self.showLogin)
        self.login.unlockRequested.connect(lambda password: self.startUnlock('unlock', password))
        self.setup.createRequested.connect(lambda password: self.startUnlock('create', password))
        self.vault.addRequested.connect(lambda: self.session.loadEntry(None))
        self.vault.entrySelected.connect(self.session.loadEntry)
        self.vault.lockRequested.connect(self.session.lock)
        self.vault.dashboardRequested.connect(self.showDashboard)
        self.vault.generatorRequested.connect(self.showGenerator)
        self.editor.generatorRequested.connect(self.showGenerator)
        self.editor.saveRequested.connect(self.saveEntry)
        self.editor.deleteRequested.connect(self.session.deleteEntry)
        self.editor.cancelRequested.connect(self.showVault)
        self.editor.copyRequested.connect(self.copyPassword)
        self.dashboard.backRequested.connect(self.showVault)
        self.dashboard.auditRequested.connect(self.session.startAudit)
        self.session.reportReady.connect(self.dashboard.displayReport)
        self.session.auditBusyChanged.connect(self.setAuditBusy)
        self._strength_scorer = StrengthScorer()
        self.editor.passwordChanged.connect(self.checkStrength)
        self.dashboard.entrySelected.connect(self.session.loadEntry)
        self.generatorDialog.generationRequested.connect(self.session.generatePassword)
        self.generatorDialog.passwordSelected.connect(self.usePassword)
        self.generatorDialog.generate.setEnabled(generator is not None)
        self.session.busyChanged.connect(self.setLifecycleBusy)
        self.session.unlocked.connect(self.unlockSucceeded)
        self.session.unlockFailed.connect(self.unlockFailed)
        self.session.locked.connect(self.locked)
        self.session.entriesLoaded.connect(self.displayVault)
        self.session.entryLoaded.connect(self.displayEntry)
        self.session.entriesChanged.connect(self.entryChangeSucceeded)
        self.session.validationFailed.connect(self.validationFailed)
        self.session.operationFailed.connect(self.operationFailed)
        self.session.passwordGenerated.connect(self.generatorDialog.setGeneratedPassword)
        self.session.readyToClose.connect(self.finishClose)
        self.idleCheckTimer = QTimer(self)
        self.idleCheckTimer.setInterval(1000)
        self.idleCheckTimer.timeout.connect(self.checkIdleLock)
        self.idleCheckTimer.start()
        QApplication.instance().installEventFilter(self)

    def showSetup(self):
        self.login.clearPassword()
        self.pages.setCurrentWidget(self.setup)

    def showLogin(self):
        self.setup.clearPasswords()
        self.pages.setCurrentWidget(self.login)

    def startUnlock(self, operation, password):
        self.login.showError('')
        self.setup.showError('')
        self.login.clearPassword()
        self.setup.clearPasswords()
        self.session.startUnlock(operation, password)

    def setLifecycleBusy(self, busy):
        self.login.setBusy(busy)
        self.setup.setBusy(busy)

    def unlockSucceeded(self):
        self.setAuditBusy(self.session.audit_worker is not None)
        self.session.loadEntries()

    def unlockFailed(self, error):
        # Do not expose arbitrary backend exception text, which could contain secrets.
        message = 'Unable to open vault. Check your password and vault file.'
        messages = {
            authenticationFailedError: 'Incorrect master password.',
            vaultAlreadyExistsError: 'A vault already exists. Unlock it instead.',
            vaultNotFoundError: 'No vault was found. Create one first.',
            vaultCorruptedError: 'The vault file appears damaged or modified.',
            vaultStorageError: 'Unable to read or save the vault.',
        }
        message = messages.get(type(error), message)
        if isinstance(error, weakMasterPasswordError):
            message = f'The master password must be at least {error.minimum_length} characters long.'
        self.login.showError(message)
        self.setup.showError(message)

    def showVault(self):
        self.session.loadEntries()

    def displayVault(self, entries):
        self.editor.clearSensitiveData()
        self.vault.displayEntries(entries)
        self.pages.setCurrentWidget(self.vault)

    def showEntry(self, entryId):
        self.session.loadEntry(entryId)

    def displayEntry(self, entry):
        self.editor.displayEntry(entry)
        self.pages.setCurrentWidget(self.editor)

    def saveEntry(self):
        if not self.session.is_open:
            return
        draft = self.editor.collectDraft()
        if not draft.service or not draft.password:
            self.editor.entry_message.setText('Service and password are required.')
            return
        self.session.saveEntry(self.editor.entryId, draft)

    def entryChangeSucceeded(self):
        self.dashboard.clearReport()
        self.session.loadEntries()

    def validationFailed(self, field):
        labels = {'service': 'Service', 'password': 'Password', 'username': 'Username',
                  'category': 'Category', 'notes': 'Notes'}
        label = labels.get(field, 'Entry field')
        self.editor.entry_message.setText(f'{label} is invalid or missing.')

    def operationFailed(self, operation):
        if operation == 'read_vault':
            self.login.showError('Unable to read the vault.')
        elif operation == 'read_entry':
            self.login.showError('Unable to read the entry.')
        elif operation == 'save_entry':
            self.editor.entry_message.setText(
                'Unable to save the entry. Your draft has been kept.')
        elif operation == 'delete_entry':
            self.editor.entry_message.setText('Unable to delete the entry.')
        elif operation == 'audit':
            self.dashboard.status.setText('Unable to complete or save the audit. Please retry.')
        elif operation == 'generate_password':
            self.generatorDialog.clearPassword()

    def setAuditBusy(self, busy):
        self.dashboard.audit.setEnabled(self.session.is_open and not busy)
        self.dashboard.audit.setText('Audit running…' if busy else 'Run security audit')

    def checkStrength(self, password):
        if not self.session.is_open or not password:
            self.editor.strength.setText('Strength: Not checked')
            return
        try:
            result = self._strength_scorer.analyze(password)
        except Exception:
            self.editor.strength.setText('Strength: Unable to check')
        else:
            self.editor.strength.setText(f'Strength: {result["label"]} ({result["score"]}/100)')

    def showDashboard(self):
        if self.session.is_open:
            self.pages.setCurrentWidget(self.dashboard)

    def showGenerator(self):
        if self.session.is_open:
            self.generatorDialog.open()

    def usePassword(self, password):
        if self.session.is_open:
            if self.pages.currentWidget() is not self.editor:
                self.session.loadEntry(None)
            self.editor.setGeneratedPassword(password)

    def copyPassword(self, password):
        if self.session.is_open:
            QApplication.clipboard().setText(password)
            self._copied = password

    def recordActivity(self):
        self.session.recordActivity()

    def eventFilter(self, watched, event):
        if (isinstance(watched, QWidget) and (watched is self or self.isAncestorOf(watched))
                and event.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress,
                                     QEvent.Type.MouseMove, QEvent.Type.Wheel)):
            self.recordActivity()
        return super().eventFilter(watched, event)

    def checkIdleLock(self):
        self.session.checkIdleLock()

    def clearSensitiveViews(self):
        self.login.clearPassword()
        self.setup.clearPasswords()
        self.vault.clearEntries()
        self.editor.clearSensitiveData()
        self.generatorDialog.reject()
        self.generatorDialog.clearPassword()
        self.dashboard.clearReport()
        if self._copied is not None and QApplication.clipboard().text() == self._copied:
            QApplication.clipboard().clear()
        self._copied = None

    def locked(self):
        self.setAuditBusy(self.session.audit_worker is not None)
        self.clearSensitiveViews()
        self.showLogin()

    def closeEvent(self, event):
        self._closing = True
        self.session.beginClose()
        if self.session.is_busy:
            event.ignore()
        else:
            QApplication.instance().removeEventFilter(self)
            event.accept()

    def finishClose(self):
        if self._closing and not self.session.is_busy:
            self.close()


# Compatibility with the original launcher/imports.
PassVaultWindow = MainWindow


def run():
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run())
