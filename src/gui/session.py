"""Qt-facing session adapter for the Vault module.

This class owns asynchronous unlock state and translates the synchronous Vault
interface into signals. It contains no widgets and performs no navigation.
"""
from PyQt6.QtCore import QObject, pyqtSignal

from .workers import UnlockWorker, AuditWorker
from .analysis_adapter import AuditSnapshot, display_report
from analysis.analysis_engine import AnalysisEngine
from vault.models import vaultState
from vault.errors import invalidEntryError, vaultLockedError


class VaultSession(QObject):
    busyChanged = pyqtSignal(bool)
    unlocked = pyqtSignal()
    unlockFailed = pyqtSignal(object)
    locked = pyqtSignal()
    entriesLoaded = pyqtSignal(object)
    entryLoaded = pyqtSignal(object)
    entriesChanged = pyqtSignal()
    operationFailed = pyqtSignal(str)
    validationFailed = pyqtSignal(str)
    passwordGenerated = pyqtSignal(str)
    readyToClose = pyqtSignal()
    auditBusyChanged = pyqtSignal(bool)
    reportReady = pyqtSignal(object)

    def __init__(self, backend, generator=None, parent=None):
        super().__init__(parent)
        self.backend = backend
        self.generator = generator
        self.worker = None
        self._open = False
        self._generation = 0
        self._worker_generation = 0
        self._unlock_error = None
        self._unlock_succeeded = False
        self._closing = False
        self.audit_worker = None
        self._audit_result = None
        self._audit_token = None
        self._revision = 0

    @property
    def is_open(self):
        return self._open and self.backend.state is vaultState.UNLOCKED

    @property
    def is_busy(self):
        return self.worker is not None or self.audit_worker is not None

    def startUnlock(self, operation, password):
        if self.worker is not None:
            return
        self._generation += 1
        self._worker_generation = self._generation
        self._unlock_error = None
        self._unlock_succeeded = False
        self.busyChanged.emit(True)
        self.worker = UnlockWorker(self.backend, operation, password, self)
        self.worker.succeeded.connect(self._unlockSucceeded)
        self.worker.failed.connect(self._unlockFailed)
        self.worker.finished.connect(self._unlockFinished)
        self.worker.start()

    def _unlockSucceeded(self):
        self._unlock_succeeded = True

    def _unlockFailed(self, error):
        self._unlock_error = error

    def _unlockFinished(self):
        worker = self.worker
        self.worker = None
        worker.deleteLater()
        self.busyChanged.emit(False)

        stale = self._worker_generation != self._generation
        if stale or self._closing:
            self.backend.lock()
        elif self._unlock_succeeded:
            self._open = True
            self.unlocked.emit()
        else:
            self.backend.lock()
            self.unlockFailed.emit(self._unlock_error)

        self._unlock_error = None
        if self._closing and not self.is_busy:
            self.readyToClose.emit()

    def loadEntries(self):
        if not self.is_open:
            return
        try:
            entries = self.backend.listSummaries()
        except Exception:
            self.lock()
            self.operationFailed.emit('read_vault')
        else:
            self.entriesLoaded.emit(entries)

    def loadEntry(self, entry_id):
        if not self.is_open:
            return
        if entry_id is None:
            self.entryLoaded.emit(None)
            return
        try:
            entry = self.backend.getEntry(entry_id)
        except Exception:
            self.lock()
            self.operationFailed.emit('read_entry')
        else:
            self.entryLoaded.emit(entry)

    def saveEntry(self, entry_id, draft):
        if not self.is_open:
            return
        try:
            if entry_id is None:
                self.backend.addEntry(draft)
            else:
                self.backend.updateEntry(entry_id, draft)
        except invalidEntryError as error:
            self.validationFailed.emit(error.field)
        except vaultLockedError:
            self.lock()
        except Exception:
            self.operationFailed.emit('save_entry')
        else:
            self._revision += 1
            self.entriesChanged.emit()

    def deleteEntry(self, entry_id):
        if not self.is_open:
            return
        try:
            self.backend.deleteEntry(entry_id)
        except vaultLockedError:
            self.lock()
        except Exception:
            self.operationFailed.emit('delete_entry')
        else:
            self._revision += 1
            self.entriesChanged.emit()

    def generatePassword(self, length):
        if not self.is_open or self.generator is None:
            return
        try:
            password = self.generator(length)
        except Exception:
            self.operationFailed.emit('generate_password')
        else:
            self.passwordGenerated.emit(password)

    def recordActivity(self):
        if self.is_open:
            self.backend.recordActivity()

    def checkIdleLock(self):
        if self._open and (self.backend.lockIfIdle()
                           or self.backend.state is not vaultState.UNLOCKED):
            self._open = False
            self._generation += 1
            self.locked.emit()

    def lock(self):
        self._generation += 1
        self._open = False
        # Vault invalidates an in-progress unlock when locked.
        self.backend.lock()
        self.locked.emit()

    def beginClose(self):
        self._closing = True
        self.lock()

    def startAudit(self, engine_factory=AnalysisEngine):
        if not self.is_open or self.audit_worker is not None:
            return
        try:
            snapshot = AuditSnapshot(self.backend.entries(), self.backend.loadBreachStates())
        except vaultLockedError:
            self.lock()
            return
        except Exception:
            self.operationFailed.emit('audit')
            return
        self._audit_token = (self._generation, self._revision)
        self._audit_result = None
        self.audit_worker = AuditWorker(snapshot, engine_factory, self)
        self.audit_worker.succeeded.connect(self._auditSucceeded)
        self.audit_worker.finished.connect(self._auditFinished)
        self.auditBusyChanged.emit(True)
        self.audit_worker.start()

    def _auditSucceeded(self, result):
        self._audit_result = result

    def _auditFinished(self):
        worker = self.audit_worker
        self.audit_worker = None
        worker.deleteLater()
        result = self._audit_result
        self._audit_result = None
        current = (self._generation, self._revision)
        if self.is_open and not self._closing and self._audit_token == current:
            if result is None:
                self.operationFailed.emit('audit')
            else:
                report, pending = result
                try:
                    for entry_id, state in pending.items():
                        self.backend.saveBreachState(entry_id, state)
                except vaultLockedError:
                    self.lock()
                except Exception:
                    self.operationFailed.emit('audit')
                else:
                    self.reportReady.emit(display_report(report))
        self.auditBusyChanged.emit(False)
        if self._closing and not self.is_busy:
            self.readyToClose.emit()
