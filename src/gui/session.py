"""Qt-facing session adapter for the Vault module.

This class owns asynchronous unlock state and translates the synchronous Vault
interface into signals. It contains no widgets and performs no navigation.
"""
from PyQt6.QtCore import QObject, pyqtSignal

from .workers import UnlockWorker


class VaultSession(QObject):
    busyChanged = pyqtSignal(bool)
    unlocked = pyqtSignal()
    unlockFailed = pyqtSignal(object)
    locked = pyqtSignal()
    entriesLoaded = pyqtSignal(object)
    entryLoaded = pyqtSignal(object)
    entriesChanged = pyqtSignal()
    operationFailed = pyqtSignal(str)
    passwordGenerated = pyqtSignal(str)
    readyToClose = pyqtSignal()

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

    @property
    def is_open(self):
        return self._open

    @property
    def is_busy(self):
        return self.worker is not None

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
        if self._closing:
            self.readyToClose.emit()

    def loadEntries(self):
        if not self._open:
            return
        try:
            entries = self.backend.list_summaries()
        except Exception:
            self.lock()
            self.operationFailed.emit('read_vault')
        else:
            self.entriesLoaded.emit(entries)

    def loadEntry(self, entry_id):
        if not self._open:
            return
        if entry_id is None:
            self.entryLoaded.emit(None)
            return
        try:
            entry = self.backend.get_entry(entry_id)
        except Exception:
            self.lock()
            self.operationFailed.emit('read_entry')
        else:
            self.entryLoaded.emit(entry)

    def saveEntry(self, entry_id, draft):
        if not self._open:
            return
        try:
            if entry_id is None:
                self.backend.add_entry(draft)
            else:
                self.backend.update_entry(entry_id, draft)
        except Exception:
            self.operationFailed.emit('save_entry')
        else:
            self.entriesChanged.emit()

    def deleteEntry(self, entry_id):
        if not self._open:
            return
        try:
            self.backend.delete_entry(entry_id)
        except Exception:
            self.operationFailed.emit('delete_entry')
        else:
            self.entriesChanged.emit()

    def generatePassword(self, length):
        if not self._open or self.generator is None:
            return
        try:
            password = self.generator(length)
        except Exception:
            self.operationFailed.emit('generate_password')
        else:
            self.passwordGenerated.emit(password)

    def recordActivity(self):
        if self._open:
            self.backend.record_activity()

    def checkIdleLock(self):
        if self._open and self.backend.lock_if_idle():
            self._open = False
            self._generation += 1
            self.locked.emit()

    def lock(self):
        self._generation += 1
        self._open = False
        # Avoid racing lock() against create()/unlock() in the worker thread.
        # A stale worker locks the backend itself when it finishes.
        if self.worker is None:
            self.backend.lock()
        self.locked.emit()

    def beginClose(self):
        self._closing = True
        self.lock()
