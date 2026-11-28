"""Background lifecycle operations. Workers never touch widgets."""
from PyQt6.QtCore import QThread, pyqtSignal


class UnlockWorker(QThread):
    succeeded = pyqtSignal()
    failed = pyqtSignal(object)

    def __init__(self, backend, operation, password, parent=None):
        super().__init__(parent)
        if operation not in ('create', 'unlock'):
            raise ValueError('Unsupported lifecycle operation')
        self.backend = backend
        self.operation = operation
        self._password = password

    def run(self):
        try:
            getattr(self.backend, self.operation)(self._password)
        except Exception as error:
            self.failed.emit(error)
        else:
            self.succeeded.emit()
        finally:
            self._password = ''


class AuditWorker(QThread):
    """Run the engine on an isolated snapshot; never access the live vault."""
    succeeded = pyqtSignal(object)
    failed = pyqtSignal()

    def __init__(self, snapshot, engine_factory, parent=None):
        super().__init__(parent)
        self.snapshot = snapshot
        self.engine_factory = engine_factory

    def run(self):
        try:
            engine = self.engine_factory(self.snapshot)
            report = engine.generate_report()
            self.succeeded.emit((report, dict(self.snapshot.pending)))
        except Exception:
            self.failed.emit()
        finally:
            self.snapshot.clear()
