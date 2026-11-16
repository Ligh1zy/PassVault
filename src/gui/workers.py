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
