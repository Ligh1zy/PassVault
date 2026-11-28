from PyQt6.QtCore import pyqtSignal
from vault.models import entryDraft
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFormLayout, QHBoxLayout,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QSpinBox,
    QStackedWidget, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout,
    QWidget, QAbstractItemView, QHeaderView,
)


def button(text, action, layout):
    """Add a button to a layout and connect its click signal to a callback."""
    widget = QPushButton(text)
    widget.clicked.connect(action)
    layout.addWidget(widget)
    return widget


def password_field():
    """Create a masked input; masking hides text on screen, not in memory."""
    field = QLineEdit()
    field.setEchoMode(QLineEdit.EchoMode.Password)
    return field


def set_password_visibility(visible, *fields):
    """Apply one show/hide control to one or more password fields."""
    mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
    for field in fields:
        field.setEchoMode(mode)


class Page(QWidget):
    def __init__(self, title):
        super().__init__()
        self.layout = QVBoxLayout(self)
        self.layout.addWidget(QLabel(title))

class LoginView(Page):
    unlockRequested = pyqtSignal(str)
    setupRequested = pyqtSignal()

    def __init__(self):
        super().__init__("Unlock your vault")
        self.master = password_field()
        self.layout.addWidget(self.master)
        self.showPassword = QCheckBox("Show password")
        self.showPassword.toggled.connect(
            lambda visible: set_password_visibility(visible, self.master)
        )
        self.layout.addWidget(self.showPassword)
        self.message = QLabel()
        self.layout.addWidget(self.message)
        self.submit = button("Unlock vault", lambda: self.unlockRequested.emit(self.master.text()), self.layout)
        self.setupButton = button("First time? Set up a vault", self.setupRequested.emit, self.layout)

    def setBusy(self, busy):
        self.submit.setEnabled(not busy)
        self.setupButton.setEnabled(not busy)
        self.master.setEnabled(not busy)
        self.showPassword.setEnabled(not busy)

    def showError(self, message):
        self.message.setText(message)

    def clearPassword(self):
        self.showPassword.setChecked(False)
        self.master.clear()


class FirstRunSetupScreen(Page):
    createRequested = pyqtSignal(str)
    backRequested = pyqtSignal()

    def __init__(self):
        super().__init__("Create a vault")
        form = QFormLayout()
        self.new_master = password_field()
        self.confirm_master = password_field()
        form.addRow("Master password (12+ characters)", self.new_master)
        form.addRow("Confirm password", self.confirm_master)
        self.layout.addLayout(form)
        self.showPasswords = QCheckBox("Show passwords")
        self.showPasswords.toggled.connect(
            lambda visible: set_password_visibility(
                visible, self.new_master, self.confirm_master
            )
        )
        self.layout.addWidget(self.showPasswords)
        self.layout.addWidget(QLabel("A forgotten master password cannot be recovered."))
        self.message = QLabel()
        self.layout.addWidget(self.message)
        self.submit = button("Preview vault setup", self.submitRequest, self.layout)
        self.back = button("Back to unlock", self.backRequested.emit, self.layout)

    def submitRequest(self):
        if len(self.new_master.text()) < 12:
            self.showError("Enter at least 12 characters.")
        elif self.new_master.text() != self.confirm_master.text():
            self.showError("The passwords do not match.")
        else:
            self.showError("")
            self.createRequested.emit(self.new_master.text())

    def setBusy(self, busy):
        for widget in (
            self.submit,
            self.back,
            self.new_master,
            self.confirm_master,
            self.showPasswords,
        ):
            widget.setEnabled(not busy)

    def showError(self, message):
        self.message.setText(message)

    def clearPasswords(self):
        self.showPasswords.setChecked(False)
        self.new_master.clear()
        self.confirm_master.clear()

class VaultListView(Page):
    entrySelected = pyqtSignal(str)
    addRequested = pyqtSignal()
    generatorRequested = pyqtSignal()
    dashboardRequested = pyqtSignal()
    lockRequested = pyqtSignal()

    def __init__(self):
        """Build navigation, live filters, and the read-only credential table."""
        super().__init__("Your vault")
        layout = self.layout
        self.entries = []
        self.visible = []
        navigation = QHBoxLayout()
        button("Add entry", self.addRequested.emit, navigation)
        button("Password generator", self.generatorRequested.emit, navigation)
        button("Security dashboard", self.dashboardRequested.emit, navigation)
        button("Lock", self.lockRequested.emit, navigation)
        layout.addLayout(navigation)
        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search service or username")
        self.search.setAccessibleName("Search service or username")
        # Qt signals update the displayed rows as the user changes either filter.
        self.search.textChanged.connect(self.refresh_entries)
        filters.addWidget(self.search)
        self.category = QComboBox()
        self.category.setAccessibleName("Filter by category")
        self.category.addItem("All categories")
        self.category.currentTextChanged.connect(self.refresh_entries)
        filters.addWidget(self.category)
        layout.addLayout(filters)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Service", "Username", "Category"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        # All edits go through the details form so required fields are validated.
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.cellDoubleClicked.connect(lambda row, col: self.entrySelected.emit(self.visible[row].id))
        layout.addWidget(self.table)
        self.count = QLabel()
        layout.addWidget(self.count)
        button("View / edit selected entry", self.edit_selected, layout)

    def refresh_entries(self):
        """Rebuild category choices and table rows from the current vault summaries."""
        selected = self.category.currentText()
        # Rebuilding the combo box emits change signals; suppress them here to
        # avoid recursively calling this method while the options are incomplete.
        self.category.blockSignals(True)
        self.category.clear()
        self.category.addItems(["All categories"] + sorted({e.category for e in self.entries if e.category}))
        # Keep the selected category, or return to All if that category vanished.
        self.category.setCurrentIndex(max(0, self.category.findText(selected)))
        self.category.blockSignals(False)
        query = self.search.text().casefold()
        category = self.category.currentText()
        # Keep references to the original dictionaries so filtered row selection
        # edits the correct entry, rather than using an index into the full list.
        self.visible = [e for e in self.entries
                        if query in (e.service + " " + e.username).casefold()
                        and (category == "All categories" or e.category == category)]
        self.table.setRowCount(len(self.visible))
        for row, entry in enumerate(self.visible):
            for column, key in enumerate(("service", "username", "category")):
                self.table.setItem(row, column, QTableWidgetItem(getattr(entry, key)))
        self.count.setText(f"{len(self.visible)} entries shown" if self.visible else "No matching entries. Add an entry or change your filters.")

    def edit_selected(self):
        """Open the selected row, doing nothing when no row is selected."""
        row = self.table.currentRow()
        if row >= 0:
            self.entrySelected.emit(self.visible[row].id)

    def displayEntries(self, entries):
        self.entries = list(entries)
        self.refresh_entries()

    def clearEntries(self):
        self.entries = []
        self.search.clear()
        self.refresh_entries()

class CredentialDetailView(Page):
    saveRequested = pyqtSignal()
    deleteRequested = pyqtSignal(str)
    cancelRequested = pyqtSignal()
    copyRequested = pyqtSignal(str)
    generatorRequested = pyqtSignal()
    passwordChanged = pyqtSignal(str)

    def __init__(self):
        """Build a shared form for viewing, adding, and editing credentials."""
        super().__init__("Entry details")
        layout = self.layout
        self.entryId = None
        form = QFormLayout()
        self.fields = {}
        for key in ("service", "username", "password", "category"):
            field = password_field() if key == "password" else QLineEdit()
            self.fields[key] = field
            form.addRow(key.capitalize() + (" *" if key in ("service", "password") else ""), field)
        self.reveal = QCheckBox("Show password")
        self.reveal.toggled.connect(lambda checked: self.fields["password"].setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password))
        form.addRow("", self.reveal)
        button("Copy password", lambda: self.copyRequested.emit(self.fields["password"].text()), layout)
        button("Generate password", self.generatorRequested.emit, layout)
        self.strength = QLabel("Strength: Not checked")
        layout.addWidget(self.strength)
        self.fields["password"].textChanged.connect(self.passwordChanged.emit)
        self.notes = QTextEdit()
        form.addRow("Notes", self.notes)
        layout.addLayout(form)
        self.entry_message = QLabel()
        layout.addWidget(self.entry_message)
        actions = QHBoxLayout()
        button("Save entry", self.saveRequested.emit, actions)
        self.delete_button = button("Delete", self.requestDelete, actions)
        button("Cancel", self.cancelRequested.emit, actions)
        layout.addLayout(actions)

    def displayEntry(self, entry):
        self.clearSensitiveData()
        if entry is not None:
            self.entryId = entry.id
            for key, field in self.fields.items():
                field.setText(getattr(entry, key))
            self.notes.setPlainText(entry.notes)
        self.delete_button.setEnabled(entry is not None)

    def collectDraft(self):
        return entryDraft(service=self.fields["service"].text().strip(),
                          username=self.fields["username"].text(),
                          password=self.fields["password"].text(),
                          category=self.fields["category"].text().strip(),
                          notes=self.notes.toPlainText())

    def setGeneratedPassword(self, password):
        self.fields["password"].setText(password)

    def clearSensitiveData(self):
        self.entryId = None
        for field in self.fields.values():
            field.clear()
        self.notes.clear()
        self.reveal.setChecked(False)
        self.entry_message.clear()
        self.strength.setText("Strength: Not checked")
        self.delete_button.setEnabled(False)

    def requestDelete(self):
        if self.entryId and QMessageBox.question(self, "Delete entry", "Delete this entry?") == QMessageBox.StandardButton.Yes:
            self.deleteRequested.emit(self.entryId)

class PasswordGeneratorDialog(QDialog):
    generationRequested = pyqtSignal(int)
    passwordSelected = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Password generator")
        layout = QVBoxLayout(self)
        self.length = QSpinBox()
        self.length.setRange(12, 128)
        self.length.setValue(20)
        layout.addWidget(self.length)
        self.password = password_field()
        self.password.setReadOnly(True)
        layout.addWidget(self.password)
        layout.addWidget(QLabel("Generation requires a connected generator."))
        self.generate = button("Generate", lambda: self.generationRequested.emit(self.length.value()), layout)
        self.generate.setEnabled(False)
        self.use = button("Use password", self.selectPassword, layout)
        self.use.setEnabled(False)
        button("Close", self.reject, layout)
        self.finished.connect(self.clearPassword)

    def setGeneratedPassword(self, password):
        self.password.setText(password)
        self.use.setEnabled(bool(password))

    def selectPassword(self):
        self.passwordSelected.emit(self.password.text())
        self.accept()

    def clearPassword(self):
        self.password.clear()
        self.use.setEnabled(False)


class SecurityDashboard(Page):
    auditRequested = pyqtSignal()
    entrySelected = pyqtSignal(str)
    backRequested = pyqtSignal()

    def __init__(self):
        super().__init__("Security dashboard")
        self.status = QLabel()
        self.layout.addWidget(self.status)
        self.findings = QTableWidget(0, 2)
        self.findings.setHorizontalHeaderLabels(["Entry", "Finding"])
        self.findings.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.findings.cellDoubleClicked.connect(self.selectEntry)
        self.layout.addWidget(self.findings)
        self.audit = button("Run security audit", self.auditRequested.emit, self.layout)
        self.audit.setEnabled(False)
        button("Back to vault", self.backRequested.emit, self.layout)
        self.clearReport()

    def displayReport(self, report):
        self.clearReport()
        self.status.setText(report.status)
        self.entryIds = [finding.entry_id for finding in report.findings]
        self.findings.setRowCount(len(report.findings))
        for row, finding in enumerate(report.findings):
            self.findings.setItem(row, 0, QTableWidgetItem(finding.service or finding.entry_id))
            self.findings.setItem(row, 1, QTableWidgetItem(finding.message))

    def selectEntry(self, row, column):
        self.entrySelected.emit(self.entryIds[row])

    def clearReport(self):
        self.entryIds = []
        self.findings.setRowCount(0)
        self.status.setText("Audit not run. Weak, reused, and breached passwords: Not checked.")
