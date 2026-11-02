"""Milestone 2 UI prototype. Demo records live only until the window closes."""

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


class PassVaultWindow(QMainWindow):
    """Own the prototype screens and their shared, temporary demo entries."""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("PassVault — Milestone 2 prototype")
        self.resize(900, 600)
        # This list is the demo's only data store. Nothing is written to a database.
        self.entries = [
            dict(service="GitLab", username="student@example.com", password="demo-only",
                 category="School", notes="Example credential. Use fictional data only."),
            dict(service="Example Mail", username="student", password="example-only",
                 category="Personal", notes=""),
        ]
        root = QWidget()
        layout = QVBoxLayout(root)
        notice = QLabel("UI DEMO • No authentication, encryption, or saved storage. Use fictional data only.")
        notice.setWordWrap(True)
        layout.addWidget(notice)
        # Keep all screens in one window and display one at a time.
        self.pages = QStackedWidget()
        layout.addWidget(self.pages)
        self.setCentralWidget(root)
        # The first added page is visible initially. Build every screen before
        # handling user actions that navigate between them.
        self.make_login()
        self.make_setup()
        self.make_vault()
        self.make_editor()
        self.make_dashboard()
        self.refresh_entries()

    def page(self, title):
        """Register a screen and return it with its layout for adding controls."""
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel(title)
        heading.setStyleSheet("font-size: 24px; font-weight: bold; margin: 12px 0;")
        layout.addWidget(heading)
        self.pages.addWidget(page)
        return page, layout

    def make_login(self):
        """Build the unlock preview; opening the demo does not verify a password."""
        self.login, layout = self.page("Unlock your vault")
        layout.addWidget(QLabel("Master password"))
        self.master = password_field()
        layout.addWidget(self.master)
        layout.addWidget(QLabel("Authentication is not connected. Open the demo to preview the screens."))
        button("Open demo vault", self.open_demo, layout)
        button("First time? Set up a vault", lambda: self.pages.setCurrentWidget(self.setup), layout)
        layout.addStretch()

    def make_setup(self):
        """Build the first-run form with password and confirmation inputs."""
        self.setup, layout = self.page("Create a vault")
        form = QFormLayout()
        self.new_master = password_field()
        self.confirm_master = password_field()
        form.addRow("Master password (12+ characters)", self.new_master)
        form.addRow("Confirm master password", self.confirm_master)
        layout.addLayout(form)
        self.setup_message = QLabel("")
        layout.addWidget(self.setup_message)
        button("Preview vault setup", self.preview_setup, layout)
        button("Back to unlock", lambda: self.pages.setCurrentWidget(self.login), layout)
        layout.addStretch()

    def preview_setup(self):
        """Validate the form only; no vault or master-password record is created."""
        if len(self.new_master.text()) < 12:
            self.setup_message.setText("Enter at least 12 characters.")
        elif self.new_master.text() != self.confirm_master.text():
            self.setup_message.setText("The passwords do not match.")
        else:
            self.setup_message.clear()
            self.open_demo()

    def open_demo(self):
        """Clear the master-password inputs and navigate to the demo entries."""
        self.master.clear()
        self.new_master.clear()
        self.confirm_master.clear()
        self.pages.setCurrentWidget(self.vault_page)

    def make_vault(self):
        """Build navigation, live filters, and the read-only credential table."""
        self.vault_page, layout = self.page("Your vault")
        navigation = QHBoxLayout()
        button("Add entry", lambda: self.edit_entry(), navigation)
        button("Password generator", self.show_generator, navigation)
        button("Security dashboard", lambda: self.pages.setCurrentWidget(self.dashboard), navigation)
        button("Lock", self.lock, navigation)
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
        self.table.cellDoubleClicked.connect(lambda row, col: self.edit_entry(self.visible[row]))
        layout.addWidget(self.table)
        self.count = QLabel()
        layout.addWidget(self.count)
        button("View / edit selected entry", self.edit_selected, layout)

    def refresh_entries(self):
        """Rebuild category choices and table rows from the current demo data."""
        selected = self.category.currentText()
        # Rebuilding the combo box emits change signals; suppress them here to
        # avoid recursively calling this method while the options are incomplete.
        self.category.blockSignals(True)
        self.category.clear()
        self.category.addItems(["All categories"] + sorted({e["category"] for e in self.entries if e["category"]}))
        # Keep the selected category, or return to All if that category vanished.
        self.category.setCurrentIndex(max(0, self.category.findText(selected)))
        self.category.blockSignals(False)
        query = self.search.text().casefold()
        category = self.category.currentText()
        # Keep references to the original dictionaries so filtered row selection
        # edits the correct entry, rather than using an index into the full list.
        self.visible = [e for e in self.entries
                        if query in (e["service"] + " " + e["username"]).casefold()
                        and (category == "All categories" or e["category"] == category)]
        self.table.setRowCount(len(self.visible))
        for row, entry in enumerate(self.visible):
            for column, key in enumerate(("service", "username", "category")):
                self.table.setItem(row, column, QTableWidgetItem(entry[key]))
        self.count.setText(f"{len(self.visible)} entries shown" if self.visible else "No matching entries. Add an entry or change your filters.")

    def edit_selected(self):
        """Open the selected row, doing nothing when no row is selected."""
        row = self.table.currentRow()
        if row >= 0:
            self.edit_entry(self.visible[row])

    def make_editor(self):
        """Build a shared form for viewing, adding, and editing credentials."""
        self.editor, layout = self.page("Entry details")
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
        self.notes = QTextEdit()
        form.addRow("Notes", self.notes)
        layout.addLayout(form)
        self.entry_message = QLabel()
        layout.addWidget(self.entry_message)
        actions = QHBoxLayout()
        button("Save demo entry", self.save_entry, actions)
        self.delete_button = button("Delete", self.delete_entry, actions)
        button("Cancel", self.close_editor, actions)
        layout.addLayout(actions)

    def edit_entry(self, entry=None):
        """Populate the editor; None selects add mode instead of edit mode."""
        # Input widgets hold draft values. The original entry changes only on save.
        self.editing = entry
        self.reveal.setChecked(False)
        for key, field in self.fields.items():
            field.setText(entry[key] if entry else "")
        self.notes.setPlainText(entry["notes"] if entry else "")
        self.entry_message.clear()
        self.delete_button.setEnabled(entry is not None)
        self.pages.setCurrentWidget(self.editor)

    def close_editor(self):
        """Discard form contents and return to the list without saving them."""
        for field in self.fields.values():
            field.clear()
        self.notes.clear()
        self.reveal.setChecked(False)
        self.editing = None
        self.pages.setCurrentWidget(self.vault_page)

    def save_entry(self):
        """Validate required fields, then add or update an in-memory entry."""
        data = {key: field.text() for key, field in self.fields.items()}
        # Trim labels only: whitespace may be intentional in a password.
        data["service"] = data["service"].strip()
        data["category"] = data["category"].strip()
        data["notes"] = self.notes.toPlainText()
        if not data["service"] or not data["password"]:
            self.entry_message.setText("Service and password are required.")
            return
        if self.editing is None:
            self.entries.append(data)
        else:
            self.editing.update(data)
        self.refresh_entries()
        self.close_editor()

    def delete_entry(self):
        """Ask for confirmation before removing the entry currently being edited."""
        if QMessageBox.question(self, "Delete entry", "Delete this demo entry?") == QMessageBox.StandardButton.Yes:
            # Compare identity so another entry with identical values is retained.
            self.entries = [entry for entry in self.entries if entry is not self.editing]
            self.refresh_entries()
            self.close_editor()

    def show_generator(self):
        """Show the planned generator controls in a modal preview dialog."""
        dialog = QDialog(self)
        dialog.setWindowTitle("Password generator")
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel("Length"))
        length = QSpinBox()
        length.setRange(12, 128)
        length.setValue(20)
        layout.addWidget(length)
        layout.addWidget(QLabel("Uppercase, lowercase, digits, and symbols"))
        layout.addWidget(QLabel("Generation will be connected to the vault module."))
        generate = button("Generate password", lambda: None, layout)
        # Enable this action once the vault module provides password generation.
        generate.setEnabled(False)
        button("Close", dialog.accept, layout)
        dialog.exec()

    def make_dashboard(self):
        """Show unchecked audit states until the analysis module is connected."""
        self.dashboard, layout = self.page("Security dashboard")
        layout.addWidget(QLabel("Audit status: Not run"))
        for label in ("Weak passwords", "Reused passwords", "Breached passwords"):
            layout.addWidget(QLabel(f"{label}: Not checked"))
        explanation = QLabel("Security analysis is not connected yet. Unknown breach results are not marked safe.")
        explanation.setWordWrap(True)
        layout.addWidget(explanation)
        audit = button("Run security audit", lambda: None, layout)
        audit.setEnabled(False)
        button("Back to vault", lambda: self.pages.setCurrentWidget(self.vault_page), layout)
        layout.addStretch()

    def lock(self):
        """Return to login for the demo; this is not a cryptographic vault lock."""
        # Demo records remain in memory. Only editor contents and search are cleared.
        self.close_editor()
        self.search.clear()
        self.pages.setCurrentWidget(self.login)


def run():
    """Create the window and run Qt's event loop until the application exits."""
    app = QApplication.instance() or QApplication([])
    window = PassVaultWindow()
    window.show()
    return app.exec()
