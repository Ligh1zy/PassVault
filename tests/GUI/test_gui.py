"""Headless integration checks for GUI ownership and lifecycle boundaries."""
import os
import sys
import time
from pathlib import Path

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))

import pytest
from PyQt6.QtWidgets import QApplication, QLineEdit
from gui.app import MainWindow
from gui.contracts import EntryDraft
from gui.demo import DemoVault
from vault.errors import vaultLockedError


@pytest.fixture(scope='module')
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(app, tmp_path):
    backend = DemoVault(
        tmp_path / 'gui-demo.sqlite3', kdf_parameters=(1, 8192, 1)
    )
    window = MainWindow(backend=backend)
    yield window
    window.close()
    app.processEvents()


def wait_for_worker(app, window):
    deadline = time.monotonic() + 3
    while window.session.worker is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(.001)
    assert window.session.worker is None


def open_demo(app, window):
    window.startUnlock('create', 'fictional-password')
    wait_for_worker(app, window)
    gitlab_id = window.session.backend.add_entry(EntryDraft(
        service='GitLab', username='student@example.com',
        password='demo-only', category='School'))
    mail_id = window.session.backend.add_entry(EntryDraft(
        service='Example Mail', username='student',
        password='example-only', category='Personal'))
    window.demo_ids = {'gitlab': gitlab_id, 'mail': mail_id}
    window.session.loadEntries()
    assert window.pages.currentWidget() is window.vault


def test_master_password_visibility_controls_reset(window):
    window.login.master.setText('fictional-password')
    window.login.showPassword.setChecked(True)
    assert window.login.master.echoMode() == QLineEdit.EchoMode.Normal
    window.login.clearPassword()
    assert window.login.master.echoMode() == QLineEdit.EchoMode.Password
    assert not window.login.master.text()

    window.setup.new_master.setText('fictional-password')
    window.setup.confirm_master.setText('fictional-password')
    window.setup.showPasswords.setChecked(True)
    assert window.setup.new_master.echoMode() == QLineEdit.EchoMode.Normal
    assert window.setup.confirm_master.echoMode() == QLineEdit.EchoMode.Normal
    window.setup.clearPasswords()
    assert window.setup.new_master.echoMode() == QLineEdit.EchoMode.Password
    assert window.setup.confirm_master.echoMode() == QLineEdit.EchoMode.Password
    assert not window.setup.new_master.text()
    assert not window.setup.confirm_master.text()


def test_filtered_selection_uses_id_and_summaries(app, window):
    open_demo(app, window)
    assert all(not hasattr(entry, 'password') for entry in window.vault.entries)
    window.vault.search.setText('student@example.com')
    assert len(window.vault.visible) == 1
    window.vault.table.selectRow(0)
    window.vault.edit_selected()
    assert window.editor.entryId == window.demo_ids['gitlab']
    window.editor.fields['service'].setText('Changed')
    window.saveEntry()
    assert window.session.backend.get_entry(window.demo_ids['gitlab']).service == 'Changed'
    assert window.session.backend.get_entry(window.demo_ids['mail']).service == 'Example Mail'


def test_failed_save_preserves_draft(app, window):
    open_demo(app, window)
    window.showEntry(window.demo_ids['mail'])
    window.editor.fields['service'].setText('Unsaved')
    def fail(*args):
        raise OSError('private backend details')
    window.session.backend.update_entry = fail
    window.saveEntry()
    assert window.editor.fields['service'].text() == 'Unsaved'
    assert 'private' not in window.editor.entry_message.text()
    assert window.pages.currentWidget() is window.editor


def test_lock_clears_views_and_clipboard(app, window):
    open_demo(app, window)
    window.showEntry(window.demo_ids['mail'])
    window.copyPassword('example-only')
    window.generatorDialog.setGeneratedPassword('temporary')
    window.session.lock()
    assert window.vault.table.rowCount() == 0
    assert not window.vault.entries
    assert window.editor.entryId is None
    assert not window.editor.fields['password'].text()
    assert not window.generatorDialog.password.text()
    assert not app.clipboard().text()
    assert window.pages.currentWidget() is window.login
    with pytest.raises(vaultLockedError):
        window.session.backend.list_summaries()


def test_late_unlock_does_not_reopen_views(app, window):
    window.startUnlock('unlock', 'fictional')
    window.session.lock()
    wait_for_worker(app, window)
    assert not window.session.is_open
    assert window.pages.currentWidget() is window.login
    with pytest.raises(vaultLockedError):
        window.session.backend.list_summaries()


def test_unlock_failure_and_duplicate_submission(app, window):
    window.session.backend.create('fictional-password')
    window.session.backend.lock()

    def fail(password):
        raise ValueError('secret error detail')
    window.session.backend.unlock = fail
    window.startUnlock('unlock', 'fictional')
    worker = window.session.worker
    window.startUnlock('unlock', 'second')
    assert window.session.worker is worker
    wait_for_worker(app, window)
    assert not window.session.is_open
    assert window.login.submit.isEnabled()
    assert 'secret' not in window.login.message.text()
    assert not window.login.master.text()


def test_generator_insertion_and_idle_lock(app, window):
    open_demo(app, window)
    window.session.generator = lambda length: 'x' * length
    window.session.generatePassword(20)
    window.generatorDialog.selectPassword()
    assert window.editor.fields['password'].text() == 'x' * 20
    window.session.backend._activity -= 301
    window.checkIdleLock()
    assert not window.session.is_open
    assert not window.editor.fields['password'].text()
