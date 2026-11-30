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
from vault.models import entryDraft as EntryDraft
from vault import vault, crypto
from storage.repository import SQLiteRepository
from vault.errors import vaultLockedError


@pytest.fixture(scope='module')
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(app, tmp_path, monkeypatch):
    monkeypatch.setattr(crypto, 'calibrateKDF', lambda: crypto.kdfParameters(1, 19456, 1))
    backend = vault(SQLiteRepository(tmp_path / 'gui.sqlite3'))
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
    gitlab_id = window.session.backend.addEntry(EntryDraft(
        service='GitLab', username='student@example.com',
        password='demo-only', category='School')).id
    mail_id = window.session.backend.addEntry(EntryDraft(
        service='Example Mail', username='student',
        password='example-only', category='Personal')).id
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
    assert window.session.backend.getEntry(window.demo_ids['gitlab']).service == 'Changed'
    assert window.session.backend.getEntry(window.demo_ids['mail']).service == 'Example Mail'


def test_failed_save_preserves_draft(app, window):
    open_demo(app, window)
    window.showEntry(window.demo_ids['mail'])
    window.editor.fields['service'].setText('Unsaved')
    def fail(*args):
        raise OSError('private backend details')
    window.session.backend.updateEntry = fail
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
        window.session.backend.listSummaries()


def test_late_unlock_does_not_reopen_views(app, window):
    window.startUnlock('unlock', 'fictional')
    window.session.lock()
    wait_for_worker(app, window)
    assert not window.session.is_open
    assert window.pages.currentWidget() is window.login
    with pytest.raises(vaultLockedError):
        window.session.backend.listSummaries()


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
    window.session.backend.last_activity -= 301
    window.checkIdleLock()
    assert not window.session.is_open
    assert not window.editor.fields['password'].text()


def test_setup_and_vault_draft_validation(app, window):
    assert window.pages.currentWidget() is window.setup
    open_demo(app, window)
    window.session.loadEntry(None)
    window.editor.fields['service'].setText('Example')
    window.editor.fields['password'].setText('   ')
    assert isinstance(window.editor.collectDraft(), EntryDraft)
    window.saveEntry()
    assert 'Password' in window.editor.entry_message.text()
    assert window.editor.fields['password'].text() == '   '


def test_reopen_real_vault_database(app, window):
    open_demo(app, window)
    original = window.session.backend
    entry_id = window.demo_ids['mail']
    original.lock()
    reopened = vault(SQLiteRepository(original.repository.db_path))
    other = MainWindow(backend=reopened)
    try:
        assert other.pages.currentWidget() is other.login
        other.startUnlock('unlock', 'fictional-password')
        wait_for_worker(app, other)
        other.showEntry(entry_id)
        assert other.editor.fields['service'].text() == 'Example Mail'
    finally:
        other.close()
        app.processEvents()


def test_lock_during_real_unlock_cancels_publication(app, window, monkeypatch):
    import threading
    from vault.models import vaultState

    backend = window.session.backend
    backend.create('fictional-password')
    backend.lock()
    entered = threading.Event()
    release = threading.Event()
    derive = crypto.deriveKey

    def delayed(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        return derive(*args, **kwargs)

    monkeypatch.setattr(crypto, 'deriveKey', delayed)
    window.startUnlock('unlock', 'fictional-password')
    try:
        assert entered.wait(3)
        window.session.lock()
        assert backend.state is vaultState.SEALED
    finally:
        release.set()
        wait_for_worker(app, window)
    assert backend.state is vaultState.SEALED
    assert not window.session.is_open
    assert window.pages.currentWidget() is window.login


def test_backend_lock_is_reflected_in_gui(app, window):
    open_demo(app, window)
    window.showEntry(window.demo_ids['mail'])
    window.session.backend.lock()
    window.checkIdleLock()
    assert window.pages.currentWidget() is window.login
    assert not window.editor.fields['password'].text()


@pytest.mark.parametrize('query,services', [
    ('gitlab', {'GitLab'}), ('GITLAB', {'GitLab'}),
    ('STUDENT@EXAMPLE.COM', {'GitLab'}), ('student', {'GitLab', 'Example Mail'}),
    ('no-such-account', set()), ('', {'GitLab', 'Example Mail'}),
])
def test_tc12_live_search(app, window, query, services):
    open_demo(app, window)
    window.vault.search.setText('initial-no-match')
    window.vault.search.setText(query)
    assert {e.service for e in window.vault.visible} == services
    assert window.vault.table.rowCount() == len(services)
    if not services:
        assert 'No matching entries' in window.vault.count.text()


def test_tc13_category_intersection_and_refresh(app, window):
    open_demo(app, window)
    window.session.backend.addEntry(EntryDraft(
        service='Campus Portal', username='campus-user', password='sample-only',
        category='School'))
    window.session.loadEntries()
    window.vault.category.setCurrentText('School')
    assert {e.service for e in window.vault.visible} == {'GitLab', 'Campus Portal'}
    window.vault.search.setText('Campus')
    assert [e.service for e in window.vault.visible] == ['Campus Portal']
    window.vault.category.setCurrentText('Personal')
    assert not window.vault.visible
    window.vault.search.clear()
    assert [e.service for e in window.vault.visible] == ['Example Mail']
    window.showEntry(window.demo_ids['mail'])
    window.editor.fields['category'].setText('School')
    window.saveEntry()
    assert window.vault.category.currentText() == 'All categories'
    assert window.vault.category.findText('Personal') == -1
    assert len(window.vault.visible) == 3


def test_tc11_gui_crud_and_delete_confirmation(app, window, monkeypatch):
    from PyQt6.QtWidgets import QMessageBox
    open_demo(app, window)
    window.vault.addRequested.emit()
    assert window.pages.currentWidget() is window.editor
    values = dict(service="O'Brien'); DROP TABLE Entry; --", username='new-user',
                  password='fictional-secret', category='Work')
    for field, value in values.items():
        window.editor.fields[field].setText(value)
    window.editor.notes.setPlainText('Fictional notes\nsecond line')
    window.editor.saveRequested.emit()
    assert window.pages.currentWidget() is window.vault
    created = next(e for e in window.vault.entries if e.service == values['service'])
    window.showEntry(created.id)
    assert window.editor.fields['password'].echoMode() == QLineEdit.EchoMode.Password
    for field, value in values.items():
        assert window.editor.fields[field].text() == value
    assert window.editor.notes.toPlainText() == 'Fictional notes\nsecond line'
    window.editor.fields['password'].setText('replacement-secret')
    window.editor.notes.setPlainText('updated notes')
    window.editor.saveRequested.emit()
    window.showEntry(created.id)
    assert window.editor.fields['password'].text() == 'replacement-secret'
    assert window.editor.notes.toPlainText() == 'updated notes'
    monkeypatch.setattr(QMessageBox, 'question', lambda *a: QMessageBox.StandardButton.No)
    window.editor.requestDelete()
    assert window.session.backend.getEntry(created.id).service == values['service']
    monkeypatch.setattr(QMessageBox, 'question', lambda *a: QMessageBox.StandardButton.Yes)
    window.editor.requestDelete()
    assert window.pages.currentWidget() is window.vault
    assert {e.id for e in window.vault.entries} == set(window.demo_ids.values())


def test_tc14_updates_and_deletes_survive_reopen(app, window):
    open_demo(app, window)
    window.showEntry(window.demo_ids['gitlab'])
    window.editor.fields['service'].setText('Updated service')
    window.editor.fields['password'].setText('updated-password')
    window.editor.fields['category'].setText('Work')
    window.editor.notes.setPlainText('persisted notes')
    window.saveEntry()
    window.session.deleteEntry(window.demo_ids['mail'])
    path = window.session.backend.repository.db_path
    window.close()
    reopened = MainWindow(backend=vault(SQLiteRepository(path)))
    try:
        assert reopened.pages.currentWidget() is reopened.login
        reopened.startUnlock('unlock', 'fictional-password')
        wait_for_worker(app, reopened)
        assert [e.id for e in reopened.vault.entries] == [window.demo_ids['gitlab']]
        reopened.showEntry(window.demo_ids['gitlab'])
        assert reopened.editor.fields['service'].text() == 'Updated service'
        assert reopened.editor.fields['password'].text() == 'updated-password'
        assert reopened.editor.fields['category'].text() == 'Work'
        assert reopened.editor.notes.toPlainText() == 'persisted notes'
        data = path.read_bytes()
        assert b'updated-password' not in data
        assert b'persisted notes' not in data
    finally:
        reopened.close()
        app.processEvents()


def test_tc15_cancel_navigation_and_unrelated_clipboard(app, window):
    open_demo(app, window)
    window.showEntry(window.demo_ids['mail'])
    window.editor.fields['service'].setText('unsaved change')
    window.editor.cancelRequested.emit()
    assert window.pages.currentWidget() is window.vault
    window.showEntry(window.demo_ids['mail'])
    assert window.editor.fields['service'].text() == 'Example Mail'
    window.showDashboard()
    assert window.pages.currentWidget() is window.dashboard
    window.dashboard.backRequested.emit()
    assert window.pages.currentWidget() is window.vault
    window.copyPassword('example-only')
    app.clipboard().setText('unrelated text')
    window.session.lock()
    assert app.clipboard().text() == 'unrelated text'
    window.copyPassword('must-not-copy-while-locked')
    assert app.clipboard().text() == 'unrelated text'
    app.clipboard().clear()


def test_tc14_persistence_in_separate_python_process(app, window):
    import subprocess

    open_demo(app, window)
    window.showEntry(window.demo_ids['gitlab'])
    window.editor.fields['service'].setText('Persisted update')
    window.saveEntry()
    window.session.deleteEntry(window.demo_ids['mail'])
    path = window.session.backend.repository.db_path
    window.close()
    script = '''
import sys
from storage.repository import SQLiteRepository
from vault import vault
backend = vault(SQLiteRepository(sys.argv[1]))
backend.unlock('fictional-password')
entries = backend.listSummaries()
assert len(entries) == 1
assert entries[0].id == sys.argv[2]
assert entries[0].service == 'Persisted update'
assert backend.getEntry(entries[0].id).password == 'demo-only'
backend.lock()
'''
    environment = os.environ.copy()
    environment['PYTHONPATH'] = str(Path(__file__).resolve().parents[2] / 'src')
    result = subprocess.run(
        [sys.executable, '-c', script, str(path), window.demo_ids['gitlab']],
        env=environment, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr


def wait_for_audit(app, window):
    deadline = time.monotonic() + 5
    while window.session.audit_worker is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(.001)
    assert window.session.audit_worker is None


def test_analysis_updates_strength_and_persists_report(app, window):
    from analysis.analysis_engine import AnalysisEngine
    from analysis.report_models import AuditStatus, BreachResult, BreachStatus

    class OfflineClient:
        def check_password(self, password):
            return BreachResult(BreachStatus.BREACHED, 7, AuditStatus.OK,
                                '2026-11-28T12:00:00+00:00')

    open_demo(app, window)
    assert window.dashboard.audit.isEnabled()
    window.session.loadEntry(window.demo_ids['gitlab'])
    assert 'Not checked' not in window.editor.strength.text()
    reports = []
    window.session.reportReady.connect(reports.append)
    window.session.startAudit(lambda snapshot: AnalysisEngine(snapshot, breach_client=OfflineClient()))
    wait_for_audit(app, window)
    assert len(reports) == 1
    assert 'breached: 2' in window.dashboard.status.text()
    assert window.dashboard.findings.rowCount() == 2
    assert len(window.session.backend.loadBreachStates()) == 2


@pytest.mark.parametrize('invalidate', ['lock', 'edit', 'reopen', 'close', 'idle', 'add', 'delete'])
def test_stale_audit_cannot_display_or_persist(app, window, invalidate):
    import threading
    from analysis.report_aggregator import ReportAggregator

    entered, release = threading.Event(), threading.Event()

    class DelayedEngine:
        def __init__(self, snapshot):
            self.snapshot = snapshot

        def generate_report(self):
            entry = self.snapshot.entries()[0]
            entered.set()
            assert release.wait(3)
            self.snapshot.saveBreachState(entry.id, {'status': 'CLEAN'})
            return ReportAggregator.build_report([])

    open_demo(app, window)
    reports = []
    window.session.reportReady.connect(reports.append)
    window.session.startAudit(DelayedEngine)
    try:
        assert entered.wait(3)
        if invalidate == 'edit':
            window.session.saveEntry(window.demo_ids['gitlab'], EntryDraft(
                service='GitLab', password='changed-password'))
        elif invalidate == 'close':
            window.session.beginClose()
        elif invalidate == 'idle':
            window.session.backend.last_activity = float('-inf')
            window.session.checkIdleLock()
        elif invalidate == 'add':
            window.session.saveEntry(None, EntryDraft(service='New', password='new-password'))
        elif invalidate == 'delete':
            window.session.deleteEntry(window.demo_ids['gitlab'])
        else:
            window.session.lock()
            if invalidate == 'reopen':
                window.startUnlock('unlock', 'fictional-password')
                wait_for_worker(app, window)
    finally:
        release.set()
        wait_for_audit(app, window)
    assert not reports
    backend = window.session.backend
    if not window.session.is_open:
        backend.unlock('fictional-password')
    assert backend.loadBreachStates() == {}


def test_audit_failure_restores_button(app, window):
    class FailingEngine:
        def __init__(self, snapshot):
            pass

        def generate_report(self):
            raise OSError('private details')

    open_demo(app, window)
    window.session.startAudit(FailingEngine)
    wait_for_audit(app, window)
    assert window.dashboard.audit.isEnabled()
    assert 'Unable' in window.dashboard.status.text()
    assert 'private' not in window.dashboard.status.text()


def test_partial_audit_is_unknown_and_can_be_retried(app, window):
    from analysis.analysis_engine import AnalysisEngine
    from analysis.report_models import AuditStatus, BreachResult, BreachStatus

    class UnavailableClient:
        def check_password(self, password):
            return BreachResult(BreachStatus.UNKNOWN, None, AuditStatus.INCOMPLETE, '')

    open_demo(app, window)
    window.session.startAudit(lambda snapshot: AnalysisEngine(snapshot, breach_client=UnavailableClient()))
    wait_for_audit(app, window)
    assert 'Partial audit' in window.dashboard.status.text()
    assert 'incomplete: 2' in window.dashboard.status.text()
    assert 'UNKNOWN' in window.dashboard.findings.item(0, 1).text()
    assert window.session.backend.loadBreachStates() == {}
    assert window.dashboard.audit.isEnabled()


def test_delete_locked_error_locks_session(app, window, monkeypatch):
    open_demo(app, window)

    def locked(entry_id):
        raise vaultLockedError()

    monkeypatch.setattr(window.session.backend, 'deleteEntry', locked)
    window.session.deleteEntry(window.demo_ids['gitlab'])
    assert not window.session.is_open
    assert window.pages.currentWidget() is window.login


def test_audit_button_uses_real_engine_and_dashboard_navigation(app, window, monkeypatch):
    from analysis.breach_client import BreachClient
    from analysis.report_models import AuditStatus, BreachResult, BreachStatus

    calls = []

    def check(client, password):
        calls.append(password)
        return BreachResult(BreachStatus.CLEAN, 0, AuditStatus.OK,
                            '2026-11-28T12:00:00+00:00')

    monkeypatch.setattr(BreachClient, 'check_password', check)
    open_demo(app, window)
    window.showDashboard()
    window.dashboard.audit.click()
    wait_for_audit(app, window)
    assert len(calls) == 2
    assert 'Audit complete' in window.dashboard.status.text()
    entry_id = window.dashboard.entryIds[0]
    window.dashboard.selectEntry(0, 0)
    assert window.editor.entryId == entry_id
    assert window.pages.currentWidget() is window.editor


def test_duplicate_audit_and_window_close_wait_for_worker(app, window):
    import threading
    from analysis.report_aggregator import ReportAggregator

    entered, release = threading.Event(), threading.Event()
    snapshots = []

    class DelayedEngine:
        def __init__(self, snapshot):
            snapshots.append(snapshot)

        def generate_report(self):
            entered.set()
            assert release.wait(3)
            return ReportAggregator.build_report([])

    open_demo(app, window)
    window.show()
    reports, closed = [], []
    window.session.reportReady.connect(reports.append)
    window.session.readyToClose.connect(lambda: closed.append(True))
    window.session.startAudit(DelayedEngine)
    try:
        assert entered.wait(3)
        first = window.session.audit_worker
        window.session.startAudit(DelayedEngine)
        assert window.session.audit_worker is first
        assert not window.dashboard.audit.isEnabled()
        assert window.close() is False
        assert window.session.is_busy
        assert not closed
        assert window.session.is_open is False
    finally:
        release.set()
        wait_for_audit(app, window)
        app.processEvents()
    assert closed == [True]
    assert not reports
    assert not window.isVisible()
    assert len(snapshots) == 1
    assert snapshots[0].entries() == []
    assert snapshots[0].pending == {}


def test_empty_vault_audit_and_locked_audit_request(app, window):
    from analysis.report_aggregator import ReportAggregator

    snapshots = []

    class EmptyEngine:
        def __init__(self, snapshot):
            snapshots.append(snapshot)

        def generate_report(self):
            assert snapshots[0].entries() == []
            return ReportAggregator.build_report([])

    window.session.startAudit(EmptyEngine)
    assert not snapshots
    assert window.session.audit_worker is None
    window.startUnlock('create', 'fictional-password')
    wait_for_worker(app, window)
    window.session.startAudit(EmptyEngine)
    wait_for_audit(app, window)
    assert 'Audit complete' in window.dashboard.status.text()
    assert window.dashboard.findings.rowCount() == 0


def test_weak_password_message_uses_vault_error_minimum(window):
    from vault.errors import weakMasterPasswordError

    window.unlockFailed(weakMasterPasswordError(17))
    assert '17 characters' in window.login.message.text()
    assert '17 characters' in window.setup.message.text()
