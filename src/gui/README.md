# PassVault GUI

The GUI is a PyQt6 presentation layer built around separate views and a
`VaultSession` adapter. It does not perform cryptography, execute SQL, or decide
the Vault's security policy.

## Running the current prototype

From the repository root:

```bash
python -m pip install -r requirements.txt
python src/main.py
```

For development, `app.py` can also be run directly:

```bash
python src/gui/app.py
```

Both commands currently start with `DemoVault`, which stores its database at
`passvault-demo.sqlite3` in the repository root. On the first launch, use setup
to create it; later launches unlock the same database. Demo mode uses the Vault
package's Argon2id, AES-GCM, payload, and model helpers, plus a parameterized
SQLite repository, so it exercises authentication, encrypted persistent CRUD,
and lock/unlock behavior. Use fictional credentials only.

## Structure

| File | Responsibility |
|---|---|
| `app.py` | `MainWindow` creates the views, connects signals, changes pages, presents errors, manages clipboard interaction, and clears sensitive widgets. |
| `session.py` | `VaultSession` adapts the Vault interface to Qt signals. It owns unlock-worker state, the current GUI session generation, Vault calls, CRUD coordination, generation requests, and activity forwarding. It has no widget or navigation knowledge. |
| `views.py` | Contains the login, setup, vault list, credential editor, generator dialog, and security dashboard widgets. Views display data and emit user requests; they do not call Vault directly. |
| `workers.py` | `UnlockWorker` performs slow create/unlock calls outside the GUI thread and clears its password reference on completion. |
| `contracts.py` | Defines the temporary presentation DTOs and `VaultBackend` protocol expected by `VaultSession`. A production adapter will map these objects to the final Vault models. |
| `demo/` | Provides an authenticated, encrypted SQLite backend and repository for end-to-end GUI development while the production Vault is unfinished. |

The principal request flow is:

```text
View signal
    → MainWindow handles presentation details
    → VaultSession calls the backend
    → VaultSession emits a result signal
    → MainWindow updates or navigates a view
```

This keeps the responsibilities separate:

- Views own widget state and form input.
- `MainWindow` owns presentation and navigation.
- `VaultSession` owns Qt-facing coordination with Vault.
- Vault owns authentication, secure lifecycle state, encryption, entry rules,
  persistence access, and lock policy.

## Entry handling

The vault list receives `EntrySummary` objects, which do not contain passwords.
Rows retain stable entry IDs so filtering and sorting do not change which entry
is edited. Opening a row asks `VaultSession` for the full entry. Saving collects
an `EntryDraft` and sends it to the session for add or update.

After a successful mutation, the list is loaded again from the backend and the
security report is invalidated. A failed save leaves the user's draft in the
editor and displays a non-sensitive error.

## Unlock and locking behavior

Create and unlock run in `UnlockWorker` so Argon2 key derivation cannot freeze
the interface. `VaultSession` rejects duplicate unlock attempts and assigns each
attempt a session generation. If the user locks or closes the application before
an unlock finishes, its stale result cannot reopen sensitive views.

Auto-lock is shared across the GUI/Vault boundary:

- `MainWindow` observes keyboard and mouse events because they belong to Qt.
- `MainWindow` uses a `QTimer` to schedule periodic checks.
- `VaultSession` forwards activity and check requests to Vault.
- Vault owns the inactivity deadline and decides when to lock.
- When Vault reports a lock, `VaultSession` emits `locked` and `MainWindow`
  clears the presentation state.

Lock cleanup removes entry rows, editor contents, generated passwords, and
dashboard results. It also clears the system clipboard if it still contains the
password most recently copied by this window. Vault remains responsible for
discarding keys and decrypted backend data.

## Connecting the production Vault

Construct `MainWindow` with an object implementing `VaultBackend` and, when
available, the password generator callable:

```python
window = MainWindow(
    backend=vault_adapter,
    generator=generate_password,
)
```

The backend contract currently covers:

- `create()`, `unlock()`, and `lock()`
- `record_activity()` and `lock_if_idle()`
- listing summaries and retrieving a full entry by ID
- adding, updating, and deleting entries

The adapter should translate between the GUI DTOs and final Vault model types.
It should also preserve typed Vault errors so the GUI can eventually distinguish
an incorrect password, corrupted storage, locked access, and persistence errors.
Until that mapping is stable, unexpected backend exceptions are shown as generic
messages so their text cannot leak sensitive details.

## Analysis integration

Analysis is not connected yet. The credential editor exposes `passwordChanged`
and a strength label. The dashboard exposes audit and entry-selection signals,
plus methods to display and clear a report. `SecurityReport` in `contracts.py` is
a provisional display DTO that must be reconciled with the final Analysis model.

The audit button stays disabled until Analysis is available. The GUI does not
fabricate scores or treat an unavailable breach check as clean. Future analysis
workers must use the same stale-session protection as unlock so a late report
cannot repopulate views after locking.

## Verification

Run the headless GUI checks with:

```bash
QT_QPA_PLATFORM=offscreen python -m pytest tests/GUI -q
```

They cover worker success and failure, duplicate submissions, stale unlock
results, ID-based filtered selection, failed-save draft preservation, generator
insertion, and manual/idle lock cleanup. These checks do not establish security
properties of the production Vault. Native interactive layout and behavior must
still be checked on Windows and Linux before release.
