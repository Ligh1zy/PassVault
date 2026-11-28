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

Both commands start the real `vault` with `SQLiteRepository`, storing encrypted
rows in `passvault.sqlite3` in the repository root. First launch opens setup;
subsequent launches open login. The old `passvault-demo.sqlite3` is not selected
automatically.

## Structure

| File | Responsibility |
|---|---|
| `app.py` | `MainWindow` creates the views, connects signals, changes pages, presents errors, manages clipboard interaction, and clears sensitive widgets. |
| `session.py` | `VaultSession` adapts the Vault interface to Qt signals. It owns unlock-worker state, the current GUI session generation, Vault calls, CRUD coordination, generation requests, and activity forwarding. It has no widget or navigation knowledge. |
| `views.py` | Contains the login, setup, vault list, credential editor, generator dialog, and security dashboard widgets. Views display data and emit user requests; they do not call Vault directly. |
| `workers.py` | `UnlockWorker` performs create/unlock operations; `AuditWorker` runs Analysis on an isolated snapshot. Neither accesses widgets. |
| `contracts.py` | Holds analysis display models. Credential models come directly from `vault.models`. |
| `repository.py` | Implements the Vault repository protocol using SQLite. |
| `analysis_adapter.py` | Snapshots audit inputs, buffers breach-state writes, and maps Analysis reports into display models. |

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

The vault list receives `entrySummary` objects, which do not contain passwords.
Rows retain stable entry IDs so filtering and sorting do not change which entry
is edited. Opening a row asks `VaultSession` for the full entry. Saving collects
an `entryDraft` and sends it to the session for add or update.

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

## Vault API

`MainWindow` accepts an actual `vault` instance and defaults to the Vault package's
`generatePassword` callable. `VaultSession` calls `listSummaries`, `getEntry`,
`addEntry`, `updateEntry`, `deleteEntry`, `recordActivity`, and `lockIfIdle`
directly. Views construct `vault.models.entryDraft`; no credential adapter or
parallel backend protocol is required.

Create/unlock remain in a worker. Vault's `state` is authoritative for open access;
GUI generations prevent stale worker signals from reopening views. Lock requests
are forwarded immediately, including during unlock. Expected lifecycle and draft
validation errors use controlled messages; unexpected error text is never shown.

## Analysis integration

The editor uses Analysis's `StrengthScorer` for local password feedback. The dashboard
runs `AnalysisEngine.generate_report()` in an audit worker and converts its
`Security_Report` into the GUI display contract. Weaknesses, reuse, breach status,
partial status, counts, and the report timestamp are displayed. Running the audit
again retries unavailable checks; unavailable results remain unknown.

The worker receives a snapshot and buffers breach writes. On completion the
session checks its generation and credential revision before saving results or
emitting a report. Locking, closing, or changing entries invalidates the pending
result. Closing waits for workers; network calls use the breach client's timeout.
Snapshot references are cleared when the worker finishes. Python strings cannot
be reliably wiped from memory.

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
