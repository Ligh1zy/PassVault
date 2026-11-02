# Basic Milestone 2 screens

From the repository root:

```bash
python -m pip install -r requirements.txt
python src/main.py
```

The PyQt6 prototype follows the presentation layer described in the Milestone 2
design document and component diagram: unlock, first-run setup, vault list,
entry details/editing, password generator dialog, and security dashboard.

Use **Open demo vault** to explore. Search, category filtering, and adding,
editing, and deleting fictional entries work in memory. Closing the application
discards changes. Setup checks length and confirmation but creates no real vault.
Lock returns to the unlock screen; it is only a navigation preview.

Authentication, encryption, persistence, clipboard handling, auto-lock, password
generation, and analysis are not connected. Generator and audit actions are
disabled until their logic modules are available. The dashboard reports checks
as unknown rather than displaying fabricated security results. Do not enter real
credentials. This module deliberately does not import the unfinished vault package.
