# PassVault

## Team Composition
- Leader & Developer 1: Jomuel Santiago Miranda
- Developer 2: Jairon Carrasco Cortes
- Developer 3: Sebastian Nicholas Elliott Pedrosa

PassVault is a local password manager that works in the user's favor through the use of Argon2id key derivation, AES-GCM encryption/decryption, password strength scoring, reused password detection, a k-anonymity breach lookup client, and other tools to keep information guarded only by the designated user's standards.

## GitLab repository
git@gitlab.com:coen3410-group09/PassVault.git

## Supported Platforms
- Windows 11
- Ubuntu 24.04 LTS (Debian-based)

## Requirements
- Python 3.10 or newer (developed and tested on Python 3.14)
- Dependencies in requirements.txt:
    - PyQt6, cryptography, argon2-cffi, zxcvbn
- For development:
    - pytest, pytest-cov, ruff, pip-audit

## Project structure
| Path | Contents |
|---|---|
| `src/vault/` | Vault module: key derivation, encryption, entries, password generator |
| `src/analysis/` | Analysis module: strength scoring, reuse detection, breach check, Security Report |
| `src/gui/` | PyQt6 user interface |
| `src/storage/` | `SQLiteRepository`, the only code that runs SQL |
| `tests/` | Unit, integration, and GUI tests |
| `docs/diagrams/` | Design diagrams (component, class, sequence, activity, ER) |
| `passvault-sample.sqlite3` | Sample vault with fictional entries (see Sample data) |

## Quick start (no terminal needed)
After cloning or downloading the repository:
- **Windows:** double-click `PassVault.bat`.
- **Linux:** run `./passvault.sh` (or `sh passvault.sh`).

The first run creates a private Python environment (`.venv`) inside the project folder and installs the requirements, so it needs an internet connection and takes a minute or two. Later runs start the app right away.

## Setup on Windows (PowerShell)
```powershell
git clone git@gitlab.com:coen3410-group09/PassVault.git
cd PassVault
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope Process Bypass` first.

## Setup on Linux (Ubuntu / Debian / Mint)
```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip libxcb-cursor0
git clone git@gitlab.com:coen3410-group09/PassVault.git
cd PassVault
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running PassVault
From the repository root, with the virtual environment active:
```bash
python src/main.py
```
For development, `app.py` can also be run directly:
```bash
python src/gui/app.py
```
Both commands start the real `vault` with `SQLiteRepository`, storing encrypted rows in `passvault.sqlite3` in the repository root. The first launch opens the setup screen; later launches open the login screen.

## Running the tests
From the repository root, with the virtual environment active (`pytest.ini` already sets the source and test folders):
```bash
pip install pytest pytest-cov
python -m pytest
```
With a coverage report:
```bash
python -m pytest --cov=src
```
On Linux without a display, run the GUI tests offscreen:
```bash
QT_QPA_PLATFORM=offscreen python -m pytest
```
On Windows (PowerShell):
```powershell
$env:QT_QPA_PLATFORM="offscreen"; python -m pytest
```
All 410 tests should pass.

## Lint and dependency checks
These are the same checks the GitLab CI pipeline runs on every push:
```bash
pip install ruff pip-audit
ruff check src tests
pip-audit -r requirements.txt
```
The pipeline also fails if test coverage drops below 70%.

## Sample data
The repository includes `passvault-sample.sqlite3`, a sample vault with seven fictional entries.
Master password: `Blue-Harbor-2026!`

The app always opens `passvault.sqlite3` in the repository root, so copy the sample to that name. Close the application first, then run from the repository root:

**Windows (PowerShell)**
```powershell
Rename-Item passvault.sqlite3 passvault.sqlite3.bak     # only if you already have your own vault
Copy-Item passvault-sample.sqlite3 passvault.sqlite3
python src/main.py
```

**Linux**
```bash
mv passvault.sqlite3 passvault.sqlite3.bak     # only if you already have your own vault
cp passvault-sample.sqlite3 passvault.sqlite3
python src/main.py
```

The sample vault includes weak passwords (password123, qwerty2024), a reused password (Sunflower2026 on two entries) and strong passwords, so the Security Dashboard shows every type of finding. Changes made while using it go to the copy, so `passvault-sample.sqlite3` itself stays unchanged.

To put your own vault back, close the application and run:
- Windows: `Remove-Item passvault.sqlite3; Rename-Item passvault.sqlite3.bak passvault.sqlite3`
- Linux: `mv passvault.sqlite3.bak passvault.sqlite3`

To see the first-run setup screen instead, move `passvault.sqlite3` away (as in the first command above) and start the app without copying the sample.

## Known limitations
- A forgotten master password cannot be recovered.
- Decrypted passwords are Python strings and may stay in memory briefly after the vault locks.
- The clipboard has no expiry timer; the OS may keep clipboard history.
- On Windows the vault file relies on the user profile permissions (on Linux it is restricted to the owner).
- Breach checking needs a network connection; offline, results are marked "unknown" and use the last saved result if there is one.