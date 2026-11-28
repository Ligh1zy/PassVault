#!/bin/sh
# Starts PassVault on Linux (and macOS).
# The first run creates a private Python environment (.venv) and installs the requirements;
# later runs start the app right away.
cd "$(dirname "$0")" || exit 1

if [ ! -f .venv/passvault-ready ]; then
    echo "First run: setting up PassVault (one time only, needs internet)..."
    python3 -m venv .venv || {
        echo "Could not create the environment. On Debian/Ubuntu run: sudo apt install python3-venv"
        exit 1
    }
    .venv/bin/python -m pip install -r requirements.txt || {
        echo "Could not install the requirements. Check your internet connection and run this again."
        exit 1
    }
    touch .venv/passvault-ready
fi

exec .venv/bin/python src/main.py