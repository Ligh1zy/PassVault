@echo off
rem Starts PassVault on Windows.
rem The first run creates a private Python environment (.venv) and installs the requirements;
rem later runs start the app right away.
setlocal
cd /d "%~dp0"

if exist ".venv\passvault-ready" goto run

rem Find an installed Python: the py launcher (python.org), then Anaconda or Miniconda, then python on PATH
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY if exist "%USERPROFILE%\anaconda3\python.exe" set PY="%USERPROFILE%\anaconda3\python.exe"
if not defined PY if exist "%USERPROFILE%\miniconda3\python.exe" set PY="%USERPROFILE%\miniconda3\python.exe"
if not defined PY (where python >nul 2>nul && set "PY=python")
if not defined PY (
    echo Python 3.10 or newer is required. Install it from python.org, then run this again.
    pause
    exit /b 1
)

%PY% -c "import sys; sys.exit(sys.version_info < (3, 10))"
if errorlevel 1 (
    echo PassVault needs Python 3.10 or newer. Install it from python.org, then run this again.
    pause
    exit /b 1
)

echo First run: setting up PassVault (one time only, needs internet)...
%PY% -m venv .venv
if errorlevel 1 (
    echo Could not create the environment.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo Could not install the requirements. Check your internet connection and run this again.
    pause
    exit /b 1
)
type nul > ".venv\passvault-ready"

:run
start "" ".venv\Scripts\pythonw.exe" src\main.py