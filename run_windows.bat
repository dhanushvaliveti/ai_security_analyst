@echo off
REM ============================================================
REM  AI Security Analyst - one-click start for Windows
REM  Double-click this file. First run installs everything.
REM  Runs in offline demo mode (MOCK_MODE=1): no API key needed.
REM ============================================================
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Creating Python environment...
    py -3 -m venv .venv 2>nul || python -m venv .venv
    if not exist ".venv\Scripts\python.exe" (
        echo.
        echo Could not create the environment. Install Python 3.11+ from python.org
        echo and tick "Add Python to PATH" during setup, then try again.
        pause
        exit /b 1
    )
    echo Installing packages, this takes a minute...
    ".venv\Scripts\python.exe" -m pip install -q -r requirements.txt
)

set MOCK_MODE=1
echo.
echo Starting AI Security Analyst on http://127.0.0.1:8000
echo Keep this window open during the demo. Press Ctrl+C to stop.
echo.
start "" http://127.0.0.1:8000
".venv\Scripts\python.exe" -m uvicorn app:app --port 8000
pause
