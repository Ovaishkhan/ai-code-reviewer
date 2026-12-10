@echo off
rem Starts the app on http://localhost:8000 (API docs at /docs).
cd /d "%~dp0backend"
if not exist .venv (
    echo First run: creating the Python environment...
    python -m venv .venv || goto :error
    .venv\Scripts\python.exe -m pip install -r requirements.txt || goto :error
)
if not exist .env copy .env.example .env >nul
.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
goto :eof

:error
echo Setup failed. Make sure Python 3.11+ is installed and on PATH.
pause
