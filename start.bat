@echo off
setlocal
cd /d "%~dp0"

set "PY=py -3"
%PY% --version >nul 2>&1 || set "PY=python"
%PY% -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1 || (
    echo Python 3.9 or newer is required: https://www.python.org/downloads/
    echo During installation, tick "Add python.exe to PATH".
    goto :fail
)

if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv || goto :fail
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt || goto :fail

echo.
echo Dashboard: http://127.0.0.1:8000    API docs: http://127.0.0.1:8000/docs
echo Press Ctrl+C to stop.
echo.
start "" /b ".venv\Scripts\python.exe" -c "import time,webbrowser; time.sleep(3); webbrowser.open('http://127.0.0.1:8000')"
".venv\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 || goto :fail
exit /b 0

:fail
echo.
echo Startup failed. Read the message above.
pause
exit /b 1
