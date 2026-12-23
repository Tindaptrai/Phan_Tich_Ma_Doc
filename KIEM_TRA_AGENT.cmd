@echo off
setlocal
cd /d "%~dp0" || exit /b 1
".venv\Scripts\python.exe" -I -B -X utf8 "scripts\ember_desktop.py" --check-agent
pause
