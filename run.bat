@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" (
    echo Install AgentRF first: powershell.exe -NoProfile -File .\setup.ps1
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -I -B -X utf8 "scripts\course_desktop.py"
if errorlevel 1 (
    echo Check the error above. Run setup.ps1 again if needed.
    pause
    exit /b 1
)
exit /b 0
