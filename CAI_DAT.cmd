@echo off
setlocal
cd /d "%~dp0" || exit /b 1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\setup.ps1"
if errorlevel 1 (
    echo Installation failed. Check the message above.
    pause
    exit /b 1
)
echo AgentRF 2.1 installed. Start using run.bat.
pause
