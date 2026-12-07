@echo off
title AI-Powered Cybersecurity - NOC/SOC Console
echo ====================================================================
echo   LAUNCHING AI-POWERED CYBERSECURITY THREAT OPERATIONS CONSOLE
echo ====================================================================
echo.

if not exist .venv\Scripts\uvicorn.exe (
    echo [ERROR] Virtual environment (.venv) is missing or incomplete!
    echo Please double-click "setup_environment.bat" first to set up Python and dependencies.
    echo.
    pause
    exit /b 1
)

echo Starting backend and AI inference engine...
echo Opening dashboard at: http://127.0.0.1:8000
echo.
timeout /t 2 >nul
start "" "http://127.0.0.1:8000"
.\.venv\Scripts\uvicorn.exe server.main:app --host 127.0.0.1 --port 8000
pause
