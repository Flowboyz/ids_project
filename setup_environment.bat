@echo off
title AI-Powered Cybersecurity - Environment Setup
echo ====================================================================
echo   AI-POWERED CYBERSECURITY SYSTEM - AUTOMATED ENVIRONMENT SETUP
echo ====================================================================
echo.

:: Check if python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not detected in your system PATH!
    echo.
    echo Please download and install Python 3.12 from:
    echo   https://www.python.org/downloads/release/python-3120/
    echo.
    echo **CRITICAL**: Make sure to check the box:
    echo   "[X] Add python.exe to PATH" at the bottom of the installer window!
    echo.
    pause
    exit /b 1
)

echo [1/3] Python detected:
python --version
echo.

echo [2/3] Creating fresh virtual environment (.venv)...
if exist .venv (
    echo Rebuilding virtual environment to ensure proper system paths...
    rmdir /s /q .venv
)
python -m venv .venv
if errorlevel 1 (
    echo [ERROR] Failed to create virtual environment.
    pause
    exit /b 1
)
echo .venv created successfully.
echo.

echo [3/3] Installing dependencies from requirements.txt...
echo (This will install FastAPI, Uvicorn, TensorFlow, Scikit-Learn, Pandas, etc.)
echo Please wait a few moments...
echo.
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt

if errorlevel 1 (
    echo.
    echo [WARNING] Some dependencies had an issue installing.
    pause
    exit /b 1
)

echo.
echo ====================================================================
echo   SETUP COMPLETE!
echo   You can now launch the dashboard by double-clicking:
echo     "run_dashboard.bat"
echo ====================================================================
echo.
pause
