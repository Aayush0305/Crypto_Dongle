@echo off
title STM32H753 Crypto Dongle - Dependency Checker and Installer

echo ==============================================================================
echo   STM32H753 Crypto Dongle - Python Dependency Installer [Windows]
echo ==============================================================================
echo.

:: 1. Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not detected in your PATH!
    echo Please install Python 3.9+ from https://www.python.org/downloads/
    echo Make sure to check the box: "Add Python to PATH" during installation.
    echo.
    pause
    exit /b 1
)

for /f "tokens=*" %%v in ('python --version') do set "PYTHON_VER=%%v"
echo [OK] Detected Python: %PYTHON_VER%
echo.

:: 2. Check Pip
python -m pip --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] 'pip' is not available in Python!
    echo Attempting to bootstrap pip via ensurepip...
    python -m ensurepip --default-pip
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to bootstrap pip. Please reinstall Python with pip enabled.
        pause
        exit /b 1
    )
)
for /f "tokens=*" %%p in ('python -m pip --version') do set "PIP_VER=%%p"
echo [OK] Detected Pip: %PIP_VER%
echo.

:: 3. Check Windows Smart Card Service
echo Checking Windows Smart Card Service [SCardSvr]...
net start | findstr /i "Smart Card" >nul 2>&1
if %errorlevel% equ 0 (
    echo [OK] Windows Smart Card Service is RUNNING.
) else (
    echo [WARNING] Windows Smart Card Service is not running.
    echo           Attempting to start SCardSvr service...
    net start SCardSvr >nul 2>&1
    if %errorlevel% equ 0 (
        echo [OK] Successfully started Windows Smart Card Service.
    ) else (
        echo [NOTE] Could not start service automatically - requires Administrator privileges.
        echo        To start manually, run Command Prompt as Administrator:
        echo        net start SCardSvr
    )
)
echo.

:: 4. Install requirements
echo Installing / Updating Python packages from requirements.txt...
python -m pip install -r "%~dp0requirements.txt"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Encountered an error while installing packages.
    pause
    exit /b 1
)
echo.

:: 5. Verification
echo ==============================================================================
echo   Running Verification Import Test
echo ==============================================================================
python -c "import sys, tkinter, smartcard.System, serial.tools.list_ports, fido2.server, fido2.hid, requests, openpyxl, cryptography; print('[SUCCESS] All Python packages and bindings verified successfully!')"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Verification test failed.
    pause
    exit /b 1
)

echo.
echo ==============================================================================
echo   [SUCCESS] Environment setup completed successfully!
echo   You can now run:
echo     - python admin_manager.py
echo     - python client_manager.py
echo     - python fido2_server.py
echo ==============================================================================
echo.
pause
