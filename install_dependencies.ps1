# ==============================================================================
# STM32H753 Crypto Dongle - Dependency Checker & Installer (PowerShell)
# ==============================================================================

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "   STM32H753 Crypto Dongle - Dependency Checker & Installer (PowerShell)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Python Installation
Write-Host "[1/5] Checking Python installation..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Python not found"
    }
    Write-Host "  [OK] Found Python: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "  [ERROR] Python is not installed or not in PATH!" -ForegroundColor Red
    Write-Host "    Download and install Python 3.9+ from: https://www.python.org/downloads/" -ForegroundColor White
    Write-Host "    IMPORTANT: Check 'Add python.exe to PATH' during installation." -ForegroundColor Yellow
    Exit 1
}

# 2. Check Pip Installation
Write-Host ""
Write-Host "[2/5] Checking pip package manager..." -ForegroundColor Yellow
try {
    $pipVersion = python -m pip --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Pip not found"
    }
    Write-Host "  [OK] Found Pip: $pipVersion" -ForegroundColor Green
} catch {
    Write-Host "  [WARNING] Pip not found. Attempting bootstrap with ensurepip..." -ForegroundColor Red
    python -m ensurepip --default-pip
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  [ERROR] Failed to bootstrap pip. Please reinstall Python with pip." -ForegroundColor Red
        Exit 1
    }
}

# 3. Check Windows Smart Card Service (SCardSvr)
Write-Host ""
Write-Host "[3/5] Checking Windows Smart Card Subsystem (SCardSvr)..." -ForegroundColor Yellow
try {
    $scService = Get-Service -Name "SCardSvr" -ErrorAction SilentlyContinue
    if ($null -ne $scService) {
        if ($scService.Status -eq "Running") {
            Write-Host "  [OK] Windows Smart Card Service (SCardSvr) is RUNNING." -ForegroundColor Green
        } else {
            Write-Host "  [WARNING] Windows Smart Card Service is $($scService.Status)." -ForegroundColor Yellow
            Write-Host "    Attempting to start SCardSvr..." -ForegroundColor Cyan
            try {
                Start-Service -Name "SCardSvr" -ErrorAction Stop
                Write-Host "  [OK] Successfully started SCardSvr service." -ForegroundColor Green
            } catch {
                Write-Host "  [NOTE] Could not start SCardSvr automatically (Requires Administrator privileges)." -ForegroundColor Gray
                Write-Host "    If your dongle is not detected, open PowerShell as Administrator and run:" -ForegroundColor Gray
                Write-Host "    Start-Service SCardSvr" -ForegroundColor White
            }
        }
    } else {
        Write-Host "  [NOTE] SCardSvr service not found on this Windows build." -ForegroundColor Yellow
    }
} catch {
    Write-Host "  [NOTE] Could not query Smart Card service: $_" -ForegroundColor Gray
}

# 4. Check and Install Python Packages
Write-Host ""
Write-Host "[4/5] Checking and Installing Python Packages..." -ForegroundColor Yellow
$reqPath = Join-Path $PSScriptRoot "requirements.txt"
if (-not (Test-Path $reqPath)) {
    Write-Host "  [ERROR] Could not find requirements.txt at $reqPath" -ForegroundColor Red
    Exit 1
}

$requiredPackages = @(
    @{ ImportName = "smartcard";    PkgName = "pyscard";      Description = "PC/SC Smart Card Subsystem" },
    @{ ImportName = "serial";       PkgName = "pyserial";     Description = "Serial CDC Transport" },
    @{ ImportName = "fido2";        PkgName = "fido2";        Description = "WebAuthn / FIDO2 Security Key" },
    @{ ImportName = "requests";     PkgName = "requests";     Description = "HTTP API Client" },
    @{ ImportName = "openpyxl";     PkgName = "openpyxl";     Description = "Excel Client Ledger" },
    @{ ImportName = "cryptography"; PkgName = "cryptography"; Description = "Cryptographic Primitives" }
)

$missingPackages = @()

foreach ($item in $requiredPackages) {
    $checkCmd = "import $($item.ImportName)"
    python -c $checkCmd 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  [OK] $($item.PkgName.PadRight(15)) ($($item.Description)) is installed." -ForegroundColor Green
    } else {
        Write-Host "  [MISSING] $($item.PkgName.PadRight(15)) is NOT installed." -ForegroundColor Red
        $missingPackages += $item.PkgName
    }
}

if ($missingPackages.Count -gt 0) {
    Write-Host ""
    Write-Host "  Installing missing packages: $($missingPackages -join ', ') ..." -ForegroundColor Cyan
    python -m pip install -r $reqPath
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "  [ERROR] Failed to install packages via pip." -ForegroundColor Red
        Exit 1
    }
} else {
    Write-Host ""
    Write-Host "  All required Python packages are already installed and satisfied." -ForegroundColor Green
}

# 5. Full Import Verification Test
Write-Host ""
Write-Host "[5/5] Running Self-Test Verification..." -ForegroundColor Yellow

$verificationCode = "import sys, tkinter, smartcard.System, serial.tools.list_ports, fido2.server, fido2.hid, requests, openpyxl, cryptography; print('[ALL_IMPORTS_SUCCESS]')"

$testOutput = python -c $verificationCode 2>&1
if ($LASTEXITCODE -eq 0 -and $testOutput -match "ALL_IMPORTS_SUCCESS") {
    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor Green
    Write-Host "  [SUCCESS] Verification passed! All dependencies are properly installed." -ForegroundColor Green
    Write-Host "==============================================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "You can now run the project applications:" -ForegroundColor White
    Write-Host "  • Admin Management Console:       python admin_manager.py" -ForegroundColor Cyan
    Write-Host "  • Client 2FA Application:         python client_manager.py" -ForegroundColor Cyan
    Write-Host "  • Local FIDO2 / WebAuthn Server:  python fido2_server.py" -ForegroundColor Cyan
    Write-Host "  • IIT Bombay Secure Web Portal:   python secure_iitb_portal.py" -ForegroundColor Cyan
    Write-Host "  • Secure Hardware Notepad:        python secure_notepad.py" -ForegroundColor Cyan
    Write-Host "  • PKCS#11 CLI Tool:               python pkcs11_tool.py info" -ForegroundColor Cyan
    Write-Host ""
} else {
    Write-Host ""
    Write-Host "[ERROR] Verification test failed. Output:" -ForegroundColor Red
    Write-Host $testOutput -ForegroundColor Red
    Exit 1
}
