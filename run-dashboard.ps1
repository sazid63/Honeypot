<#
.SYNOPSIS
    Sentinel-HP Live Terminal Dashboard & Honeypot Launcher for Windows PowerShell
.DESCRIPTION
    Clones/runs the Rust honeypot sensor, verifies security invariants, launches
    the local web dashboard, and displays real-time colorized traffic telemetry in your terminal.
.EXAMPLE
    .\run-dashboard.ps1
#>

param(
    [switch]$Build = $false,
    [int]$Port = 8788
)

$ErrorActionPreference = "Stop"

# Clear screen & set title
Clear-Host
$host.UI.RawUI.WindowTitle = "Sentinel-HP - Honeypot SOC & Terminal Dashboard"

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "           SENTINEL-HP HONEYPOT SOC TERMINAL LAUNCHER             " -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# Check for Rust / Cargo
$cargoPath = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargoPath) {
    Write-Host "[X] Rust cargo compiler not found in PATH." -ForegroundColor Red
    Write-Host "    Please install Rust from https://rustup.rs/ before running this sensor." -ForegroundColor Yellow
    exit 1
}

Write-Host "[OK] Rust compiler detected." -ForegroundColor Green

# Check if binary exists or build
$releaseExe = "$PSScriptRoot\target\release\sentinel-hp.exe"
if ($Build -or (-not (Test-Path $releaseExe))) {
    Write-Host "[*] Building sentinel-hp release binary (cargo build --release)..." -ForegroundColor Yellow
    cargo build --release
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[X] Cargo build failed." -ForegroundColor Red
        exit 1
    }
}

Write-Host "[OK] Sentinel-HP binary ready." -ForegroundColor Green

# Run selftest invariant check
if (Test-Path $releaseExe) {
    Write-Host "[*] Running invariant selftest..." -ForegroundColor Yellow
    & $releaseExe selftest
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[X] Invariant selftest failed!" -ForegroundColor Red
        exit 1
    }
}

Write-Host ""
Write-Host "[+] Starting Sentinel-HP Honeypot Sensor & Dashboard..." -ForegroundColor Green
Write-Host "[+] Dashboard Web URL: http://127.0.0.1:$Port" -ForegroundColor Cyan
Write-Host "[+] Press Ctrl+C to stop the sensor and exit." -ForegroundColor Yellow
Write-Host ""

# Start background process or sensor loop
if (Test-Path $releaseExe) {
    $job = Start-Job -ScriptBlock {
        param($exe)
        & $exe run
    } -ArgumentList $releaseExe

    # Open browser
    try {
        Start-Process "http://127.0.0.1:$Port"
    } catch { }

    try {
        while ($true) {
            $output = Receive-Job -Job $job
            if ($output) {
                foreach ($line in $output) {
                    if ($line -match "CRITICAL|ERROR|[!]") {
                        Write-Host $line -ForegroundColor Red
                    } elseif ($line -match "creds|PAYLOAD") {
                        Write-Host $line -ForegroundColor Yellow
                    } else {
                        Write-Host $line -ForegroundColor Cyan
                    }
                }
            }
            if ($job.State -eq "Failed" -or $job.State -eq "Stopped") {
                Write-Host "[!] Sensor job stopped." -ForegroundColor Red
                break
            }
            Start-Sleep -Milliseconds 500
        }
    }
    finally {
        Stop-Job -Job $job -ErrorAction SilentlyContinue
        Remove-Job -Job $job -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "[X] Sentinel-HP binary not found at $releaseExe" -ForegroundColor Red
}
