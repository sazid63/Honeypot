#!/usr/bin/env powershell
<#
.SYNOPSIS
    Sentinel-HP run/stop/status helper (user-level, no admin needed).
.DESCRIPTION
    Manages the sensor as a background process under the current user.
    Uses a PID file in data/state/ for tracking.
.NOTES
    For auto-start on boot, create a Task Scheduler task:
      - Trigger: At log on (current user)
      - Action: powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\path\to\run-sensor.ps1" start
      - Conditions: Start only if network available
#>

param(
    [ValidateSet('start','stop','restart','status','logs','tail')]
    [string]$Action = 'status',
    [string]$Config = "configs\sentinel.toml",
    [string]$Exe = "target\release\sentinel-hp.exe",
    [string]$DataDir = "data",
    [string]$LogDir = "data\logs"
)

$pidFile = Join-Path $DataDir "state\sentinel.pid"

function Get-Pid {
    if (Test-Path $pidFile) {
        $pid = Get-Content $pidFile -Raw | Out-String | ForEach-Object { $_.Trim() }
        if ($pid -match '^\d+$') {
            $proc = Get-Process -Id $pid -ErrorAction SilentlyContinue
            if ($proc -and $proc.ProcessName -eq 'sentinel-hp') {
                return $pid
            }
        }
    }
    return $null
}

function Start-Sensor {
    $pid = Get-Pid
    if ($pid) {
        Write-Warning "Sensor already running (PID $pid)"
        return
    }
    if (-not (Test-Path $Exe)) {
        Write-Error "Executable not found: $Exe (run `cargo build --release` first)"
        exit 1
    }
    if (-not (Test-Path $Config)) {
        Write-Error "Config not found: $Config"
        exit 1
    }

    # Ensure directories
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "state") -ErrorAction SilentlyContinue
    $null = New-Item -ItemType Directory -Force -Path $LogDir -ErrorAction SilentlyContinue

    Write-Host "Starting sentinel-hp..." -ForegroundColor Cyan
    $proc = Start-Process -FilePath $Exe -ArgumentList "run", "--config", $Config `
        -WindowStyle Hidden -PassThru -WorkingDirectory (Get-Location)

    if ($proc) {
        $proc.Id | Set-Content $pidFile -NoNewline
        Write-Host "✓ Started (PID $($proc.Id))" -ForegroundColor Green
        Write-Host "  Dashboard: http://127.0.0.1:8788/" -ForegroundColor Gray
        Write-Host "  Logs:      $LogDir\events-*.jsonl" -ForegroundColor Gray
    } else {
        Write-Error "Failed to start"
        exit 1
    }
}

function Stop-Sensor {
    $pid = Get-Pid
    if (-not $pid) {
        Write-Warning "Sensor not running"
        return
    }
    Write-Host "Stopping sensor (PID $pid)..." -ForegroundColor Yellow
    try {
        Stop-Process -Id $pid -Force -ErrorAction Stop
        Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
        Write-Host "✓ Stopped" -ForegroundColor Green
    } catch {
        Write-Error "Failed to stop: $_"
        exit 1
    }
}

function Show-Status {
    $pid = Get-Pid
    if ($pid) {
        $proc = Get-Process -Id $pid
        $cpu = [math]::Round($proc.CPU, 2)
        $mem = [math]::Round($proc.WorkingSet64 / 1MB, 1)
        $up = (Get-Date) - $proc.StartTime
        Write-Host "=== Sentinel-HP Status ===" -ForegroundColor Cyan
        Write-Host "Running:   YES (PID $pid)"
        Write-Host "Uptime:    $($up.Days)d $($up.Hours)h $($up.Minutes)m"
        Write-Host "CPU:       $cpu s"
        Write-Host "Memory:    $mem MB"
        Write-Host "Dashboard: http://127.0.0.1:8788/"
        # Quick log summary
        $today = Get-Date -Format "yyyyMMdd"
        $log = Join-Path $LogDir "events-$today.jsonl"
        if (Test-Path $log) {
            $lines = (Get-Content $log -Raw).TrimEnd("`r`n") -split "`n"
            Write-Host "Events today: $($lines.Count)"
        }
    } else {
        Write-Host "=== Sentinel-HP Status ===" -ForegroundColor Cyan
        Write-Host "Running:   NO"
    }
}

function Show-Logs {
    $today = Get-Date -Format "yyyyMMdd"
    $log = Join-Path $LogDir "events-$today.jsonl"
    if (Test-Path $log) {
        Get-Content $log -Tail 50 | ForEach-Object {
            try { $_ | ConvertFrom-Json | Select-Object ts, svc, kind, src_ip, summary, sev | Format-Table -AutoSize }
            catch { $_ }
        }
    } else {
        Write-Warning "No log file for today: $log"
    }
}

function Tail-Logs {
    $today = Get-Date -Format "yyyyMMdd"
    $log = Join-Path $LogDir "events-$today.jsonl"
    if (Test-Path $log) {
        Get-Content $log -Tail 10 -Wait | ForEach-Object {
            try { $_ | ConvertFrom-Json | Select-Object ts, svc, kind, src_ip, summary, sev | Format-Table -AutoSize }
            catch { $_ }
        }
    } else {
        Write-Warning "No log file for today: $log"
    }
}

switch ($Action) {
    'start'     { Start-Sensor }
    'stop'      { Stop-Sensor }
    'restart'   { Stop-Sensor; Start-Sleep -Seconds 1; Start-Sensor }
    'status'    { Show-Status }
    'logs'      { Show-Logs }
    'tail'      { Tail-Logs }
}