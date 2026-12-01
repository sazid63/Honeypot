#!/usr/bin/env powershell
<#
.SYNOPSIS
    Sentinel-HP firewall hardening. Run as Administrator.
.DESCRIPTION
    Creates Windows Firewall rules that:
      1. BLOCK all OUTBOUND connections from the sentinel-hp executable
      2. ALLOW inbound on each sensor port (TCP + UDP)
      3. Does NOT create an inbound rule for the dashboard port (8788 by default)
.NOTES
    The outbound block is the single most important safety control: even if the
    sensor is compromised, it cannot reach the LAN or the internet.
    The inbound allows are scoped to the specific ports the sensor listens on.
#>

param(
    [switch]$Apply,
    [string]$Config = "configs\sentinel.toml",
    [string]$Exe = (Get-Item "target\release\sentinel-hp.exe").FullName
)

if (-not (Test-Path $Config)) {
    Write-Error "Config not found: $Config"
    exit 1
}

# Parse ports from config (very simple TOML-aware grep)
$toml = Get-Content $Config -Raw
$ports_tcp = @()
$ports_udp = @()

# TCP ports
$tcp_section = ($toml -split '\[ports\]' | Select-Object -Last 1) -split '\n'
foreach ($line in $tcp_section) {
    if ($line -match '^\s*(\w+)\s*=\s*(\d+)') {
        $ports_tcp += [int]$matches[2]
    }
    if ($line -match '^\s*tcp_extra\s*=\s*\[(.*)\]') {
        $ports_tcp += ($matches[1] -split ',' | ForEach-Object { [int]$_.Trim() })
    }
    if ($line -match '^\s*decoy_tcp\s*=\s*true') {
        # already captured by tcp_extra
    }
}
# UDP ports
if ($toml -match 'udp_extra\s*=\s*\[([^\]]+)\]') {
    $ports_udp += ($matches[1] -split ',' | ForEach-Object { [int]$_.Trim() })
}

Write-Host "=== Sentinel-HP Firewall Hardening ===" -ForegroundColor Cyan
Write-Host "Executable: $Exe"
Write-Host "TCP ports:  $($ports_tcp -join ', ')"
Write-Host "UDP ports:  $($ports_udp -join ', ')"
Write-Host ""

# Build the script
$script = @()
$script += "# Sentinel-HP firewall hardening - generated $(Get-Date)"
$script += "# Run as Administrator"
$script += ""

# 1. Block ALL outbound from the sensor exe
$script += '# 1. BLOCK all OUTBOUND connections from the sensor executable'
$script += "New-NetFirewallRule -DisplayName 'Sentinel-HP Outbound Block' `
    -Direction Outbound -Program '$($Exe.Replace('\', '\\'))' -Action Block -Enabled True -Profile Any"
$script += ""

# 2. Allow inbound TCP
$script += '# 2. Allow inbound on sensor TCP ports'
foreach ($p in $ports_tcp | Sort-Object -Unique) {
    $script += "New-NetFirewallRule -DisplayName 'Sentinel-HP TCP $p' -Direction Inbound -LocalPort $p -Protocol TCP -Action Allow -Enabled True -Profile Any"
}
$script += ""

# 3. Allow inbound UDP
$script += '# 3. Allow inbound on sensor UDP ports'
foreach ($p in $ports_udp | Sort-Object -Unique) {
    $script += "New-NetFirewallRule -DisplayName 'Sentinel-HP UDP $p' -Direction Inbound -LocalPort $p -Protocol UDP -Action Allow -Enabled True -Profile Any"
}
$script += ""

# 4. Dashboard port explicitly NOT opened
$dash_port = 8788
if ($toml -match 'dashboard\s*=\s*(\d+)') { $dash_port = [int]$matches[1] }
$script += "# 4. Dashboard port ($dash_port) is INTENTIONALLY NOT opened inbound"
$script += "#     The dashboard binds to 127.0.0.1 only. Do not forward it."
$script += ""

$full = $script -join "`n"

if ($Apply) {
    Write-Host "Applying rules..." -ForegroundColor Yellow
    try {
        $result = powershell -NoProfile -ExecutionPolicy Bypass -Command $full
        if ($LASTEXITCODE -eq 0) {
            Write-Host "`n✓ Firewall rules applied successfully" -ForegroundColor Green
        } else {
            Write-Error "Failed to apply rules (exit code $LASTEXITCODE)"
            Write-Host $result
            exit 1
        }
    } catch {
        Write-Error "Exception: $_"
        exit 1
    }
} else {
    Write-Host "=== DRY RUN - script that would be executed ===" -ForegroundColor Yellow
    Write-Host $full
    Write-Host ""
    Write-Host "Re-run with -Apply to enforce (requires Administrator)." -ForegroundColor Cyan
}