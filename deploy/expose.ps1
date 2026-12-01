#!/usr/bin/env powershell
<#
.SYNOPSIS
    Prints the router port-forward table for Sentinel-HP and shows how to verify.
.DESCRIPTION
    Reads the config, prints a ready-to-copy table for the router UI, and shows
    verification commands you can run from a VPS or phone hotspot (NOT from the
    same LAN — that tests NAT loopback, not real internet exposure).
#>

param(
    [string]$Config = "configs\sentinel.toml",
    [string]$PublicIP = "103.231.162.153",
    [string]$LANIP = "192.168.0.128"
)

if (-not (Test-Path $Config)) {
    Write-Error "Config not found: $Config"
    exit 1
}

$toml = Get-Content $Config -Raw

# Parse ports
$ports = @()
$tcp_section = ($toml -split '\[ports\]' | Select-Object -Last 1) -split '\n'
foreach ($line in $tcp_section) {
    if ($line -match '^\s*(\w+)\s*=\s*(\d+)') {
        $ports += @{ port = [int]$matches[2]; name = $matches[1]; proto = 'TCP' }
    }
    if ($line -match '^\s*tcp_extra\s*=\s*\[(.*)\]') {
        ($matches[1] -split ',' | ForEach-Object { [int]$_.Trim() }) | ForEach-Object {
            $ports += @{ port = $_; name = 'decoy'; proto = 'TCP' }
        }
    }
}
if ($toml -match 'udp_extra\s*=\s*\[([^\]]+)\]') {
    ($matches[1] -split ',' | ForEach-Object { [int]$_.Trim() }) | ForEach-Object {
        $ports += @{ port = $_; name = 'udp'; proto = 'UDP' }
    }
}
# Dashboard
$dash_port = 8788
if ($toml -match 'dashboard\s*=\s*(\d+)') { $dash_port = [int]$matches[1] }

Write-Host "=== Sentinel-HP Port-Forward Table ===" -ForegroundColor Cyan
Write-Host "Public IP (detected): $PublicIP"
Write-Host "LAN IP (this machine): $LANIP"
Write-Host ""
Write-Host "Add these rules to your router (WAN → $LANIP):" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Protocol  Public Port  →  LAN Port   Service"
Write-Host "  ────────  ───────────      ────────   ───────"

$ports | Sort-Object port | ForEach-Object {
    Write-Host "  $($_.proto.PadRight(7))  $($_.port.ToString().PadRight(11)) →  $($_.port.ToString().PadRight(9))   $($_.name)"
}

Write-Host ""
Write-Host "  TCP       $dash_port  →  $dash_port        dashboard (LOCAL ONLY — DO NOT FORWARD)" -ForegroundColor Red
Write-Host ""

Write-Host "=== Verification from the INTERNET (not your LAN) ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "# Quick port scan of the main ports:" -ForegroundColor Gray
Write-Host "nc -vz $PublicIP 22 23 80 443 21 25 3306 6379 5900 3389"
Write-Host ""
Write-Host "# Test HTTP honeypot (should return a fake WordPress page):" -ForegroundColor Gray
Write-Host "curl -I http://$PublicIP/"
Write-Host "curl -s http://$PublicIP/wp-login.php | head -5"
Write-Host ""
Write-Host "# Test SSH banner:" -ForegroundColor Gray
Write-Host "nc $PublicIP 22"
Write-Host ""
Write-Host "# Test Telnet:" -ForegroundColor Gray
Write-Host "nc $PublicIP 23"
Write-Host ""
Write-Host "# Test HTTPS (TLS ClientHello + JA3):" -ForegroundColor Gray
Write-Host "openssl s_client -connect $PublicIP:443 -servername test < /dev/null 2>&1 | head -20"
Write-Host ""
Write-Host "# Dashboard is at http://127.0.0.1:8788/ (only on this machine)" -ForegroundColor Green
Write-Host ""
Write-Host "⚠  Only forward the ports listed above. No others." -ForegroundColor Yellow
Write-Host "⚠  Never forward the dashboard port ($dash_port) to the internet." -ForegroundColor Red
Write-Host "⚠  Run verification from a VPS, phone hotspot, or ask a friend — NOT from your own LAN." -ForegroundColor Yellow