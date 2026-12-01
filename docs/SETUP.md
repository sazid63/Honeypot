# Sentinel-HP — Quick Start

## What this is
A **low-interaction honeypot** that sits on your Windows PC, listens on common service ports,
and records what internet scanners/bots try to do. It **only observes** — it never executes
attacker code, never dials out, never writes attacker files to disk, and cannot be used to
pivot into your network.

## What this is NOT
- A high-interaction honeypot (no real OS, no container, no VM)
- A SIEM / full threat intelligence platform
- A replacement for a proper network sensor on a dedicated box / VPS / isolated VLAN

## 5-minute start

```powershell
# 1. Build (release = small, fast, low RAM)
cd C:\1_SAJID\CSTools\Honeypot
cargo build --release

# 2. Dry-run the firewall hardening (review what it will do)
.\deploy\harden.ps1

# 3. Apply the firewall rules (needs Administrator)
.\deploy\harden.ps1 -Apply

# 4. See the port-forward table for your router
.\deploy\expose.ps1

# 5. Configure your router: forward the listed TCP/UDP ports → 192.168.0.128
#    DO NOT forward port 8788 (dashboard).

# 6. Start the sensor
.\deploy\run-sensor.ps1 start

# 7. Open the local dashboard
start http://127.0.0.1:8788/
```

That's it. The sensor will begin logging connection attempts, credentials, payloads,
and attack signatures to `data/logs/events-YYYYMMDD.jsonl`.

## Verify it works from the internet
Ask a friend, use a VPS, or tether your phone — **do not test from your own LAN** (that
hits NAT loopback, not the real port-forward).

```bash
# From an outside machine:
nc -vz 103.231.162.153 22 80 443 23 21 3306 6379
curl -I http://103.231.162.153/
nc 103.231.162.153 22        # SSH banner
openssl s_client -connect 103.231.162.153:443 -servername test < /dev/null
```

## Daily use

| Task | Command |
|------|---------|
| Check status | `.\deploy\run-sensor.ps1 status` |
| View last 50 events | `.\deploy\run-sensor.ps1 logs` |
| Live tail | `.\deploy\run-sensor.ps1 tail` |
| Text report (last 24h) | `.\target\release\sentinel-hp.exe report --last 24h` |
| CSV export | `.\target\release\sentinel-hp.exe report --last 24h --format csv > out.csv` |
| Stop sensor | `.\deploy\run-sensor.ps1 stop` |

## Safety guarantees (enforced by code + firewall)

| Guarantee | How |
|-----------|-----|
| No attacker code execution | No `std::process`, no shell, no script interpreter, fake shell only prints canned text |
| No outbound connections | Windows Firewall **outbound block** on the exe; source has zero `connect()` calls |
| No LAN access | Outbound block covers all private ranges (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16) |
| No attacker files on disk | Payloads recorded as SHA-256 + hex excerpt + metadata only |
| No password leaks | Passwords stored as SHA-256 prefix by default (`secrets = "hash"` in config) |
| No DoS / disk fill | Per-IP + global connection limits, session timeouts, log rotation + 384 MB total cap |
| No reflection amplifier | UDP listeners **never reply** |
| Dashboard not exposed | Binds `127.0.0.1` only; LAN access requires explicit token |

## Hardware requirements (this build)
- Windows 10/11, x64
- ~120 MB RAM idle, < 200 MB under load
- 1 CPU core (tokio multi-threaded)
- Public IP (not CGNAT) — verified: `103.231.162.153`

## If you want to go further
- Read `docs\THREAT-MODEL.md` for the honest residual risks
- Read `docs\ANALYSIS.md` for how to turn logs into intelligence
- Deploy on a dedicated box / VPS / isolated VLAN for production use

## Uninstall / kill switch
```powershell
.\deploy\run-sensor.ps1 stop
# Remove the firewall rules created by harden.ps1
Get-NetFirewallRule -DisplayName "Sentinel-HP *" | Remove-NetFirewallRule
```