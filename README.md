# sentinel-hp

A **low-interaction internet honeypot sensor** in a single native Rust binary.

It listens on common service ports (SSH, Telnet, HTTP/HTTPS, FTP, SMTP, MySQL, Postgres,
Redis, MongoDB, Memcached, MSSQL, Elasticsearch, Docker API, VNC, RDP, SMB, WinRM + decoy
TCP/UDP ports), talks just enough of each protocol to look real, and records everything
attempted against it to JSONL logs plus a local live dashboard.

It exists to **observe and log** — nothing more.

## Why you can point this at the open internet from your PC

Eight invariants are enforced by code, and backed by a Windows Firewall rule:

| # | Invariant | Meaning |
|---|---|---|
| 1 | `INV-NO-EXEC` | Attacker input is never executed. The fake shell matches text and prints canned strings. |
| 2 | `INV-NO-EGRESS` | The sensor opens zero outbound sockets. No HTTP client, no DNS, no telemetry. |
| 3 | `INV-NO-LAN` | It cannot reach `192.168.0.0/24`, the router, or any private range. |
| 4 | `INV-NO-DROP` | Uploads are never written to disk. SHA-256 + bounded hex excerpt only. |
| 5 | `INV-NO-PLAIN-PASS` | Attempted passwords are hashed by default. |
| 6 | `INV-CAPS` | Bounded reads, timeouts, per-IP and global rate limits, log rotation with a hard size ceiling. |
| 7 | `INV-NO-REFLECT` | UDP listeners never reply — no reflection amplifier. |
| 8 | `INV-DASH-LOCAL` | The dashboard binds `127.0.0.1` only. Never forward it. |

`INV-NO-PRIV`: it runs as your normal user, no admin, no SYSTEM service.

Run `sentinel-hp selftest` to check them all; it exits non-zero if any fail.

## Quick start

```powershell
git clone <this repo> ; cd Honeypot
cargo build --release
.\target\release\sentinel-hp.exe selftest
.\target\release\sentinel-hp.exe expose      # port-forward table for your router
.\deploy\harden.ps1 -Apply                   # Administrator: blocks outbound, opens inbound
.\target\release\sentinel-hp.exe run
start http://127.0.0.1:8788/
```

Full walkthrough: [`docs/SETUP.md`](docs/SETUP.md)
What it still can't protect you from: [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md)
Turning logs into intelligence: [`docs/ANALYSIS.md`](docs/ANALYSIS.md)
Acceptance criteria: [`CHECKLIST.md`](CHECKLIST.md)

## CLI

| Command | Purpose |
|---|---|
| `run` | start the sensor + dashboard |
| `report --last 24h [--format csv]` | text/CSV summary of logged activity |
| `selftest [--check-egress]` | verify invariants, bind ports, write a log line |
| `expose` | print the router port-forward table and external verification steps |
| `harden` | show/apply the Windows Firewall rules |
| `config` | print the effective config (defaults filled in) |
| `secrets on|off` | toggle plaintext credential capture for a research window |

## Requirements

- Windows 10/11 x64 (Linux builds too — the code is portable, the hardening script is not)
- ~120 MB RAM idle, single core
- Rust 1.75+ to build; nothing needed to run
- A genuinely public WAN IP (no CGNAT) for inbound traffic to reach you

## License

Provided as-is for research and personal defence. You are responsible for your ISP's terms
of service and the laws of your jurisdiction. Do not use the collected data to attack anyone.

## Related defensive lab

For a different view of security events, [HomeSIEM's synthetic dashboard preview](https://github.com/sazid63/HomeSIEM/blob/e05ea1d134c5f285d9dfb8b814e7b174113b7ae8/docs/homesiem-demo.png) shows a triage screen without exposing a real home network. It is a separate project, not an integration with this sensor.
