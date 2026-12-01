# Sentinel-HP — Threat Model & Residual Risks

## Scope
This document describes what Sentinel-HP **does not** protect against, and the
assumptions you must accept when running a honeypot on your personal Windows PC
connected to your home LAN.

## The core promise (what we enforce)
| Invariant | Enforcement |
|-----------|-------------|
| Attacker input never executed | No `Command::new`, no shell, no dynamic loading. Fake shell is a text→text map. |
| No outbound connections | Windows Firewall outbound block on the exe + zero `TcpStream::connect`/`UdpSocket::send` in source. |
| No LAN access | Outbound block covers all private ranges. Sensor cannot reach router, other PCs, NAS, etc. |
| No attacker files on disk | Payloads → SHA-256 + bounded hex/text excerpt. No `File::create` on attacker bytes. |
| No password leaks | Default `secrets = "hash"` stores only SHA-256 prefix. |
| No DoS / disk fill | Rate limits, session caps, timeouts, log rotation with 384 MB hard ceiling. |
| No reflection amplifier | UDP listeners never send a reply. |
| Dashboard not internet-exposed | Binds `127.0.0.1` by default; LAN requires token. |

## Residual risks (what CAN still go wrong)

### 1. Windows kernel / driver vulnerabilities
If an attacker sends a malformed packet that triggers a **kernel bug** in the Windows
TCP/IP stack (e.g. CVE-2022-34718, CVE-2023-23397), the sensor process doesn't need
to be compromised — the OS itself is. Mitigation: keep Windows patched.

### 2. Firewall bypass / misconfiguration
- The outbound block is a **user-mode firewall rule**. A local admin process *could*
  delete/modify it. The sensor cannot protect against a malicious admin on the same host.
- If you run `harden.ps1` without `-Apply`, the block doesn't exist.
- If you forward the dashboard port (8788) to the internet, your attack logs become public.

### 3. Log tampering / denial
- The sensor writes JSONL to `data/logs/`. A local admin (or ransomware running as your
  user) can delete/encrypt/modify these files. The sensor has no integrity protection
  (no signed logs, no remote replication).
- If the log disk fills *faster* than rotation can keep up (unlikely with the 384 MB cap
  and rate limits), the sensor stops accepting new sessions but keeps the dashboard up.

### 4. Protocol emulation bugs
- The fake SSH/Telnet/HTTP/MySQL/etc. handlers are **best-effort**. A crafted packet
  could trigger a panic (caught by the accept loop) or a logic bug that leaks a stack
  trace into the log. The sensor recovers (the connection is dropped), but the bug
  exists. We mitigate by:
  - Bounded reads everywhere (`Session::need`, `Session::line`, `Session::fill`)
  - No `unwrap()`/`expect()` on network paths — all `?` + event emission
  - `selftest` runs a stress test (100 rapid connects per port)

### 5. SSH host key
- By default an **ephemeral Ed25519 key** is generated at startup and never saved.
  This means every restart looks like a new host to scanners (good: they don't cache
  "known bad" keys). If you set `ssh.host_key_file`, that file is read **once at start**
  and never written. The key file itself must be protected by you.

### 6. Dashboard token (if you enable LAN access)
- If you change `dash.bind` to a LAN address and leave `dash.token` empty, a random
  token is generated and logged at startup. Anyone on the LAN who can read the log
  (or the console) gets the token. Treat the token like a password.

### 7. Credential logging in "plain" mode
- `secrets = "plain"` exists for short research windows. **It stores attempted passwords
  in cleartext in the JSONL logs.** If you enable it, you accept that those logs are
  now sensitive. Rotate them out (`log.keep_days`) and restrict file permissions.

### 8. ISP / legal
- Running a public honeypot may violate your ISP's ToS (some forbid "servers" on
  residential lines). Check your contract.
- Some jurisdictions treat "unauthorized access" laws broadly. You are **inviting**
  connections by port-forwarding, but you must not use the data to attack back.
- The sensor logs source IPs. If you share logs, you're sharing PII (IP addresses).

### 9. Supply chain / dependency compromise
- The sensor depends on ~30 crates (tokio, russh, serde, etc.). A malicious publish
  to crates.io could backdoor a build. Mitigation: `cargo audit` in CI, pin versions,
  `cargo vet` if you're serious.

### 10. Not a substitute for network segmentation
- **The right way** to run a honeypot is on a dedicated box / VPS / isolated VLAN with
  no route to your production LAN. This sensor is a *convenience* for learning and
  low-volume observation on a personal machine. It is not a production security control.

## What the sensor DOES NOT do
- ❌ No vulnerability scanning of attackers
- ❌ No malware download / sandboxing / detonation
- ❌ No active response (no blocking, no counter-hacking)
- ❌ No alerting / webhook / SIEM integration (you build that from the JSONL)
- ❌ No distributed deployment / central management
- ❌ No TLS termination for real HTTPS (the HTTPS honeypot does a fake ServerHello only)
- ❌ No SMB/RDP/VNC/WinRM protocol emulation (raw capture only)

## If you need more
| Need | Do this instead |
|------|-----------------|
| High-interaction | T-Pot / Cowrie / Dionaea on a dedicated VM (isolated network) |
| Malware analysis | Cuckoo Sandbox / CAPE / Joe Sandbox (offline) |
| Distributed sensors | Elastic + Fleet / Wazuh / Graylog agents on multiple VPS |
| Alerting | Tail the JSONL → your own script → ntfy / Pushover / email |
| Threat intel enrichment | Post-process logs with `ipinfo.io` / AbuseIPDB / GreyNoise (offline copy) |

## Summary
Sentinel-HP is **safe by construction** for the invariants it enforces. The residual
risks are the same as running *any* network-facing software on a Windows host: OS
vulnerabilities, local admin abuse, and legal/ToS considerations. If you accept those,
it's a useful learning tool. If you need production-grade detection, deploy on
dedicated infrastructure with proper segmentation.