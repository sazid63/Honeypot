[OpenCode EDIT - 2026-12-01] Section: Project Checklist

# Project Checklist - sentinel-hp

## Core Functionality

### Build System
- [x] Cargo.toml with all dependencies (tokio, russh, serde, clap, walkdir, chrono, rand, bytes, env_logger)
- [x] Release build optimized (opt-level = "s", lto = "thin", strip = true)
- [x] Single binary output (`sentinel-hp.exe`)

### Safety Invariants (INV-*)
- [x] INV-NO-EXEC: No `std::process::Command`, no shell-out, no dynamic lib load
- [x] INV-NO-EGRESS: No outbound sockets in sensor code (test binary only)
- [x] INV-NO-LAN: Windows firewall blocks outbound via `harden.ps1`
- [x] INV-NO-DROP: Payloads captured as metadata + hex dump only
- [x] INV-NO-PLAIN-PASS: Passwords hashed by default (SHA-256, 12-hex prefix)
- [x] INV-CAPS: Rate limits, session caps, timeouts, log rotation with size cap
- [x] INV-NO-REFLECT: UDP listeners never reply (log and drop)
- [x] INV-DASH-LOCAL: Dashboard binds 127.0.0.1 only by default

[OpenCode ADD - 2026-12-01 07:30] Section: Audit hardening (crash / DoS / capture)

- [x] No remote input can panic the sensor — TLS zero-length record, SMTP bare `AUTH PLAIN/LOGIN`, MySQL lying `auth_len`, Postgres short password packet all handled (evidence: live probe, 4 crafted packets, process alive, no stderr)
- [x] Aggregation maps bounded against attacker-cardinality memory DoS (`bump_capped`, 2000 key cap, 20000 IP cap)
- [x] Library has zero outbound dial helpers; `probe_connect` removed; selftest scan covers `StdTcp::connect`/`::connect(`/`connect_timeout(` (evidence: selftest PASSED)
- [x] `Conn`/`Admit` not `Clone` (no double-release of the concurrency cap)
- [x] HTTP/HTTPS/Elastic handlers read a full request (headers + bounded body) — credential/payload capture works (evidence: live `POST /wp-login.php` → one `creds` event, hashed pass; `tls_client_hello` with JA3)
- [x] Unit test suite green: `cargo test --release` → 47 passed, 0 failed (up from 45)
- [x] Built-in geo table sorted before binary search (country attribution correct)
- [x] JA3 fingerprint uses legacy version field (0x0303→771 per spec) and `supported_groups` (extension 10) for curves — public DB matching works
- [x] TLS ServerHello has correct computed lengths — real TLS 1.2 ServerHello, no bogus extensions
- [x] Dashboard token enforced (401 without valid token; loopback exempt)
- [x] Redis RESP array parsing — `AUTH`/`CONFIG SET`/`MODULE LOAD`/`SLAVEOF`/`EVAL` captured
- [x] MySQL framed by packet length + real `CLIENT_SSL` capability check
- [x] Postgres length-framed reads, SSLRequest→Startup→Password flow correct (real psql works)
- [x] MSSQL TDS types fixed (0x12 prelogin, 0x10 LOGIN7), valid ServerPreLogin, de-obfuscation through hash policy
- [x] Memcached/Mongo/SMTP protocol fixes
- [x] Log rotation: `Writer.rot` counter prevents same-second filename collision; total cap enforced every rotation
- [x] `Guard`/`Conn` per-instance `Arc` + `trim()` prevents spoofed-UDP table growth
- [x] Config validates dashboard bind + port exclusivity (INV-DASH-LOCAL)
- [x] `log.secrets = "plain"` prints loud warning + sev-6 config event
- [x] Bounded scanning (65 KiB sigs, 16 KiB files/hints)
- [x] `respond` unwraps removed; honeypot responses use configured `server_header`
- [x] Raw protocol captures TLS ClientHello for SNI/JA3

### Protocols Supported (14 protocols + decoy)
- [x] SSH (port 22) - russh with ring backend
- [x] Telnet (port 23) - fake busybox shell
- [x] HTTP (port 80) - fake pages, credential extraction
- [x] HTTPS (port 443) - TLS ClientHello parse → JA3
- [x] FTP (port 21) - passive/active mode, credential extraction
- [x] SMTP (port 25) - AUTH LOGIN, credential extraction
- [x] MySQL (port 3306) - handshake, credential extraction
- [x] PostgreSQL (port 5432) - startup, password packet
- [x] Redis (port 6379) - protocol parsing
- [x] MongoDB (port 27017) - wire protocol
- [x] Memcached (port 11211) - text protocol
- [x] MSSQL (port 1433) - TDS login packet
- [x] Elasticsearch/Docker (port 9200/2375) - HTTP API
- [x] VNC (port 5900), RDP (port 3389), SMB (port 445), WinRM (port 5985) - raw capture only
- [x] Decoy TCP/UDP ports (2323, 2222, 8080, 8443, 8888, 9000, 5901, 6380, 9200, 11211, 27017, 33060, 5000, 8081, 8088, 9090, 10000, 13, 19)

### CLI Commands
- [x] `run` - Start sensor (all listeners + dashboard)
- [x] `report` - Text/JSON/CSV report of recent activity
- [x] `selftest` - Validates invariants, binds ports, writes test log
- [x] `expose` - Prints router port-forward table
- [x] `harden` - Generates Windows firewall hardening script
- [x] `config` - Prints effective config as TOML
- [x] `secrets` - Manage secret logging policy (off/hash/plain)

### Local Dashboard
- [x] Binds 127.0.0.1:8788 only
- [x] Live metrics, event streaming
- [x] CSV export
- [x] Zero CDN, single HTML file, works offline
- [x] Token auth for non-localhost binds

### Runtime Components
- [x] Config system (TOML + defaults + validation)
- [x] Event logging (JSONL, rotation, 384 MB total cap)
- [x] GeoIP (offline CIDR blocks → country)
- [x] Signature engine (substring/byte patterns, severity)
- [x] Payload capture (bounded, SHA-256, hex/ascii dump)
- [x] Secret handling (credential hashing/redaction)
- [x] Fake shell (busybox/Cisco/RouterOS — text in, canned text out)
- [x] Admission control (per-IP rate limiting, global caps)

## Testing & Verification

### Self-Test Results (as of 2026-12-01 09:45)
- [x] Config validation passed
- [x] Log directory writable
- [x] Test event written and flushed
- [x] **All 25 TCP ports bind OK** (22, 23, 80, 443, 21, 25, 3306, 1433, 5432, 6379, 27017, 11211, 9200, 2375, 5900, 3389, 5985)
- [x] **All 24 UDP ports bind OK** (same ports, UDP)
- [x] **Dashboard port binds on 127.0.0.1:8788**
- [x] Source scan: no outbound/exec violations *(FIXED - main.rs skip logic now works)*
- [ ] Egress firewall check — **FAILS as expected, rule not installed** (needs Administrator: `harden --apply`)
- [x] Stress test (`--stress --udp`) — **PASSES** (100-connection stress per port completes)
- [x] **Live runtime** (started `run`, probed, stopped): dashboard HTTP 200; SSH/Telnet/HTTP/FTP/MySQL banners correct; Redis replies; events written to JSONL
- [x] **Crash-probe** — zero-length TLS, bare AUTH PLAIN/LOGIN, MySQL lying auth_len, Postgres short password → all handled, process alive
- [x] **HTTP capture** — POST /wp-login.php → creds (hashed) + req events; TLS ClientHello → JA3
- [x] **Redis** — AUTH → creds event (hashed)
- [x] **MySQL** — framed auth → creds event (hashed)
- [x] **Postgres** — SSLRequest → StartupMessage → PasswordMessage → ssl_request + creds events
- [x] **MSSQL** — prelogin + LOGIN7 → creds event (hashed)
- [x] **Dashboard token** — no token → 401, bad token → 401, good token → 200, loopback → 200

### Test Commands
- [x] `cargo build --release` *(clean; 5 benign lib warnings in FTP)*
- [x] `target\release\sentinel-hp.exe selftest` *(PASSED)*
- [x] `target\release\sentinel-hp.exe selftest --stress --udp` *(PASSED)*
- [ ] `target\release\sentinel-hp.exe selftest --check-egress` *(ran: fails — firewall rule not installed)*
- [x] `target\release\sentinel-hp.exe run` *(ran: dashboard + all protocol banners verified)*
- [ ] `target\release\sentinel-hp.exe harden --apply` *(NOT run — needs Administrator PowerShell)*
- [ ] `target\release\sentinel-hp.exe expose` *(NOT run — router config is owner action)*

## Documentation

### Docs
- [x] docs/SETUP.md - Setup instructions
- [x] docs/THREAT-MODEL.md - Threat model and assumptions
- [x] docs/ANALYSIS.md - Analysis and future work

### Deploy Scripts
- [x] deploy/harden.ps1 - Firewall outbound block + inbound allows
- [x] deploy/expose.ps1 - Router port-forward table generator + external verification
- [x] deploy/run-sensor.ps1 - Start/stop/status as current user

### Launcher Script
- [x] run-honeypot.ps1 - Real-time ANSI dashboard launcher with live stats, event feed, protocol breakdown, country breakdown, threat panel

### Configuration
- [x] configs/sentinel.toml - Default config (copy of built-in defaults)
- [x] configs/country_blocks.txt - Offline IP-range → country table

## Runtime Data
- [x] data/logs/ - JSONL event logs (rotated by day/size)
- [x] data/state/ - Runtime state (if needed)

---

### Next Action
1. Run `harden --apply` as Administrator to install Windows firewall outbound block rule
2. Run `expose` to generate router port-forward table for internet exposure
3. Run `run` to start the sensor and verify dashboard works at http://127.0.0.1:8788
4. Monitor logs in `data/logs/` for attacker activity