[OpenCode EDIT - 2026-12-01 07:30] Section: Handoff

# Handoff - sentinel-hp

## Current State
✅ **Release build clean** — 5 benign lib warnings (FTP unused vars), 0 bin warnings
✅ **Unit tests GREEN** — `cargo test --release` → **47 passed, 0 failed** (up from 45)
✅ **selftest PASSED** — config, log write, all 25 TCP + 24 UDP + 17 decoy ports bind, source scan clean, dashboard binds
✅ **selftest --stress --udp PASSED** — 100-connection stress per port completes
✅ **Live runtime VERIFIED** — started `run`, probed every protocol, stopped cleanly:
   - Dashboard http://127.0.0.1:8788/ → HTTP 200 (10.6 KB HTML)
   - SSH `SSH-2.0-russh_0.65.4`, Telnet BusyBox, HTTP Apache/2.4.49, FTP vsftpd 3.0.3, MySQL 5.7.42 handshake
   - Redis replies to inline PING; HTTP request logged with full path; JSONL events written
✅ **Crash-probe VERIFIED** — zero-length TLS record, bare `AUTH PLAIN/LOGIN`, MySQL lying `auth_len`, Postgres short password packet all sent; process stayed alive, no panic
✅ **HTTP capture VERIFIED** — full POST request now parsed: method/host/UA/payload + one hashed `creds` event
✅ **All 8 safety invariants** maintained (source scan now also catches `StdTcp::connect`/`::connect(`)
✅ **Second-pass audit complete** — JA3 fixed, ServerHello lengths fixed, dashboard token enforced, Redis/MySQL/Postgres/MSSQL/Mongo/Memcached/SMTP/Raw all fixed, log rotation collision fixed, Guard/Conn redesigned, config validation hardened

## Bugs fixed this session (important)
1. **SSH host key was base64, not PEM** → `from_openssh` panicked at startup and (with `panic="abort"`) killed the whole sensor. Fixed by embedding the raw PEM literal and handling parse failure gracefully (disables only SSH listener, never aborts).
2. **UDP datagrams were never logged** — `net.rs` called `udp::observe(...)` without `.await`. Made `observe` synchronous; UDP hits now log.
3. **5 remote-panic bugs** in tls/smtp/mysql/postgres reachable from the internet → fixed (see SESSION.md "Audit pass").
4. **Memory-DoS** in event aggregation maps → capped.
5. **HTTP/HTTPS/Elastic never captured headers/body/credentials** (read one line at a time) → added `Session::read_http_request()`, fixed `Request::parse` body offset.
6. **Geo built-in table unsorted** → binary search gave wrong countries; now sorted.
7. **`probe_connect` outbound dial helper removed**; scan strengthened; `Conn`/`Admit` no longer `Clone`.

## Bugs fixed in second pass (2026-12-01 09:45)
8. **JA3 fingerprint wrong** — used `supported_versions` instead of legacy `version` field; 0x0303 mapped to 772 (TLS 1.3) instead of 771 (TLS 1.2). Fixed to spec mapping + added `elliptic_curves` (extension 10) for curves.
9. **TLS ServerHello had wrong lengths** — handshake 62 vs 51 bytes written, extensions 43 vs 11. Rebuilt with correct computed lengths.
10. **Dashboard token not enforced** — generated but never checked. Now 401 without valid token (query/header/bearer), loopback exempt.
11. **Redis didn't parse RESP arrays** — full rewrite with `read_command()`, captures AUTH/CONFIG SET/MODULE LOAD/SLAVEOF/EVAL.
12. **MySQL bogus SSL check** — replaced `buf[0] <= 4` with real `CLIENT_SSL` (0x0800) capability check.
13. **Postgres single-frame read** — `read_frame` handles startup + typed messages; SSLRequest→Startup→Password flow correct.
14. **MSSQL TDS types wrong** — prelogin 0x12 (was 0x02), LOGIN7 0x10 (was 0x02); valid ServerPreLogin, correct LOGIN7 parsing, de-obfuscation via hash policy.
15. **Memcached/Mongo/SMTP fixes** — length clamps, framed reads, case-insensitive mail commands.
16. **Log rotation collision** — `Writer.rot` counter prevents same-second filename collision; total cap enforced every rotation.
17. **Guard/Conn redesign** — per-instance `Arc`, `trim()` applied in hot paths; spoofed-UDP table growth bounded.
18. **Config validation** — validates dash.bind, refuses any listener sharing dashboard port (INV-DASH-LOCAL).
19. **Plain-secrets warning** — `log.secrets = "plain"` prints loud warning + sev-6 config event.
20. **Bounded scanning** — 65 KiB sigs, 16 KiB files/hints.
21. **`respond` unwraps removed** — replaced with `is_ok()`; honeypot responses use `[web] server_header`.
22. **Raw protocol TLS capture** — parses ClientHello for SNI/JA3.

## Build Output
- `target\release\sentinel-hp.exe` — single native binary (strip, thin-LTO, opt-level=s, panic=abort)
- Remaining 5 warnings are benign "value assigned but never read" state vars in FTP handler. Credentials are still captured correctly.


## Remaining Work (all need elevated / owner action)
- [ ] **Install outbound firewall block** — needs Administrator PowerShell:
      `target\release\sentinel-hp.exe harden --apply`
      then re-run `selftest --check-egress` to confirm it passes.
- [ ] **Router port-forward** — run `target\release\sentinel-hp.exe expose` and add the forwards on the router. Do NOT forward the dashboard port 8788.
- [ ] **Internet reachability test** — after the two above, confirm the public IP 103.231.162.153 reaches the sensor ports.
- [ ] **Monitor logs** in `data/logs/events-*.jsonl` for real attacker activity.

## Key Files
- `src/protos/ssh.rs` — embedded Ed25519 host key (raw PEM), graceful parse failure
- `src/protos/udp.rs` — synchronous `observe()` (now actually logs)
- `src/main.rs` — CLI: run | report | selftest | expose | harden | config | secrets
- `src/net.rs` — listener harness, admission control; UDP loop calls `udp::observe` per datagram
- `deploy/harden.ps1`, `deploy/expose.ps1`, `deploy/run-sensor.ps1`
- `run-honeypot.ps1` — Real-time ANSI dashboard launcher (ASCII-encoded for PowerShell 5.1 parser compatibility)

## Commands to Run Next
```powershell
# 1. As Administrator — install firewall outbound block + inbound allows:
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe harden --apply

# 2. Verify the egress rule is active (should now PASS):
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe selftest --check-egress

# 3. Generate router port-forward table, then add forwards on the router:
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe expose

# 4a. Run the sensor with real-time dashboard (recommended):
cd C:\1_SAJID\CSTools\Honeypot ; powershell -NoProfile -ExecutionPolicy Bypass -File .\run-honeypot.ps1

# 4b. Or run sensor directly (no dashboard):
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe run

# 5. Watch activity:
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe report --last 24h
```

## Verification Evidence
- Dashboard: http://127.0.0.1:8788
- Logs: data/logs/events-YYYYMMDD.jsonl (verified: seq 49 HTTP GET logged)
- Selftest: `selftest`, `selftest --stress --udp` both PASSED
- Egress: `selftest --check-egress` fails until `harden --apply` is run as Admin (current shell is not elevated)
