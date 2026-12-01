[OpenCode ADD - 2026-12-01] Section: Lessons

# LESSON.md — sentinel-hp

Learned preferences and how to work on this project. Append dated entries; do not delete old ones.

## 2026-12-01

### Build & tooling
- Build with `cargo build --release` from `C:\1_SAJID\CSTools\Honeypot`. Always release — the host has ~1.1 GB free RAM and debug builds bloat it.
- `cargo fix` needs `--allow-dirty --allow-no-vcs` because this folder is not a git repo.
- `cargo fix --lib -p sentinel-hp --release --allow-dirty --allow-no-vcs` cleaned 35 warnings in one shot — use it first before hand-fixing.
- The lib is named `sentinel` (not `sentinel-hp`). From `src/main.rs` (the binary crate), import library modules as `use sentinel::config::...`, `sentinel::net::...`, etc. Using `crate::config` in main.rs fails.
- `main.rs` deliberately contains test-only code (`std::process::Command` for the firewall check, `TcpStream::connect` for the stress test). The selftest source-invariant scan must skip `main.rs` (skip by file name, not path suffix) — otherwise it false-flags and FAILS.

### Runtime pitfalls hit
- **russh host key must be raw PEM text**, not base64. `PrivateKey::from_openssh(...)` expects a string starting with `-----BEGIN OPENSSH PRIVATE KEY-----`. Storing the PEM base64-encoded makes it panic `Encoding(Pem(Preamble))`. With `panic = "abort"` in release, that panic kills the entire sensor at startup — so never `.expect()` on the key; log + disable the SSH listener and keep running.
- When verifying runtime, start the exe with `Start-Process ... -RedirectStandardError`, probe ports, then read stderr — a startup panic shows up there and never on the dashboard (which never binds because the process already died).
- Redis has no server banner: it waits for the client to send a command. A read-timeout on connect is normal; send `PING\r\n` to confirm it replies.

### Verification habits that worked
- Probe each honeypot port with raw `TcpClient` and read the first banner to confirm the right fake service is answering.
- Confirm events actually land in `data/logs/events-*.jsonl` — bind events plus at least one request event.
- `selftest --check-egress` legitimately FAILS until `harden --apply` is run in an **Administrator** shell. Check `IsAdmin` before claiming the egress rule is missing.

### Safety / scope reminders
- This session's shell is NOT elevated. Firewall apply and router port-forward are owner actions — hand them off, do not try to self-elevate.
- Never forward the dashboard port (8788) to the internet.
- The 12 remaining compiler warnings are cosmetically dirty but harmless; do not "fix" them by deleting the credential-capture paths — FTP/MySQL/PG/MSSQL still log credentials correctly.

### Audit lessons (2026-12-01, second pass)
- **Run `cargo test --release` before trusting a "clean" build.** The project had 9 broken unit tests nobody had run; most were wrong expectations, but two exposed real bugs (unsorted geo table; Cisco `enable` prompt). A green build is not a green test suite.
- **`panic = "abort"` turns any index/slice panic on untrusted bytes into a one-packet remote kill.** When touching a parser, check every `buf[i]`, `&x[a..b]` and `a - b` against attacker-controlled lengths; prefer `strip_prefix`/`saturating_*`/`.min(len)` over fixed offsets.
- **An unused helper can still violate an invariant.** `probe_connect` had no callers but kept the crate's only outbound `connect`; deleting it made INV-NO-EGRESS true at the source level, not just at runtime. Then make the selftest scan match the *ways* the call can be written (`StdTcp::connect`, `::connect(`, `connect_timeout(`).
- **A handler that reads "one line" is not reading HTTP.** `Request::parse` on the request line alone silently produces no headers/body/creds. Use `Session::read_http_request()` (head + bounded Content-Length body) and compute the body offset from the raw `\r\n\r\n`, never from re-summed line lengths.
- **Binary protocols (TLS) must be read with `fill()`, not `line()`** — `line()` waits for `\n` that may never appear in a ClientHello.
- Aggregation hashmaps keyed by attacker data are a memory-DoS unless capped; cap the *number of distinct keys*, keep counting totals.

### Deep audit lessons (second pass continued)
- **JA3 is a spec, not a heuristic.** The legacy `version` field (771 for TLS 1.2) is the one used in JA3 strings, not the highest `supported_versions`. Using the wrong field makes every fingerprint mismatch public databases. Extension 10 is `supported_groups` (elliptic curves), not `key_share_groups`. Read the spec, not assumptions.
- **Wire-format honesty matters for credential capture.** A fake ServerHello with wrong lengths is discarded by real clients; the sensor never sees the credentials. Rebuild responses with correct computed lengths.
- **Token auth must be enforced, not just generated.** A token logged at startup but never checked is useless. Check it on every request (query param, header, bearer) with constant-time comparison.
- **RESP arrays are the Redis protocol.** Parsing line-by-line misses `AUTH user pass` (3 elements) and structured commands like `CONFIG SET dir /tmp`. Full array parser required.
- **Protocol state machines must handle the real handshake.** Postgres SSLRequest must be replied `N` *then continue* to read StartupMessage. MSSQL TDS types (0x12 prelogin, 0x10 LOGIN7) must match the spec. Wrong types = silent protocol failure.
- **Log rotation needs a monotonic counter.** Same-second size rotations collide without a `rot` counter; total-size cap must be enforced on *every* rotation, not just day change.
- **Global mutable state is a panic hazard.** Process-global `GUARD` + `clone_arc` meant a single `Conn` drop could underflow the concurrency cap if cloned. Per-instance `Arc<Guard>` + `try_admit(self: &Arc<Self>)` eliminates the hazard.
- **Config validation is the last line of defence.** Refuse any listener sharing the dashboard port (INV-DASH-LOCAL); validate dash.bind is IP/localhost; wildcard dash bind = hard error.
- **Plaintext secrets config must be loud.** `log.secrets = "plain"` now prints a `*** DANGER ***` warning at startup and writes a sev-6 `config` event — makes it auditable.
- **Bound every attacker-controlled scan loop.** Signature scan capped at 65 KiB; file/hint extraction capped at 16 KiB. Prevents CPU-DoS on large uploads.
- **`respond().unwrap()` on network paths violates project convention.** Replaced with `.is_ok()` checks; responses use the configured `[web] server_header` so the honeypot identity is consistent.
- **Raw/unknown protocols can still yield TLS intelligence.** Reading 1 KiB then parsing ClientHello for SNI/JA3 works even on non-HTTPS ports (e.g., 5900 VNC with TLS).

### 2026-12-01 10:45 — PowerShell Script Encoding
- **PowerShell 5.1 parser cannot handle UTF-8 files with ANSI escape sequences and emoji** — causes `Unexpected token '}'` parser errors on valid syntax.
- **Solution**: Write scripts as ASCII with explicit `\e[` escape sequences (not literal ESC bytes). The `run-honeypot.ps1` uses `"`e[0m"` style escapes and ASCII flag codes like `[CN]` `[US]` instead of emoji.
- **Verification**: Run with `powershell -NoProfile -ExecutionPolicy Bypass -File .\run-honeypot.ps1` — the ASCII version parses and runs; the UTF-8 version with literal escapes fails to parse.
- **Debugging tip**: If a .ps1 file shows parser errors on valid-looking braces, check encoding and non-ASCII characters first. Use `Get-Content -Encoding ASCII` to read back and verify.

