# sentinel-hp — internet honeypot sensor

## Purpose
A **low-interaction honeypot** that sits on the owner's Windows PC, is reachable from the public
internet (router port-forward), and records what bots/sweepers try to do. It exists only to
**observe and log**. It must never become a way into the owner's network or a weapon used against
anyone else.

Public IP seen at setup: `103.231.162.153` (real, not CGNAT). LAN IP: `192.168.0.128` (Wi-Fi /24).
Host has ~1.1 GB free RAM → **no** Docker/T-Pot/Elastic stack. Single native Rust binary only.

## Hard safety law (invariants — never break, ever)
These are the whole point of the project. A change that violates one of them is wrong even if it
works.

| # | Rule | Enforced by |
|---|---|---|
| INV-NO-EXEC | Attacker input is **never** executed. No `std::process::Command`, no shell-out, no script interpreter, no dynamic lib load, no deserialising untrusted bytes into code. The fake shell only pattern-matches text and prints canned strings. | grep in CI/selftest (`selftest` checks the binary source path is clean) |
| INV-NO-EGRESS | The sensor opens **zero outbound sockets**: no HTTP client, no DNS lookups of attacker hostnames, no telemetry, no "verify this URL", no auto-fetch of malware URLs. Nothing found in an attack is ever contacted. If it is compromised, it cannot reach out. | `deploy\harden.ps1` adds a Windows firewall **outbound block** on the exe, and the code has no outbound call sites |
| INV-NO-LAN | The sensor must not be able to talk to `192.168.0.0/24`, the router, or any host on the LAN. Outbound block rule covers all private ranges. | `deploy\harden.ps1`; `selftest --check-egress` reports the rule state |
| INV-NO-DROP | Attacker uploads are **never written to disk** as files. Record metadata only: SHA-256, size, MIME guess, first 2048 bytes as escaped hex inside the JSON log. URL payloads are listed, not downloaded. | payload handling in `src/payload.rs` |
| INV-NO-PLAIN-PASS | Attempted passwords are stored hashed (SHA-256, 12-hex prefix) by default. `log.secrets = "plain"` exists for short research windows and must print a warning when enabled. | `src/secret.rs` |
| INV-CAPS | Every read is bounded, every session has timeouts, per-IP + global connection rate limits, max concurrent sessions, log rotation with a hard total-size cap. It must not be turnable into a DoS/amplifier or fill the disk. | `src/net.rs` guard, `src/event.rs` sink |
| INV-NO-REFLECT | UDP listeners **never reply**. A reply bigger than the request = reflection amplifier. Log and drop. | `src/protos/udp.rs` |
| INV-DASH-LOCAL | The dashboard binds `127.0.0.1` only by default. LAN access needs explicit config **and** a token. The dashboard is never forwarded to the internet. | `src/dash.rs` bind check at startup |
| INV-NO-PRIV | Runs as the normal (non-elevated) user, no admin, no service install that grants SYSTEM. | `deploy\` scripts warn, don't elevate |

## Layout
```
Cargo.toml            crate: sentinel-hp (lib + bin)
src/lib.rs            module wiring
src/main.rs           CLI: run | report | selftest | expose | harden | secrets
src/config.rs         TOML config + sane defaults + validation
src/event.rs          Event model + JSONL sink (rotation, size cap) + live metrics
src/net.rs           listener harness: accept loop, rate limiter, session caps, timeouts
src/http.rs           shared HTTP/1.1 parse+serialise (used by web honeypot AND dashboard)
src/sigs.rs           attack signature engine (substring/byte patterns, severity)
src/payload.rs        bounded payload capture, sha256, hex/ascii dump, upload metadata
src/secret.rs         credential hashing / redaction
src/shell.rs          fake busybox/Cisco/RouterOS shell — text in, canned text out, never executes
src/md5.rs            hand-rolled MD5 (JA3)      src/sha256.rs  hand-rolled SHA-256
src/tls.rs            TLS ClientHello parse → SNI, versions, ciphers, JA3
src/geo.rs            offline IP→country via text blocklist files (no network fetch)
src/report.rs         CLI text report (last 24h/7d)
src/protos/*.rs       telnet, ssh, http, https, ftp, smtp, mysql, redis, postgres, mongo,
                      memcached, raw, decoy, udp
assets/dashboard.html embedded single-file live dashboard (dark, zero CDN, no external assets)
configs/sentinel.toml default config (copy of built-in defaults)
configs/country_blocks.txt  offline IP-range→country table
deploy/harden.ps1     firewall: block outbound for exe + allow inbound ports (admin)
deploy/expose.ps1     prints router port-forward table + verifies from the outside
deploy/run-sensor.ps1 start/stop/status as the current user
data/                 runtime: logs/, state/  (gitignored)
docs/                 SETUP.md, THREAT-MODEL.md, ANALYSIS.md
```

## Commands
```powershell
# build (always release: small, fast, no debug RAM bloat)
cd C:\1_SAJID\CSTools\Honeypot ; cargo build --release

# run the sensor with the default config
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe run

# one-shot check that the invariants hold + ports bind + logs write
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe selftest

# what got hit today
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe report --last 24h

# dashboard is served by the running sensor at http://127.0.0.1:8788/
cd C:\1_SAJID\CSTools\Honeypot ; .\target\release\sentinel-hp.exe harden   # prints/runs firewall step
```

## Conventions
- Rust 2021, `tokio` for async. Deps stay **few and boring**; no crate may open a socket on its own
  (no reqwest, no trust-dns/hickory, no openssl). `russh` is the only heavy allowed exception and
  must use the `ring` backend, never `aws-lc-rs` (needs cmake).
- Every protocol module: `pub async fn handle(sess: &mut Session) -> Result<()>` shape. No module
  touches the filesystem except `event.rs` (logs) and `config.rs`/`state.rs`.
- All attacker-controlled data crosses one boundary: `Payload` (bounded bytes). Nothing else.
- Log lines are JSONL, one event per line, `ts` in local time with offset. Never log secrets in
  plain unless configured, and never log a whole payload as UTF-8 text (escape it).
- Errors are recorded as events, never `panic!`/`unwrap()` on network paths. `?` + record.
- Windows: bind `0.0.0.0`, never `::` (Hyper-V/Tailscale adapters cause conflicts).

## Failure behaviour
- A port that cannot bind (owner's other software owns it): log a warning event, skip that service,
  keep running. Never exit.
- Log dir unwritable or full: stop accepting new sessions, keep dashboard up, loud warning in
  `status`.
- Any inbound burst over the rate limit: silently close (no RST storms) and emit `throttled`.
- Unknown/garbage protocol: fall back to raw capture + `unidentified` event. Never error the process.
- `selftest` must exit non-zero if any invariant check fails, so it is usable as a gate.
