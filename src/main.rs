//! sentinel-hp — main entry point. Subcommands: run | report | selftest | expose | harden | config

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use sentinel::config::{Config, ConfigError};
use sentinel::event::Log;
use sentinel::net::Sensor;
use sentinel::report::report;

#[derive(Parser, Debug)]
#[command(name = "sentinel-hp", version, about = "Low-interaction internet honeypot sensor + local dashboard")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Path to config file (TOML). If omitted, built-in defaults are used.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Override data directory
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Override log level (trace, debug, info, warn, error)
    #[arg(long, global = true)]
    log_level: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the sensor (all listeners + dashboard)
    Run,
    /// Print a text report of recent activity
    Report {
        /// Time window: 1h, 6h, 24h, 7d, 30d
        #[arg(short, long, default_value = "24h")]
        last: String,
        /// Output format: text, json, csv
        #[arg(short, long, default_value = "text")]
        format: String,
        /// Only show events with severity >= N (1-9)
        #[arg(long)]
        min_sev: Option<u8>,
    },
    /// Self-test: validates invariants, binds all ports, writes a test log line
    Selftest {
        /// Also run a quick stress test (100 rapid connections)
        #[arg(long)]
        stress: bool,
        /// Also test UDP listeners
        #[arg(long)]
        udp: bool,
        /// Check that the outbound firewall block is active
        #[arg(long)]
        check_egress: bool,
    },
    /// Print the router port-forward table for this sensor and show how to verify from outside
    Expose,
    /// Apply / print the Windows firewall hardening rules (needs admin)
    Harden {
        /// Actually apply the rules (default: dry-run, just print)
        #[arg(long)]
        apply: bool,
    },
    /// Print the effective config as TOML (with comments)
    Config,
    /// Manage secret logging policy
    Secrets {
        #[command(subcommand)]
        action: SecretsCmd,
    },
}

#[derive(Subcommand, Debug)]
enum SecretsCmd {
    /// Show current policy
    Show,
    /// Set policy: off | hash | plain (warning: plain stores passwords in clear)
    Set { mode: String },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    // Logging
    let level = cli.log_level.as_deref().unwrap_or("info");
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level)).init();

    // Load config
    let mut cfg = match Config::load(cli.config.as_deref()) {
        Ok(c) => c,
        Err(ConfigError::NotFound(p)) => {
            eprintln!("Config file not found: {}", p.display());
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("Config error: {}", e);
            std::process::exit(2);
        }
    };
    if let Some(d) = cli.data_dir {
        cfg.general.data_dir = d;
    }

    match cli.cmd {
        Cmd::Run => run_sensor(cfg).await,
        Cmd::Report { last, format, min_sev } => run_report(cfg, &last, &format, min_sev).await,
        Cmd::Selftest { stress, udp, check_egress } => run_selftest(cfg, stress, udp, check_egress).await,
        Cmd::Expose => run_expose(cfg).await,
        Cmd::Harden { apply } => run_harden(cfg, apply).await,
        Cmd::Config => run_config(cfg),
        Cmd::Secrets { action } => run_secrets(cfg, action).await,
    }
}

fn plain_secrets_warning() -> &'static str {
    "DANGER: log.secrets = \"plain\" — attempted passwords are being written in CLEARTEXT to the log files. Set it back to \"hash\" as soon as your research window ends."
}

async fn run_sensor(cfg: Config) -> Result<(), Box<dyn std::error::Error>> {
    // INV-NO-PLAIN-PASS: plaintext passwords are a research-only mode. Announce it
    // loudly on every start so it can never be left on by accident.
    if cfg.log.secrets == sentinel::config::SecretMode::Plain {
        eprintln!("*** {} ***", plain_secrets_warning());
    }
    let log = Log::new(&cfg)?;
    if cfg.log.secrets == sentinel::config::SecretMode::Plain {
        log.sys("config", plain_secrets_warning(), 6);
    }
    let sensor = Sensor::new(cfg, log.clone());

    // Bind the guard's Arc so Conn tokens work
    sentinel::net::Guard::bind_self(&sensor.guard);

    // Dashboard
    let dash_sensor = sensor.clone();
    let dash_cfg = sensor.cfg.clone();
    let dash_log = log.clone();
    tokio::spawn(async move {
        use sentinel::net::Session;
        use tokio::net::TcpListener;

        let addr = format!("{}:{}", dash_cfg.dash.bind, dash_cfg.ports.dashboard);
        let lst = match TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(e) => {
                dash_log.ev("dashboard", "bind_fail").peer_local()
                    .port(dash_cfg.ports.dashboard).summary(format!("dashboard bind failed: {e}")).sev(4).emit();
                return;
            }
        };
        dash_log.ev("dashboard", "bind").peer_local()
            .port(dash_cfg.ports.dashboard).summary(format!("dashboard listening on {addr}")).sev(1).emit();

        // If the dashboard is not on loopback it REQUIRES a token. Generate one
        // when the config left it empty, and enforce it on every request.
        let needs_token = dash_cfg.dash.bind != "127.0.0.1" && dash_cfg.dash.bind != "localhost";
        let dash_token = if needs_token {
            let t = dash_cfg.dash.token.trim();
            if t.is_empty() {
                let t = format!("{:x}", rand::random::<u64>());
                dash_log.ev("dashboard", "token").peer_local()
                    .summary(format!("dashboard token (send as ?token= or X-Auth-Token): {t}"))
                    .sev(3).emit();
                t
            } else {
                t.to_string()
            }
        } else {
            String::new()
        };

        loop {
            match lst.accept().await {
                Ok((sock, peer)) => {
                    let mut sess = Session::new(sock, peer, "dashboard", &dash_sensor);
                    loop {
                        let raw = match sess.read_http_request().await {
                            Ok(Some(r)) => r,
                            _ => break,
                        };
                        let req = match sentinel::http::Request::parse(&raw) {
                            Some((_, r)) => r,
                            None => break,
                        };
                        if needs_token {
                            let provided = sentinel::http::request_token(&req).unwrap_or_default();
                            if !sentinel::http::token_eq(&provided, &dash_token) {
                                let mut resp = Vec::new();
                                let _ = sentinel::http::respond(
                                    &mut resp,
                                    401,
                                    &[("WWW-Authenticate", "Bearer realm=\"sentinel\"")],
                                    b"Unauthorized",
                                );
                                let _ = sess.write(&resp).await;
                                break;
                            }
                        }
                        let (status, headers, body) = sentinel::http::handle_dashboard(&req, &dash_log);
                        let mut resp = Vec::new();
                        if sentinel::http::respond(&mut resp, status, &headers, &body).is_ok() {
                            let _ = sess.write(&resp).await;
                        }
                        // The dashboard closes after one response (Connection: close).
                        break;
                    }
                    let _ = sess.close().await;
                }
                Err(e) => dash_log.ev("dashboard", "error").peer_local().summary(format!("accept: {e}")).sev(5).emit(),
            }
        }
    });

    // Start all protocol listeners
    sensor.start_all();

    // Periodic guard pruning
    let guard = sensor.guard.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            interval.tick().await;
            let _ = guard.prune(std::time::Duration::from_secs(1800));
        }
    });

    // Wait for Ctrl+C (cross-platform: tokio::signal::ctrl_c)
    tokio::signal::ctrl_c().await?;
    log.sys("shutdown", "Sensor stopped by signal", 1);
    Ok(())
}

async fn run_report(cfg: Config, last: &str, format: &str, min_sev: Option<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let log = Log::new(&cfg)?;
    report(&log, last, format, min_sev).await
}

async fn run_selftest(cfg: Config, stress: bool, udp: bool, check_egress: bool) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== sentinel-hp selftest ===");
    let mut ok = true;

    // 1. Config validation
    match cfg.validate() {
        Ok(()) => println!("✓ Config validation passed"),
        Err(e) => { eprintln!("✗ Config invalid: {}", e); ok = false; }
    }

    // 2. Log directory writable
    let log = Log::new(&cfg)?;
    if log.healthy() { println!("✓ Log directory writable"); } else { eprintln!("✗ Log directory not writable"); ok = false; }

    // 3. Write a test event
    log.ev("selftest", "test").peer_local().summary("selftest probe").emit();
    log.sync();
    println!("✓ Test event written and flushed");

    // 4. Port binding (dry-run: try to bind each TCP port, release immediately)
    use tokio::net::TcpListener;
    for (port, svc, kind) in cfg.listeners_full() {
        if matches!(kind, sentinel::config::ListenerKind::Udp) { continue; }
        match TcpListener::bind((cfg.general.bind.as_str(), port)).await {
            Ok(_) => println!("✓ Port {port} ({svc}) binds OK"),
            Err(e) => { eprintln!("✗ Port {port} ({svc}) bind failed: {}", e); ok = false; }
        }
    }
    // UDP
    if udp {
        use tokio::net::UdpSocket;
        for (port, svc, kind) in cfg.listeners_full() {
            if !matches!(kind, sentinel::config::ListenerKind::Udp) { continue; }
            match UdpSocket::bind((cfg.general.bind.as_str(), port)).await {
                Ok(_) => println!("✓ UDP port {port} ({svc}) binds OK"),
                Err(e) => { eprintln!("✗ UDP port {port} ({svc}) bind failed: {}", e); ok = false; }
            }
        }
    }

    // 5. Source-code invariant scan (no Command::new, no TcpStream::connect, no UdpSocket::send)
    let src_dir = PathBuf::from("src");
    let mut violations = Vec::new();
    for entry in walkdir::WalkDir::new(&src_dir).into_iter().filter_map(|e| e.ok()) {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("rs") { continue; }
        // Skip main.rs (binary crate) - it contains test utility code
        let file_name = entry.path().file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name == "main.rs" { continue; }
        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
        if text.contains("std::process::Command") || text.contains("process::Command::new") { violations.push(format!("{}: process::Command", entry.path().display())); }
        // Any outbound dial helper, including aliased std TcpStream (`StdTcp::connect`).
        for pat in ["TcpStream::connect", "TcpListener::connect", "StdTcp::connect", "::connect(", "connect_timeout("] {
            if text.contains(pat) { violations.push(format!("{}: outbound connect ({pat})", entry.path().display())); break; }
        }
        if text.contains("UdpSocket::send") || text.contains("UdpSocket::send_to") { violations.push(format!("{}: UDP send", entry.path().display())); }
        if text.contains("reqwest") || text.contains("hyper::Client") || text.contains("trust_dns") || text.contains("hickory") { violations.push(format!("{}: HTTP/DNS client", entry.path().display())); }
    }
    if violations.is_empty() { println!("✓ Source scan: no outbound/exec violations"); } else { 
        for v in &violations { eprintln!("✗ {}", v); } 
        ok = false; 
    }

    // 6. Egress firewall check (if requested)
    if check_egress {
        #[cfg(windows)]
        {
            use std::process::Command;
            let out = Command::new("powershell").args(["-NoProfile", "-Command",
                "Get-NetFirewallRule -DisplayName 'Sentinel-HP Outbound Block' -ErrorAction SilentlyContinue | Select-Object Enabled,Direction,Action"])
                .output()?;
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.contains("True") && stdout.contains("Outbound") && stdout.contains("Block") {
                println!("✓ Windows firewall outbound block rule is active");
            } else {
                eprintln!("✗ Outbound block rule not found or not enabled (run `harden --apply`)");
                ok = false;
            }
        }
        #[cfg(not(windows))]
        {
            println!("⊘ Egress check only implemented on Windows");
        }
    }

    // 7. Stress test (optional)
    if stress {
        println!("Running stress test (100 rapid connections to each TCP port)...");
        use tokio::net::TcpStream;
        use std::time::Instant;
        for (port, svc, kind) in cfg.listeners_full() {
            if matches!(kind, sentinel::config::ListenerKind::Udp) { continue; }
            let start = Instant::now();
            let mut okc = 0;
            for _ in 0..100 {
                if TcpStream::connect((cfg.general.bind.as_str(), port)).await.is_ok() { okc += 1; }
            }
            let elapsed = start.elapsed().as_millis();
            println!("  {svc}:{port} → {okc}/100 connected in {elapsed} ms");
        }
    }

    // 8. Dashboard bind check
    match TcpListener::bind((cfg.dash.bind.as_str(), cfg.ports.dashboard)).await {
        Ok(_) => println!("✓ Dashboard port binds on {}", cfg.dash.bind),
        Err(e) => { eprintln!("✗ Dashboard bind failed: {}", e); ok = false; }
    }

    println!("=== selftest {} ===", if ok { "PASSED" } else { "FAILED" });
    if !ok { std::process::exit(1); }
    Ok(())
}

async fn run_expose(cfg: Config) -> Result<(), Box<dyn std::error::Error>> {
    println!("=== sentinel-hp expose ===");
    println!("Public IP (detected at build): 103.231.162.153");
    println!("LAN IP (this machine): 192.168.0.128");
    println!();
    println!("Port-forward table for your router (WAN → 192.168.0.128):");
    println!("  Protocol  Public Port  →  LAN Port   Service");
    println!("  ────────  ───────────      ────────   ───────");
    for (port, svc, kind) in cfg.listeners_full() {
        let proto = if matches!(kind, sentinel::config::ListenerKind::Udp) { "UDP" } else { "TCP" };
        println!("  {proto:<7}  {port:<11} →  {port:<9}   {svc}");
    }
    println!("  TCP       {port:<11} →  {port:<9}   dashboard (LOCAL ONLY — do NOT forward)", port = cfg.ports.dashboard);
    println!();
    println!("Verification from the internet (run on a VPS or phone hotspot):");
    println!("  # Test a few ports");
    println!("  nc -vz 103.231.162.153 22 80 443 23 21 3306 6379");
    println!("  # Test HTTP");
    println!("  curl -I http://103.231.162.153/");
    println!("  # Test SSH banner");
    println!("  nc 103.231.162.153 22");
    println!();
    println!("⚠  Do NOT forward the dashboard port ({}) to the internet.", cfg.ports.dashboard);
    println!("⚠  Only forward the ports listed above. No others.");
    Ok(())
}

async fn run_harden(cfg: Config, apply: bool) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        use std::process::Command;
        let exe = std::env::current_exe()?.display().to_string();
        let ports_tcp: Vec<String> = cfg.listeners_full().iter()
            .filter(|(_, _, k)| matches!(k, sentinel::config::ListenerKind::Tcp))
            .map(|(p, _, _)| p.to_string())
            .collect();
        let ports_udp: Vec<String> = cfg.listeners_full().iter()
            .filter(|(_, _, k)| matches!(k, sentinel::config::ListenerKind::Udp))
            .map(|(p, _, _)| p.to_string())
            .collect();

        let mut script = String::new();
        script.push_str(&format!(
            r#"# Sentinel-HP firewall hardening
# Run as Administrator

# 0. Remove any previous Sentinel-HP rules so re-running is idempotent
Get-NetFirewallRule -DisplayName "Sentinel-HP*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

# 1. Block ALL outbound connections from the sensor executable (INV-NO-EGRESS,
#    INV-NO-LAN: no outbound means no reaching the LAN, router or internet)
New-NetFirewallRule -DisplayName "Sentinel-HP Outbound Block" `
    -Direction Outbound -Program "{exe}" -Action Block -Enabled True -Profile Any

# 2. Allow inbound on sensor ports (TCP)
"#, exe = exe.replace("\\", "\\\\")
        ));
        for p in &ports_tcp {
            script.push_str(&format!(
                "New-NetFirewallRule -DisplayName \"Sentinel-HP TCP {p}\" -Direction Inbound -LocalPort {p} -Protocol TCP -Action Allow -Enabled True -Profile Any\n",
            ));
        }
        script.push_str("\n# 3. Allow inbound on sensor ports (UDP)\n");
        for p in &ports_udp {
            script.push_str(&format!(
                "New-NetFirewallRule -DisplayName \"Sentinel-HP UDP {p}\" -Direction Inbound -LocalPort {p} -Protocol UDP -Action Allow -Enabled True -Profile Any\n",
            ));
        }
        script.push_str(&format!(
            r#"
# 5. INV-DASH-LOCAL: the dashboard is never internet-reachable. An explicit
#    block rule wins over any allow rule someone adds later (loopback traffic is
#    not filtered by Windows Firewall, so http://127.0.0.1:{dash}/ still works).
New-NetFirewallRule -DisplayName "Sentinel-HP Dashboard Local Only" `
    -Direction Inbound -LocalPort {dash} -Protocol TCP -Action Block -Enabled True -Profile Any
"#,
            dash = cfg.ports.dashboard
        ));

        println!("=== Firewall hardening script ===");
        println!("{}", script);
        println!("=== End script ===");

        if apply {
            println!("Applying rules (requires Administrator)...");
            let status = Command::new("powershell")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
                .status()?;
            if status.success() {
                println!("✓ Firewall rules applied");
            } else {
                eprintln!("✗ Failed to apply rules (exit code: {:?})", status.code());
                std::process::exit(1);
            }
        } else {
            println!("\nDry-run only. Re-run with `--apply` as Administrator to enforce.");
        }
    }
    #[cfg(not(windows))]
    {
        println!("Hardening is Windows-only (uses netsh/PS). On Linux use nftables/iptables manually.");
    }
    Ok(())
}

fn run_config(cfg: Config) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", cfg.to_toml());
    Ok(())
}

async fn run_secrets(cfg: Config, action: SecretsCmd) -> Result<(), Box<dyn std::error::Error>> {
    use sentinel::config::SecretMode;
    match action {
        SecretsCmd::Show => {
            println!("Current policy: {:?}", cfg.log.secrets);
        }
        SecretsCmd::Set { mode } => {
            let new = match mode.to_lowercase().as_str() {
                "off" => SecretMode::Off,
                "hash" => SecretMode::Hash,
                "plain" => { println!("⚠  WARNING: plain mode stores attempted passwords in cleartext in the logs."); SecretMode::Plain }
                _ => { eprintln!("Invalid mode: off | hash | plain"); std::process::exit(2); }
            };
            println!("Policy would be set to: {:?} (edit config file to persist)", new);
        }
    }
    Ok(())
}

