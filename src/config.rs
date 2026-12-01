//! Configuration: built-in safe defaults, optional TOML override, validation that
//! refuses to start an unsafe configuration.

use std::path::{Path, PathBuf};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretMode {
    Off,
    Hash,
    Plain,
}

impl Default for SecretMode {
    fn default() -> Self {
        SecretMode::Hash
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct General {
    /// Human name for this sensor, appears in every event and in the dashboard title.
    pub name: String,
    /// Address to bind listeners on. 0.0.0.0 = every adapter (needed for port-forwarded
    /// traffic). Never change this to a public-only bind without thinking.
    pub bind: String,
    /// Where events are written.
    pub data_dir: PathBuf,
    /// Path for the optional dashboard on a LAN address.
    pub pid_file: PathBuf,
}

impl Default for General {
    fn default() -> Self {
        Self {
            name: "sentinel-home".into(),
            bind: "0.0.0.0".into(),
            data_dir: PathBuf::from("data"),
            pid_file: PathBuf::from("data/state/sentinel.pid"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ports {
    pub ssh: u16,
    pub telnet: u16,
    pub http: u16,
    pub https: u16,
    pub ftp: u16,
    pub smtp: u16,
    pub mysql: u16,
    pub mssql: u16,
    pub postgres: u16,
    pub redis: u16,
    pub mongodb: u16,
    pub memcached: u16,
    pub elasticsearch: u16,
    pub docker_api: u16,
    pub vnc: u16,
    pub rdp: u16,
    pub smb: u16,
    pub winrm: u16,
    pub dashboard: u16,
    /// Extra TCP ports that only get raw capture + connection logging (decoys).
    pub tcp_extra: Vec<u16>,
    /// UDP ports that only ever log (never reply).
    pub udp_extra: Vec<u16>,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            ssh: 22,
            telnet: 23,
            http: 80,
            https: 443,
            ftp: 21,
            smtp: 25,
            mysql: 3306,
            mssql: 1433,
            postgres: 5432,
            redis: 6379,
            mongodb: 27017,
            memcached: 11211,
            elasticsearch: 9200,
            docker_api: 2375,
            vnc: 5900,
            rdp: 3389,
            smb: 445,
            winrm: 5985,
            dashboard: 8788,
            tcp_extra: vec![
                2323, 2222, 8080, 8443, 8888, 9000, 5901, 3389, 6380, 9200, 11211, 27017, 33060,
                5000, 8081, 8088, 9090, 10000, 13, 19,
            ],
            udp_extra: vec![1900, 161, 123, 3478, 5060, 11214, 137],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Services {
    pub ssh: bool,
    pub telnet: bool,
    pub http: bool,
    pub https: bool,
    pub ftp: bool,
    pub smtp: bool,
    pub mysql: bool,
    pub mssql: bool,
    pub postgres: bool,
    pub redis: bool,
    pub mongodb: bool,
    pub memcached: bool,
    pub elasticsearch: bool,
    pub docker_api: bool,
    pub vnc: bool,
    pub rdp: bool,
    pub smb: bool,
    pub winrm: bool,
    pub decoy_tcp: bool,
    pub decoy_udp: bool,
}

impl Default for Services {
    fn default() -> Self {
        Self {
            ssh: true,
            telnet: true,
            http: true,
            https: true,
            ftp: true,
            smtp: true,
            mysql: true,
            mssql: true,
            postgres: true,
            redis: true,
            mongodb: true,
            memcached: true,
            elasticsearch: true,
            docker_api: true,
            vnc: true,
            rdp: true,
            smb: false, // 445 on Windows is a magnet for worms; off unless you want it
            winrm: true,
            decoy_tcp: true,
            decoy_udp: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogCfg {
    /// subdirectory of data_dir
    pub dir: PathBuf,
    pub max_file_mb: u32,
    /// hard ceiling for all logs together; oldest day-files are deleted past this
    pub max_total_mb: u32,
    pub keep_days: u32,
    /// how many events kept in RAM for the dashboard
    pub recent_ring: usize,
    pub secrets: SecretMode,
    /// write a stderr line for every event (useful while watching it live)
    pub echo_console: bool,
    pub capture: CaptureCfg,
}

impl Default for LogCfg {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("logs"),
            max_file_mb: 16,
            max_total_mb: 384,
            keep_days: 30,
            recent_ring: 500,
            secrets: SecretMode::Hash,
            echo_console: false,
            capture: CaptureCfg::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureCfg {
    pub head_bytes: usize,
    pub hex_bytes: usize,
    pub text_chars: usize,
}

impl Default for CaptureCfg {
    fn default() -> Self {
        Self { head_bytes: 4096, hex_bytes: 96, text_chars: 900 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// new connections per source IP per minute before silent-drop
    pub new_conn_per_ip_per_min: u32,
    pub max_conn_per_ip: u32,
    pub max_conn_total: u32,
    /// seconds to wait for the first byte
    pub first_byte_secs: u64,
    /// seconds of silence before we hang up
    pub idle_secs: u64,
    /// hard session lifetime
    pub max_session_secs: u64,
    /// max bytes we will read from one session
    pub max_session_bytes: usize,
    /// max bytes we will ever write back in one session
    pub max_reply_bytes: usize,
    /// after N rate-limit strikes, stop answering that IP for cooloff_secs
    pub strikes_before_cooldown: u32,
    pub cooldown_secs: u64,
    /// size cap of the per-IP table
    pub ip_table_max: usize,
    /// max attacker commands tracked in one fake shell session
    pub max_cmds_per_session: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            new_conn_per_ip_per_min: 60,
            max_conn_per_ip: 16,
            max_conn_total: 400,
            first_byte_secs: 15,
            idle_secs: 120,
            max_session_secs: 1800,
            max_session_bytes: 262_144,
            max_reply_bytes: 98_304,
            strikes_before_cooldown: 6,
            cooldown_secs: 900,
            ip_table_max: 20_000,
            max_cmds_per_session: 200,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WebCfg {
    /// fake Server: header. A stale version deliberately attracts probes.
    pub server_header: String,
    pub powered_by: String,
    /// serve convincing fake CMS pages (wp-login, phpMyAdmin) to hold scanners
    pub fake_pages: bool,
    /// reply 401 + fake www-authenticate for admin paths instead of 404
    pub bait_auth: bool,
    pub site_title: String,
}

impl Default for WebCfg {
    fn default() -> Self {
        Self {
            server_header: "Apache/2.4.49 (Unix)".into(),
            powered_by: "PHP/7.4.33".into(),
            fake_pages: true,
            bait_auth: true,
            site_title: "Managed WordPress Hosting".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SshCfg {
    /// advertised software version (a realistically old OpenSSH gets brute-forced)
    pub banner: String,
    /// reject this many attempts, then hand over the fake shell
    pub accept_after: u8,
    /// if empty, an ephemeral Ed25519 host key is generated at start (never saved)
    pub host_key_file: String,
    /// max authentication attempts per connection
    pub max_auth_attempts: usize,
}

impl Default for SshCfg {
    fn default() -> Self {
        Self {
            banner: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5".into(),
            accept_after: 1,
            host_key_file: "".into(),
            max_auth_attempts: 400,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TelnetProfile {
    /// MikroTik RouterOS login
    Routeros,
    /// BusyBox / generic Linux
    Busybox,
    /// Cisco IOS
    Cisco,
}

impl Default for TelnetProfile {
    fn default() -> Self {
        TelnetProfile::Busybox
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelnetCfg {
    pub profile: TelnetProfile,
    /// hand over the fake shell after this many credential tries (0 = never)
    pub shell_after: u8,
}

impl Default for TelnetCfg {
    fn default() -> Self {
        Self { profile: TelnetProfile::Busybox, shell_after: 1 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DashCfg {
    /// keep 127.0.0.1. Anything else requires a token.
    pub bind: String,
    /// if empty and bind is not loopback, a token is generated and printed at start
    pub token: String,
    pub refresh_secs: u64,
}

impl Default for DashCfg {
    fn default() -> Self {
        Self { bind: "127.0.0.1".into(), token: "".into(), refresh_secs: 5 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IntelCfg {
    /// offline IP->country table (see configs/country_blocks.txt). No network call is made.
    pub geo_file: PathBuf,
    /// RFC1918 / loopback sources are tagged `internal` instead of looked up
    pub tag_internal: bool,
}

impl Default for IntelCfg {
    fn default() -> Self {
        Self {
            geo_file: PathBuf::from("configs/country_blocks.txt"),
            tag_internal: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub general: General,
    pub ports: Ports,
    pub services: Services,
    pub log: LogCfg,
    pub limits: Limits,
    pub web: WebCfg,
    pub ssh: SshCfg,
    pub telnet: TelnetCfg,
    pub dash: DashCfg,
    pub intel: IntelCfg,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            general: General::default(),
            ports: Ports::default(),
            services: Services::default(),
            log: LogCfg::default(),
            limits: Limits::default(),
            web: WebCfg::default(),
            ssh: SshCfg::default(),
            telnet: TelnetCfg::default(),
            dash: DashCfg::default(),
            intel: IntelCfg::default(),
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    NotFound(PathBuf),
    Read(std::io::Error),
    Parse(toml::de::Error),
    Unsafe(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::NotFound(p) => write!(f, "config file not found: {}", p.display()),
            ConfigError::Read(e) => write!(f, "cannot read config: {e}"),
            ConfigError::Parse(e) => write!(f, "invalid config: {e}"),
            ConfigError::Unsafe(s) => write!(f, "refusing unsafe config: {s}"),
        }
    }
}

impl Config {
    /// Loads `path` if given; a missing path uses pure defaults.
    pub fn load(path: Option<&Path>) -> Result<Config, ConfigError> {
        let Some(p) = path else {
            let c = Config::default();
            c.validate()?;
            return Ok(c);
        };
        if !p.exists() {
            return Err(ConfigError::NotFound(p.to_path_buf()));
        }
        let text = std::fs::read_to_string(p).map_err(ConfigError::Read)?;
        let mut cfg: Config = toml::from_str(&text).map_err(ConfigError::Parse)?;
        cfg.merge_missing(&text);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Anything the user left out keeps its safe default (toml `default` does this per
    /// field; this pass covers whole missing sections too).
    fn merge_missing(&mut self, text: &str) {
        let d = Config::default();
        if !text.contains("[general]") {
            self.general = d.general;
        }
        if !text.contains("[ports]") {
            self.ports = d.ports;
        }
        if !text.contains("[services]") {
            self.services = d.services;
        }
        if !text.contains("[log]") {
            self.log = d.log;
        }
        if !text.contains("[log.capture]") {
            self.log.capture = CaptureCfg::default();
        }
        if !text.contains("[limits]") {
            self.limits = d.limits;
        }
        if !text.contains("[web]") {
            self.web = d.web;
        }
        if !text.contains("[ssh]") {
            self.ssh = d.ssh;
        }
        if !text.contains("[telnet]") {
            self.telnet = d.telnet;
        }
        if !text.contains("[dash]") {
            self.dash = d.dash;
        }
        if !text.contains("[intel]") {
            self.intel = d.intel;
        }
    }

    /// Guardrails: config cannot turn the sensor into something dangerous.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let l = &self.limits;
        if l.max_session_bytes == 0 || l.max_session_bytes > 8_000_000 {
            return Err(ConfigError::Unsafe("limits.max_session_bytes must be 1..8000000".into()));
        }
        if l.max_reply_bytes > 1_000_000 {
            return Err(ConfigError::Unsafe("limits.max_reply_bytes > 1MB could be used for amplification".into()));
        }
        if l.max_conn_total == 0 || l.max_conn_total > 4000 {
            return Err(ConfigError::Unsafe("limits.max_conn_total must be 1..4000".into()));
        }
        if l.new_conn_per_ip_per_min == 0 || l.new_conn_per_ip_per_min > 600 {
            return Err(ConfigError::Unsafe("limits.new_conn_per_ip_per_min must be 1..600".into()));
        }
        if self.log.max_total_mb == 0 || self.log.max_total_mb > 4096 {
            return Err(ConfigError::Unsafe("log.max_total_mb must be 1..4096".into()));
        }
        if self.log.max_file_mb == 0 || self.log.max_file_mb > 512 {
            return Err(ConfigError::Unsafe("log.max_file_mb must be 1..512".into()));
        }
        if self.dash.bind != "127.0.0.1"
            && self.dash.bind != "localhost"
            && self.dash.bind.parse::<std::net::IpAddr>().is_err()
        {
            return Err(ConfigError::Unsafe(format!(
                "dash.bind '{}' is not an IP address or localhost",
                self.dash.bind
            )));
        }
        // refuse a dashboard bound to a wildcard address: that would expose our own
        // collected attack data to the internet.
        if self.dash.bind == "0.0.0.0" || self.dash.bind == "::" {
            return Err(ConfigError::Unsafe(
                "dash.bind may not be a wildcard: the dashboard would be internet-readable"
                    .into(),
            ));
        }
        // INV-DASH-LOCAL: no honeypot listener may share the dashboard port, so the
        // dashboard can never be reached through a port-forward meant for a decoy.
        if let Some((_, name)) = self
            .listeners()
            .into_iter()
            .find(|(p, _)| *p == self.ports.dashboard)
        {
            return Err(ConfigError::Unsafe(format!(
                "port {} is the dashboard port but is also claimed by '{name}'",
                self.ports.dashboard
            )));
        }
        // duplicate port sanity: same port twice in one service family = one will fail
        let mut seen: Vec<(u16, &str)> = Vec::new();
        for (p, n) in self.listeners() {
            if seen.iter().any(|(q, _)| *q == p) {
                // duplicates in tcp_extra are intentional (already covered service)
                if !n.starts_with("decoy") {
                    let first = *seen.iter().find(|(q, _)| *q == p).unwrap();
                    return Err(ConfigError::Unsafe(format!(
                        "port {p} claimed twice: {} and {}",
                        first.1, n
                    )));
                }
            }
            seen.push((p, n));
        }
        Ok(())
    }

    /// Every listener the sensor will open, as (port, service-name, kind).
    pub fn listeners_full(&self) -> Vec<(u16, &'static str, ListenerKind)> {
        let mut v: Vec<(u16, &'static str, ListenerKind)> = Vec::new();
        let p = &self.ports;
        let s = &self.services;
        let mut add = |on: bool, port: u16, name: &'static str, k: ListenerKind| {
            if on && port > 0 {
                v.push((port, name, k));
            }
        };
        add(s.ssh, p.ssh, "ssh", ListenerKind::Tcp);
        add(s.telnet, p.telnet, "telnet", ListenerKind::Tcp);
        add(s.http, p.http, "http", ListenerKind::Tcp);
        add(s.https, p.https, "https", ListenerKind::Tcp);
        add(s.ftp, p.ftp, "ftp", ListenerKind::Tcp);
        add(s.smtp, p.smtp, "smtp", ListenerKind::Tcp);
        add(s.mysql, p.mysql, "mysql", ListenerKind::Tcp);
        add(s.mssql, p.mssql, "mssql", ListenerKind::Tcp);
        add(s.postgres, p.postgres, "postgres", ListenerKind::Tcp);
        add(s.redis, p.redis, "redis", ListenerKind::Tcp);
        add(s.mongodb, p.mongodb, "mongodb", ListenerKind::Tcp);
        add(s.memcached, p.memcached, "memcached", ListenerKind::Tcp);
        add(s.elasticsearch, p.elasticsearch, "elastic", ListenerKind::Tcp);
        add(s.docker_api, p.docker_api, "docker", ListenerKind::Tcp);
        add(s.vnc, p.vnc, "vnc", ListenerKind::Tcp);
        add(s.rdp, p.rdp, "rdp", ListenerKind::Tcp);
        add(s.smb, p.smb, "smb", ListenerKind::Tcp);
        add(s.winrm, p.winrm, "winrm", ListenerKind::Tcp);
        if s.decoy_tcp {
            for port in &p.tcp_extra {
                v.push((*port, "decoy", ListenerKind::Tcp));
            }
        }
        if s.decoy_udp {
            for port in &p.udp_extra {
                v.push((*port, "udp", ListenerKind::Udp));
            }
        }
        v
    }

    /// TCP listeners only, as (port, name) — used by the duplicate-port check.
    pub fn listeners(&self) -> Vec<(u16, &'static str)> {
        self.listeners_full()
            .into_iter()
            .filter(|(_, _, k)| *k == ListenerKind::Tcp)
            .map(|(p, n, _)| (p, n))
            .collect()
    }

    pub fn log_dir(&self) -> PathBuf {
        self.general.data_dir.join(&self.log.dir)
    }

    pub fn to_toml(&self) -> String {
        // hand-written so the shipped config stays commented and readable
        format!(
            r#"# sentinel-hp config  —  generated {}
[general]
name = "{}"
bind = "{}"
data_dir = "{}"

[ports]
ssh = {}
telnet = {}
http = {}
https = {}
ftp = {}
smtp = {}
mysql = {}
mssql = {}
postgres = {}
redis = {}
mongodb = {}
memcached = {}
elasticsearch = {}
docker_api = {}
vnc = {}
rdp = {}
smb = {}
winrm = {}
dashboard = {}

[log]
max_file_mb = {}
max_total_mb = {}
keep_days = {}
secrets = "{}"

[limits]
new_conn_per_ip_per_min = {}
max_conn_per_ip = {}
max_conn_total = {}
max_session_bytes = {}

[dash]
bind = "{}"
"#,
            crate::ts_now(),
            self.general.name,
            self.general.bind,
            self.general.data_dir.display(),
            self.ports.ssh,
            self.ports.telnet,
            self.ports.http,
            self.ports.https,
            self.ports.ftp,
            self.ports.smtp,
            self.ports.mysql,
            self.ports.mssql,
            self.ports.postgres,
            self.ports.redis,
            self.ports.mongodb,
            self.ports.memcached,
            self.ports.elasticsearch,
            self.ports.docker_api,
            self.ports.vnc,
            self.ports.rdp,
            self.ports.smb,
            self.ports.winrm,
            self.ports.dashboard,
            self.log.max_file_mb,
            self.log.max_total_mb,
            self.log.keep_days,
            match self.log.secrets {
                SecretMode::Off => "off",
                SecretMode::Hash => "hash",
                SecretMode::Plain => "plain",
            },
            self.limits.new_conn_per_ip_per_min,
            self.limits.max_conn_per_ip,
            self.limits.max_conn_total,
            self.limits.max_session_bytes,
            self.dash.bind,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    Tcp,
    Udp,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let c = Config::default();
        assert!(c.validate().is_ok());
        let ls = c.listeners_full();
        assert!(ls.iter().any(|(p, n, _)| *p == 22 && *n == "ssh"));
        assert!(ls.iter().any(|(_, n, k)| *n == "udp" && *k == ListenerKind::Udp));
        // dashboard must not be in the internet-facing listener set
        assert!(!ls.iter().any(|(p, _, _)| *p == c.ports.dashboard));
    }

    #[test]
    fn rejects_wildcard_dashboard_and_broken_caps() {
        let mut c = Config::default();
        c.dash.bind = "0.0.0.0".into();
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.limits.max_conn_total = 0;
        assert!(c.validate().is_err());

        let mut c = Config::default();
        c.log.max_total_mb = 9_999_999;
        assert!(c.validate().is_err());
    }

    #[test]
    fn toml_roundtrip_keeps_defaults() {
        let c = Config::default();
        let text = c.to_toml();
        let back = Config::load(Some(Path::new("__nope.toml"))).err().unwrap();
        let _ = back;
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.ports.ssh, 22);
        assert_eq!(parsed.log.max_total_mb, c.log.max_total_mb);
        // sections absent from the generated file fall back to defaults on load
        assert_eq!(parsed.dash.bind, "127.0.0.1");
        assert_eq!(parsed.limits.idle_secs, 120);
    }
}
