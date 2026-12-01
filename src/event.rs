//! Event model + JSONL sink + live aggregation.
//!
//! Everything the sensor observed becomes one `Event`, appended as one JSON line to
//! `data/logs/events-YYYYMMDD.jsonl`, and folded into an in-RAM aggregate the dashboard
//! and `report` read. Rotation and a hard total-size ceiling mean the sensor can never
//! fill the owner's disk.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::{Config, SecretMode};
use crate::geo::Geo;
use crate::payload::Rec;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SigHit {
    pub id: String,
    pub sev: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl SigHit {
    pub fn new(id: &str, sev: u8) -> Self {
        Self { id: id.into(), sev, note: None }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Event {
    pub ts: String,
    pub seq: u64,
    pub svc: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub proto: Option<String>,
    pub src_ip: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub src_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dst_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub country: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pass: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ua: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sigs: Vec<SigHit>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub payload: Option<Rec>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub extra: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub dur_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub sev: u8,
}

/// Cheap-to-clone handle used by every protocol module.
#[derive(Clone)]
pub struct Log {
    inner: Arc<Inner>,
}

struct Inner {
    secrets: SecretMode,
    echo: bool,
    dir: PathBuf,
    max_file: u64,
    max_total: u64,
    keep_days: u32,
    ring: usize,
    seq: AtomicU64,
    dropped: AtomicUsize,
    writer: Mutex<Writer>,
    agg: Mutex<Agg>,
    geo: Option<Arc<Geo>>,
    capture: crate::config::CaptureCfg,
}

struct Writer {
    day: String,
    file: Option<File>,
    size: u64,
    path: PathBuf,
    io_error: Option<String>,
    /// Monotonic counter so same-day, same-second size rotations never reuse a
    /// filename (which would append to an already-full file and spin).
    rot: u32,
}

#[derive(Default)]
pub struct Agg {
    pub started: i64,
    pub total: u64,
    pub conns: u64,
    pub creds: u64,
    pub attacks: u64,
    pub throttled: u64,
    pub errors: u64,
    pub bytes_in: u64,
    pub by_svc: HashMap<String, u64>,
    pub by_kind: HashMap<String, u64>,
    pub by_sig: HashMap<String, u64>,
    pub by_user: HashMap<String, u64>,
    pub by_ua: HashMap<String, u64>,
    pub by_path: HashMap<String, u64>,
    pub by_country: HashMap<String, u64>,
    pub by_port: HashMap<u16, u64>,
    pub ip: HashMap<IpAddr, IpAgg>,
    pub minute: BTreeMap<i64, u64>,
    pub recent: VecDeque<Event>,
}

#[derive(Clone, Debug)]
pub struct IpAgg {
    pub hits: u64,
    pub first: i64,
    pub last: i64,
    pub sev: u8,
    pub country: Option<String>,
    pub svcs: BTreeMap<String, u64>,
    pub kinds: BTreeMap<String, u64>,
    pub sigs: BTreeSet<String>,
    pub users: BTreeSet<String>,
    pub paths: BTreeSet<String>,
    pub sessions: usize,
}

impl Default for IpAgg {
    fn default() -> Self {
        Self {
            hits: 0,
            first: 0,
            last: 0,
            sev: 0,
            country: None,
            svcs: BTreeMap::new(),
            kinds: BTreeMap::new(),
            sigs: BTreeSet::new(),
            users: BTreeSet::new(),
            paths: BTreeSet::new(),
            sessions: 0,
        }
    }
}

impl Log {
    pub fn new(cfg: &Config) -> std::io::Result<Log> {
        let dir = cfg.log_dir();
        fs::create_dir_all(&dir)?;
        let geo = Some(Arc::new(Geo::load(&cfg.intel.geo_file)));
        let now = chrono::Local::now();
        let log = Log {
            inner: Arc::new(Inner {
                secrets: cfg.log.secrets,
                echo: cfg.log.echo_console,
                dir,
                max_file: cfg.log.max_file_mb as u64 * 1_048_576,
                max_total: cfg.log.max_total_mb as u64 * 1_048_576,
                keep_days: cfg.log.keep_days,
                ring: cfg.log.recent_ring.clamp(20, 20_000),
                seq: AtomicU64::new(1),
                dropped: AtomicUsize::new(0),
                writer: Mutex::new(Writer {
                    day: now.format("%Y%m%d").to_string(),
                    file: None,
                    size: 0,
                    path: PathBuf::new(),
                    io_error: None,
                    rot: 0,
                }),
                agg: Mutex::new(Agg {
                    started: now.timestamp(),
                    ..Default::default()
                }),
                geo,
                capture: cfg.log.capture.clone(),
            }),
        };
        // open the file eagerly so a bad data dir is visible at once
        log.sync();
        Ok(log)
    }

    /// True when the log directory is writable (used by `selftest` and `status`).
    pub fn healthy(&self) -> bool {
        self.inner.writer.lock().map(|w| w.io_error.is_none()).unwrap_or(false)
    }

    pub fn dropped_lines(&self) -> usize {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    pub fn secret_mode(&self) -> SecretMode {
        self.inner.secrets
    }

    pub fn capture_cfg(&self) -> crate::config::CaptureCfg {
        self.inner.capture.clone()
    }

    pub fn next_seq(&self) -> u64 {
        self.inner.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn country_of(&self, ip: IpAddr) -> Option<String> {
        self.inner.geo.as_ref().and_then(|g| g.country(ip))
    }

    /// Starts an event builder. Call `.emit()` when finished.
    pub fn ev(&self, svc: &str, kind: &str) -> Ev {
        Ev {
            log: self.clone(),
            e: Event {
                ts: crate::ts_now(),
                seq: self.next_seq(),
                svc: svc.to_string(),
                kind: kind.to_string(),
                proto: None,
                src_ip: "-".into(),
                src_port: None,
                dst_port: None,
                sid: None,
                country: None,
                summary: String::new(),
                user: None,
                pass: None,
                method: None,
                path: None,
                host: None,
                ua: None,
                sigs: Vec::new(),
                payload: None,
                extra: None,
                dur_ms: None,
                bytes: None,
                sev: 1,
            },
            emitted: false,
        }
    }

    /// Internal/system event (no attacker involved).
    pub fn sys(&self, kind: &str, summary: &str, sev: u8) {
        self.ev("sensor", kind).peer_local().summary(summary).sev(sev).emit();
    }

    fn finish(&self, e: Event) {
        let line = match serde_json::to_string(&e) {
            Ok(l) => l,
            Err(err) => {
                eprintln!("sentinel: cannot serialise event: {err}");
                return;
            }
        };
        self.write_line(&line);
        if self.inner.echo {
            eprintln!("[{}] {} {} {} {}", e.ts, e.svc, e.kind, e.src_ip, e.summary);
        }
        let ring = self.inner.ring;
        let mut agg = self.inner.agg.lock().unwrap_or_else(|p| p.into_inner());
        agg.fold(&e, ring);
    }

    fn write_line(&self, line: &str) {
        let day = chrono::Local::now().format("%Y%m%d").to_string();
        let mut w = match self.inner.writer.lock() {
            Ok(w) => w,
            Err(_) => {
                self.inner.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        if self.inner.ensure_open_w(&mut w, &day).is_err() {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(f) = w.file.as_mut() else {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match writeln!(f, "{line}") {
            Ok(_) => {
                w.size += line.len() as u64 + 1;
            }
            Err(e) => {
                w.io_error = Some(e.to_string());
                w.file = None;
                self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Live snapshot for the dashboard / `status`.
    pub fn snapshot(&self, top: usize, recent: usize) -> serde_json::Value {
        let agg = self.inner.agg.lock().unwrap_or_else(|p| p.into_inner());
        let now = crate::now_secs();
        fn topn_str(m: &HashMap<String, u64>, n: usize) -> Vec<serde_json::Value> {
            let mut v: Vec<(String, u64)> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            v.into_iter()
                .take(n)
                .map(|(k, c)| serde_json::json!({ "k": k, "n": c }))
                .collect()
        }
        let mut ips: Vec<(IpAddr, IpAgg)> = agg.ip.iter().map(|(k, v)| (*k, v.clone())).collect();
        ips.sort_by(|a, b| {
            b.1.hits
                .cmp(&a.1.hits)
                .then_with(|| b.1.sev.cmp(&a.1.sev))
                .then_with(|| a.0.cmp(&b.0))
        });
        let ip_rows: Vec<serde_json::Value> = ips
            .iter()
            .take(top * 4)
            .map(|(ip, a)| {
                serde_json::json!({
                    "ip": ip.to_string(),
                    "country": a.country,
                    "hits": a.hits,
                    "svcs": a.svcs.keys().cloned().collect::<Vec<_>>(),
                    "sigs": a.sigs.iter().cloned().collect::<Vec<_>>(),
                    "users": a.users.iter().cloned().take(12).collect::<Vec<_>>(),
                    "first": chrono::TimeZone::timestamp_opt(&chrono::Local, a.first, 0).single().map(|d| d.format("%H:%M:%S").to_string()),
                    "last": chrono::TimeZone::timestamp_opt(&chrono::Local, a.last, 0).single().map(|d| d.format("%H:%M:%S").to_string()),
                    "sev": a.sev,
                })
            })
            .collect();
        let detail: HashMap<String, serde_json::Value> = ips
            .iter()
            .take(top * 4)
            .map(|(ip, a)| {
                (
                    ip.to_string(),
                    serde_json::json!({
                        "hits": a.hits, "sessions": a.sessions, "sev": a.sev,
                        "country": a.country,
                        "svcs": a.svcs, "kinds": a.kinds,
                        "sigs": a.sigs.iter().cloned().collect::<Vec<_>>(),
                        "users": a.users.iter().cloned().collect::<Vec<_>>(),
                        "paths": a.paths.iter().cloned().take(40).collect::<Vec<_>>(),
                        "first_ts": chrono::TimeZone::timestamp_opt(&chrono::Local, a.first, 0).single().map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string()),
                        "last_ts": chrono::TimeZone::timestamp_opt(&chrono::Local, a.last, 0).single().map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string()),
                    }),
                )
            })
            .collect();

        let minutes: Vec<[i64; 2]> = agg
            .minute
            .iter()
            .filter(|(m, _)| **m > now - 3 * 3600)
            .map(|(m, c)| [*m, *c as i64])
            .collect();

        let recent: Vec<&Event> = agg.recent.iter().rev().take(recent).collect();

        serde_json::json!({
            "sensor": { "log_healthy": self.healthy(), "dropped": self.dropped_lines(), "started": agg.started, "now": now },
            "totals": {
                "events": agg.total, "conns": agg.conns, "credential_attempts": agg.creds,
                "attacks": agg.attacks, "throttled": agg.throttled, "errors": agg.errors,
                "unique_ips": agg.ip.len(), "bytes_in": agg.bytes_in,
            },
            "by_service": topn_str(&agg.by_svc, 24),
            "by_kind": topn_str(&agg.by_kind, 16),
            "by_signature": topn_str(&agg.by_sig, top),
            "by_username": topn_str(&agg.by_user, top),
            "by_user_agent": topn_str(&agg.by_ua, 15),
            "by_path": topn_str(&agg.by_path, top),
            "by_country": topn_str(&agg.by_country, 40),
            "by_port": agg.by_port.iter().map(|(p, c)| serde_json::json!({"k": p.to_string(), "n": c})).collect::<Vec<_>>(),
            "top_ips": ip_rows,
            "ip_detail": detail,
            "timeline": minutes,
            "recent": recent,
        })
    }

    pub fn top_attackers(&self, n: usize) -> Vec<(IpAddr, IpAgg)> {
        let g = self.inner.agg.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<(IpAddr, IpAgg)> = g.ip.iter().map(|(k, v)| (*k, v.clone())).collect();
        v.sort_by(|a, b| b.1.hits.cmp(&a.1.hits).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }

    pub fn event_count(&self) -> u64 {
        self.inner.agg.lock().map(|a| a.total).unwrap_or(0)
    }

    pub fn unique_ips(&self) -> usize {
        self.inner.agg.lock().map(|a| a.ip.len()).unwrap_or(0)
    }

    /// Recent events, newest first.
    pub fn recent(&self, n: usize) -> Vec<Event> {
        let g = self.inner.agg.lock().unwrap_or_else(|p| p.into_inner());
        g.recent.iter().rev().take(n).cloned().collect()
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.inner.dir
    }

    /// Force the day-rollover/size logic; used by `selftest`.
    pub fn sync(&self) {
        let day = chrono::Local::now().format("%Y%m%d").to_string();
        let mut w = self.inner.writer.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self.inner.ensure_open_w(&mut w, &day);
    }
}

impl Inner {
    /// Opens (or reopens) today's file, rotating for size and enforcing the total cap.
    fn ensure_open_w(&self, w: &mut Writer, day: &str) -> std::io::Result<()> {
        if w.file.is_some() && w.day == day && w.size < self.max_file {
            return Ok(());
        }
        if let Some(f) = w.file.take() {
            let _ = f.sync_all();
        }
        // Enforce the total-size cap on every rotation (day change OR size roll),
        // so a flood cannot grow the directory past the cap until the next day.
        self.enforce_total_cap();
        let stamp = chrono::Local::now().format("%H%M%S");
        let name = if w.day == day {
            // Same-day size rotation: always a fresh, unique name. Without the
            // counter two rotations in the same second would collide and we would
            // reopen an already-full file on every write.
            w.rot = w.rot.wrapping_add(1);
            format!("events-{day}-{stamp}-{:04}.jsonl", w.rot)
        } else {
            w.day = day.to_string();
            w.rot = 0;
            format!("events-{day}.jsonl")
        };
        let path = self.dir.join(&name);
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        let f = opts.open(&path)?;
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        w.file = Some(f);
        w.path = path;
        w.size = size;
        w.io_error = None;
        Ok(())
    }

    fn enforce_total_cap(&self) {
        let Ok(rd) = fs::read_dir(&self.dir) else { return };
        let mut files: Vec<(std::cmp::Reverse<std::time::SystemTime>, PathBuf, u64)> = Vec::new();
        let mut total = 0u64;
        for e in rd.flatten() {
            let p = e.path();
            let is_jsonl = p.file_name().and_then(|n| n.to_str()).map(|n| n.ends_with(".jsonl")).unwrap_or(false);
            if !is_jsonl {
                continue;
            }
            let Ok(m) = e.metadata() else { continue };
            let t = m.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            let len = m.len();
            total += len;
            files.push((std::cmp::Reverse(t), p, len));
        }
        files.sort();
        // age-based trim
        let cutoff = std::time::SystemTime::now()
            - std::time::Duration::from_secs(86_400 * self.keep_days.max(1) as u64);
        files.retain(|(_, p, _)| {
            let keep = std::fs::metadata(p).and_then(|m| m.modified()).map(|t| t > cutoff).unwrap_or(true);
            if !keep {
                let _ = fs::remove_file(p);
            }
            keep
        });
        // size-based trim: `files` is newest-first, so delete from the END
        // (oldest) and never the newest file. Deleting newest-first as an earlier
        // version did threw away today's evidence and kept month-old logs.
        if total > self.max_total {
            let newest = files.first().map(|(_, p, _)| p.clone());
            for (_, p, len) in files.iter().rev() {
                if total <= self.max_total {
                    break;
                }
                if Some(p) == newest.as_ref() {
                    continue;
                }
                if fs::remove_file(p).is_ok() {
                    total = total.saturating_sub(*len);
                }
            }
        }
    }
}

/// Upper bound on attacker-controlled keys kept in one aggregation map. Beyond
/// this the map stops growing (INV-CAPS): totals still count, but distinct keys
/// are dropped so a spray of random usernames/paths/UA strings cannot exhaust RAM.
const AGG_KEY_CAP: usize = 2_000;
/// Upper bound on the per-IP aggregation table.
const AGG_IP_CAP: usize = 20_000;

/// Increment `map[key]`, but refuse to add a brand-new key once the map is at
/// `cap`. Existing keys always keep counting.
fn bump_capped(map: &mut HashMap<String, u64>, key: &str, cap: usize) {
    if let Some(v) = map.get_mut(key) {
        *v += 1;
    } else if map.len() < cap {
        map.insert(key.to_string(), 1);
    }
}

impl Agg {
    fn fold(&mut self, e: &Event, ring: usize) {
        self.total += 1;
        *self.by_svc.entry(e.svc.clone()).or_insert(0) += 1;
        *self.by_kind.entry(e.kind.clone()).or_insert(0) += 1;
        if let Some(p) = e.dst_port {
            *self.by_port.entry(p).or_insert(0) += 1;
        }
        match e.kind.as_str() {
            "conn" | "listen" => self.conns += 1,
            "creds" => self.creds += 1,
            "throttled" => self.throttled += 1,
            "error" | "bind_fail" => self.errors += 1,
            _ => {}
        }
        if e.sev >= 6 || e.kind == "payload" || e.kind == "upload" {
            self.attacks += 1;
        }
        self.bytes_in += e.bytes.unwrap_or(0);

        for s in &e.sigs {
            *self.by_sig.entry(s.id.clone()).or_insert(0) += 1;
        }
        if let Some(u) = &e.user {
            bump_capped(&mut self.by_user, u, AGG_KEY_CAP);
        }
        if let Some(u) = &e.ua {
            bump_capped(&mut self.by_ua, u, AGG_KEY_CAP);
        }
        if let Some(p) = &e.path {
            bump_capped(&mut self.by_path, p, AGG_KEY_CAP);
        }
        if let Some(c) = &e.country {
            *self.by_country.entry(c.clone()).or_insert(0) += 1;
        }

        let min = crate::now_secs() / 60 * 60;
        *self.minute.entry(min).or_insert(0) += 1;
        if self.minute.len() > 60 * 30 {
            let cutoff = crate::now_secs() - 60 * 30 * 60;
            let old: Vec<i64> = self.minute.range(..cutoff).map(|(k, _)| *k).collect();
            for k in old {
                self.minute.remove(&k);
            }
        }

        if let Ok(ip) = e.src_ip.parse::<IpAddr>() {
            let now = crate::now_secs();
            // Cap the per-IP table so an attacker cannot force unbounded memory
            // growth by spraying random source IPs (INV-CAPS). Once full, new IPs
            // still contribute to global counters but get no per-IP row.
            if !self.ip.contains_key(&ip) && self.ip.len() >= AGG_IP_CAP {
                // fall through to the shared recent-ring bookkeeping below
            } else {
            let a = self.ip.entry(ip).or_insert_with(|| IpAgg {
                first: now,
                country: e.country.clone(),
                ..Default::default()
            });
            a.hits += 1;
            a.last = now;
            if a.first == 0 {
                a.first = now;
            }
            a.sev = a.sev.max(e.sev);
            *a.svcs.entry(e.svc.clone()).or_insert(0) += 1;
            *a.kinds.entry(e.kind.clone()).or_insert(0) += 1;
            if e.kind == "conn" {
                a.sessions += 1;
            }
            for s in &e.sigs {
                if a.sigs.len() < 60 {
                    a.sigs.insert(s.id.clone());
                }
            }
            if let Some(u) = &e.user {
                if a.users.len() < 60 {
                    a.users.insert(u.clone());
                }
            }
            if let Some(p) = &e.path {
                if a.paths.len() < 80 {
                    a.paths.insert(p.clone());
                }
            }
            }
        }

        self.recent.push_back(e.clone());
        while self.recent.len() > ring.max(10) {
            self.recent.pop_front();
        }
    }
}

/// Fluent event builder. Not emitting is a bug, so `Drop` emits as a backstop.
pub struct Ev {
    log: Log,
    e: Event,
    emitted: bool,
}

impl Ev {
    pub fn peer(mut self, a: SocketAddr) -> Self {
        self.e.src_ip = a.ip().to_string();
        self.e.src_port = Some(a.port());
        if self.e.country.is_none() {
            self.e.country = self.log.country_of(a.ip());
        }
        self
    }
    pub fn ip(mut self, ip: IpAddr) -> Self {
        self.e.src_ip = ip.to_string();
        if self.e.country.is_none() {
            self.e.country = self.log.country_of(ip);
        }
        self
    }
    pub fn peer_local(mut self) -> Self {
        self.e.src_ip = "local".into();
        self.e.country = Some("local".into());
        self
    }
    pub fn port(mut self, p: u16) -> Self {
        self.e.dst_port = Some(p);
        self
    }
    pub fn sid(mut self, s: &str) -> Self {
        self.e.sid = Some(s.to_string());
        self
    }
    pub fn proto(mut self, p: &str) -> Self {
        self.e.proto = Some(p.to_string());
        self
    }
    pub fn summary(mut self, s: impl Into<String>) -> Self {
        let t: String = s.into();
        self.e.summary = crate::secret::clean(&t, 400);
        self
    }
    pub fn user(mut self, u: &str) -> Self {
        self.e.user = Some(crate::secret::clean(u, 96));
        self
    }
    /// Stores the password according to policy (hashed by default).
    pub fn pass(mut self, p: &str) -> Self {
        self.e.pass = crate::secret::pass(self.log.inner.secrets, p);
        self
    }
    pub fn method(mut self, m: &str) -> Self {
        self.e.method = Some(m.to_string());
        self
    }
    pub fn path(mut self, p: &str) -> Self {
        self.e.path = Some(crate::secret::clean(p, 300));
        self
    }
    pub fn host(mut self, h: &str) -> Self {
        self.e.host = Some(crate::secret::clean(h, 160));
        self
    }
    pub fn ua(mut self, u: &str) -> Self {
        self.e.ua = Some(crate::secret::clean(u, 240));
        self
    }
    pub fn sigs(mut self, hits: &[SigHit]) -> Self {
        self.e.sigs = hits.to_vec();
        if let Some(mx) = hits.iter().map(|h| h.sev).max() {
            self.e.sev = self.e.sev.max(mx);
        }
        self
    }
    pub fn payload(mut self, p: &Rec) -> Self {
        self.e.payload = Some(p.clone());
        self
    }
    pub fn extra(mut self, v: serde_json::Value) -> Self {
        self.e.extra = Some(v);
        self
    }
    pub fn dur(mut self, since: Instant) -> Self {
        self.e.dur_ms = Some(since.elapsed().as_millis() as u64);
        self
    }
    pub fn dur_ms(mut self, ms: u64) -> Self {
        self.e.dur_ms = Some(ms);
        self
    }
    pub fn bytes(mut self, n: u64) -> Self {
        self.e.bytes = Some(n);
        self
    }
    pub fn sev(mut self, s: u8) -> Self {
        self.e.sev = s;
        self
    }
    pub fn at(mut self, t: i64) -> Self {
        self.e.ts = chrono::TimeZone::timestamp_opt(&chrono::Local, t, 0)
            .single()
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, false))
            .unwrap_or_else(crate::ts_now);
        self
    }
    pub fn emit(mut self) {
        self.emitted = true;
        self.log.finish(self.e.clone());
    }
}

impl Drop for Ev {
    fn drop(&mut self) {
        if !self.emitted {
            // Backstop so a `?` return in a protocol module can never swallow an event.
            self.emitted = true;
            let e = std::mem::replace(&mut self.e, placeholder());
            self.log.finish(e);
        }
    }
}

fn placeholder() -> Event {
    Event {
        ts: crate::ts_now(),
        seq: 0,
        svc: "sensor".into(),
        kind: "error".into(),
        proto: None,
        src_ip: "-".into(),
        src_port: None,
        dst_port: None,
        sid: None,
        country: None,
        summary: "event dropped (builder abandoned)".into(),
        user: None,
        pass: None,
        method: None,
        path: None,
        host: None,
        ua: None,
        sigs: Vec::new(),
        payload: None,
        extra: None,
        dur_ms: None,
        bytes: None,
        sev: 1,
    }
}

/// Wall-clock helper used by fake shells/services so logs carry a believable timestamp.
pub fn started() -> Instant {
    Instant::now()
}
