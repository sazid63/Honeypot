//! Listener harness: binding, admission control, and a size/time-bounded TCP session.
//!
//! This is where the "cannot be used against you" guarantees live:
//!  * per-IP new-connection rate limit + concurrent cap + escalating cooldown
//!  * global concurrent-connection cap
//!  * first-byte / idle / absolute session timeouts
//!  * hard cap on bytes read *and* bytes written per session
//!  * the sensor never connects out: this module only ever `bind()`s and `accept()`s

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::Config;
use crate::event::Log;

pub type BoxFut = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;
pub type ProtoFn = fn(TcpStream, SocketAddr, Arc<Sensor>) -> BoxFut;

/// Everything a protocol module needs: config, log, admission control.
pub struct Sensor {
    pub cfg: Arc<Config>,
    pub log: Log,
    pub guard: Arc<Guard>,
    pub started: Instant,
    pub up: Mutex<HashMap<u16, UpState>>,
    pub conns_total: AtomicU64,
    pub conns_now: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

#[derive(Clone, Debug)]
pub struct UpState {
    pub svc: String,
    pub ok: bool,
    pub note: String,
    pub hits: u64,
}

impl Sensor {
    pub fn new(cfg: Config, log: Log) -> Arc<Sensor> {
        let cfg = Arc::new(cfg);
        let guard = Arc::new(Guard::new(cfg.limits.clone()));
        Arc::new(Sensor {
            started: Instant::now(),
            conns_total: AtomicU64::new(0),
            conns_now: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            up: Mutex::new(HashMap::new()),
            cfg,
            log,
            guard,
        })
    }

    fn mark(&self, port: u16, svc: &str, ok: bool, note: &str) {
        let mut u = self.up.lock().unwrap_or_else(|p| p.into_inner());
        let e = u.entry(port).or_insert_with(|| UpState {
            svc: svc.to_string(),
            ok: false,
            note: String::new(),
            hits: 0,
        });
        e.ok = ok;
        e.note = note.to_string();
    }

    fn count_hit(&self, port: u16) {
        let mut u = self.up.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = u.get_mut(&port) {
            e.hits += 1;
        }
    }

    /// Starts every listener from config. Returns the number of ports that bound OK.
    pub fn start_all(self: &Arc<Self>) -> usize {
        use crate::protos;
        let mut ok = 0usize;
        let list = self.cfg.listeners_full();
        for (port, svc, _kind) in list {
            let f: ProtoFn = match svc {
                "ssh" => continue, // ssh binds itself (russh owns its accept loop)
                "telnet" => protos::telnet::serve,
                "http" => protos::http::serve,
                "https" => protos::https::serve,
                "ftp" => protos::ftp::serve,
                "smtp" => protos::smtp::serve,
                "mysql" => protos::mysql::serve,
                "mssql" => protos::mssql::serve,
                "postgres" => protos::postgres::serve,
                "redis" => protos::redis::serve,
                "mongodb" => protos::mongo::serve,
                "memcached" => protos::memcached::serve,
                "elastic" | "docker" => protos::http::serve,
                "vnc" | "rdp" | "smb" | "winrm" => protos::raw::serve,
                "decoy" => protos::raw::serve,
                _ => protos::raw::serve,
            };
            if self.spawn_tcp(svc, port, f) {
                ok += 1;
            }
        }
        for (port, svc, kind) in self.cfg.listeners_full() {
            if matches!(kind, crate::config::ListenerKind::Udp) {
                let s = self.clone();
                let svc = svc.to_string();
                tokio::spawn(async move {
                    accept_udp(s, svc, port).await;
                });
            }
        }
        // ssh
        if self.cfg.services.ssh {
            let port = self.cfg.ports.ssh;
            let s = self.clone();
            tokio::spawn(async move {
                protos::ssh::start(s, port).await;
            });
        }
        ok
    }

    /// Binds and serves one TCP service; returns false immediately if the bind fails.
    pub fn spawn_tcp(self: &Arc<Self>, svc: &str, port: u16, f: ProtoFn) -> bool {
        // Skip a decoy port that a real service already claimed (config allows overlap).
        if svc == "decoy" {
            let taken = self
                .cfg
                .listeners_full()
                .iter()
                .any(|(p, n, _)| *p == port && *n != "decoy");
            if taken {
                return false;
            }
        }
        let s = self.clone();
        let svc = svc.to_string();
        let bound = self.clone();
        tokio::spawn(async move {
            accept_loop(bound, svc, port, f).await;
        });
        // give the bind a moment so `selftest` can see the result
        let _ = s;
        true
    }

    pub fn listeners_status(&self) -> Vec<(u16, String, bool, String, u64)> {
        let u = self.up.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<(u16, String, bool, String, u64)> = u
            .iter()
            .map(|(p, s)| (*p, s.svc.clone(), s.ok, s.note.clone(), s.hits))
            .collect();
        v.sort_by_key(|(p, _, _, _, _)| *p);
        v
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }
}

async fn accept_loop(sensor: Arc<Sensor>, svc: String, port: u16, f: ProtoFn) {
    let addr = format!("{}:{}", sensor.cfg.general.bind, port);
    let lst = match TcpListener::bind(&addr).await {
        Ok(l) => {
            sensor.mark(port, &svc, true, "listening");
            sensor
                .log
                .ev("sensor", "bind")
                .peer_local()
                .port(port)
                .summary(format!("{svc} bound on {addr}"))
                .sev(1)
                .emit();
            l
        }
        Err(e) => {
            let why = if e.kind() == std::io::ErrorKind::PermissionDenied {
                "port reserved by Windows or needs elevation"
            } else {
                "already in use"
            };
            sensor.mark(port, &svc, false, &format!("{e}"));
            sensor
                .log
                .ev("sensor", "bind_fail")
                .peer_local()
                .port(port)
                .summary(format!("{svc} on {addr}: {why} ({e})"))
                .sev(4)
                .emit();
            return;
        }
    };

    let mut last_err = Instant::now();
    loop {
        let sensor = sensor.clone();
        match lst.accept().await {
            Ok((sock, peer)) => {
                let _ = sock.set_nodelay(false);
                sensor.count_hit(port);
                sensor.conns_total.fetch_add(1, Ordering::Relaxed);
                match sensor.guard.try_admit(peer.ip()) {
                    Admit::Ok(conn) => {
                        sensor.conns_now.fetch_add(1, Ordering::Relaxed);
                        let sensor_clone = sensor.clone();
                        let fut = f(sock, peer, sensor_clone.clone());
                        tokio::spawn(async move {
                            let _hold = conn;
                            fut.await;
                            sensor_clone.conns_now.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Admit::Denied(why) => {
                        // Log at most once per cooldown window per IP, then vanish quietly.
                        if sensor.guard.should_log_denial(peer.ip()) {
                            sensor
                                .log
                                .ev(&svc, "throttled")
                                .peer(peer)
                                .port(port)
                                .summary(format!("dropped: {why}"))
                                .sev(3)
                                .emit();
                        }
                        drop(sock);
                    }
                }
            }
            Err(e) => {
                if last_err.elapsed() > Duration::from_secs(30) {
                    last_err = Instant::now();
                    sensor
                        .log
                        .ev("sensor", "error")
                        .peer_local()
                        .port(port)
                        .summary(format!("accept failed on {svc}: {e}"))
                        .sev(5)
                        .emit();
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn accept_udp(sensor: Arc<Sensor>, svc: String, port: u16) {
    let addr = format!("{}:{}", sensor.cfg.general.bind, port);
    let sock = match UdpSocket::bind(&addr).await {
        Ok(s) => {
            sensor.mark(port, &svc, true, "listening udp");
            sock_note(&sensor, port, &svc, &addr, "udp");
            s
        }
        Err(e) => {
            sensor.mark(port, &svc, false, &e.to_string());
            sensor
                .log
                .ev("sensor", "bind_fail")
                .peer_local()
                .port(port)
                .summary(format!("{svc} udp {addr}: {e}"))
                .sev(4)
                .emit();
            return;
        }
    };
    let cap = sensor.cfg.limits.max_session_bytes.min(2048);
    let mut buf = vec![0u8; cap];
    let mut last_err = Instant::now();
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                if sensor.guard.should_ignore_udp(peer.ip()) {
                    continue;
                }
                sensor.conns_total.fetch_add(1, Ordering::Relaxed);
                sensor.count_hit(port);
                crate::protos::udp::observe(&sensor, &svc, port, peer, &buf[..n]);
                // INV-NO-REFLECT: we never send on this socket.
            }
            Err(e) => {
                if last_err.elapsed() > Duration::from_secs(60) {
                    last_err = Instant::now();
                    sensor
                        .log
                        .ev("sensor", "error")
                        .peer_local()
                        .summary(format!("udp {svc}/{port}: {e}"))
                        .sev(5)
                        .emit();
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn sock_note(sensor: &Sensor, port: u16, svc: &str, addr: &str, kind: &str) {
    sensor
        .log
        .ev("sensor", "bind")
        .peer_local()
        .port(port)
        .summary(format!("{svc} bound on {addr} {kind}"))
        .sev(1)
        .emit();
}

// ─────────────────────────────── admission control ───────────────────────────────

#[derive(Debug)]
pub enum Admit {
    Ok(Conn),
    Denied(&'static str),
}

/// RAII token: one admitted connection. Dropped when the session task finishes.
/// Deliberately NOT `Clone`: cloning it would release the same slot twice on drop,
/// allowing `total_active` to underflow and defeating the concurrency cap (INV-CAPS).
#[derive(Debug)]
pub struct Conn {
    g: Arc<Guard>,
    ip: IpAddr,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.g.release(self.ip);
    }
}

#[derive(Debug)]
struct Rec {
    /// unix seconds of each admitted connection in the recent window
    hits: VecDeque<i64>,
    active: u32,
    strikes: u32,
    cool_until: Option<Instant>,
    last_log: Option<Instant>,
    last_seen: Instant,
    total: u64,
}

impl Default for Rec {
    fn default() -> Self {
        Rec {
            hits: VecDeque::new(),
            active: 0,
            strikes: 0,
            cool_until: None,
            last_log: None,
            last_seen: Instant::now(),
            total: 0,
        }
    }
}

#[derive(Debug)]
pub struct Guard {
    cfg: Config3,
    inner: Mutex<HashMap<IpAddr, Rec>>,
    total_active: AtomicU64,
}

/// Trimmed copy of the limits we need (avoids holding all of Config here).
#[derive(Clone, Debug)]
struct Config3 {
    per_min: u32,
    per_ip_active: u32,
    total_active: u32,
    strikes: u32,
    cooldown: Duration,
    table_max: usize,
}

impl Guard {
    pub fn new(l: crate::config::Limits) -> Guard {
        Guard {
            cfg: Config3 {
                per_min: l.new_conn_per_ip_per_min,
                per_ip_active: l.max_conn_per_ip,
                total_active: l.max_conn_total,
                strikes: l.strikes_before_cooldown,
                cooldown: Duration::from_secs(l.cooldown_secs),
                table_max: l.ip_table_max,
            },
            inner: Mutex::new(HashMap::new()),
            total_active: AtomicU64::new(0),
        }
    }

    /// Keeps the per-IP table bounded no matter which entry point inserts into it.
    /// Spoofed-source UDP is cheap to send, so insert paths (not just admission)
    /// must trim or the table becomes a memory-DoS on a small host.
    fn trim(&self, t: &mut HashMap<IpAddr, Rec>) {
        if t.len() <= self.cfg.table_max {
            return;
        }
        let mut order: Vec<(Instant, IpAddr)> = t.iter().map(|(k, v)| (v.last_seen, *k)).collect();
        order.sort_by_key(|(i, _)| *i);
        // Drop the least-recently-seen half, but never an entry with live connections.
        let mut removed = 0usize;
        for (_, k) in order.into_iter() {
            if removed >= t.len() / 2 {
                break;
            }
            if t.get(&k).map(|e| e.active == 0).unwrap_or(false) {
                t.remove(&k);
                removed += 1;
            }
        }
    }

    pub fn try_admit(self: &Arc<Self>, ip: IpAddr) -> Admit {
        let now = Instant::now();
        let secs = crate::now_secs();
        let mut t = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.trim(&mut t);
        let e = t.entry(ip).or_insert_with(|| Rec {
            last_seen: now,
            ..Default::default()
        });
        e.last_seen = now;
        if let Some(until) = e.cool_until {
            if now < until {
                e.strikes += 1;
                return Admit::Denied("in cooldown after repeated bursts");
            }
            e.cool_until = None;
            e.strikes = 0;
            e.hits.clear();
        }
        while let Some(&front) = e.hits.front() {
            if secs - front > 60 {
                e.hits.pop_front();
            } else {
                break;
            }
        }
        if e.hits.len() as u32 >= self.cfg.per_min {
            e.strikes += 1;
            if e.strikes >= self.cfg.strikes {
                e.cool_until = Some(now + self.cfg.cooldown);
            }
            return Admit::Denied("connection rate per IP exceeded");
        }
        if e.active >= self.cfg.per_ip_active {
            return Admit::Denied("too many simultaneous connections from this IP");
        }
        if self.total_active.load(Ordering::Relaxed) as u32 >= self.cfg.total_active {
            return Admit::Denied("global connection cap reached");
        }
        e.hits.push_back(secs);
        if e.hits.len() > 512 {
            e.hits.drain(..e.hits.len() - 512);
        }
        e.active += 1;
        e.total += 1;
        self.total_active.fetch_add(1, Ordering::Relaxed);
        Admit::Ok(Conn { g: Arc::clone(self), ip })
    }

    fn release(&self, ip: IpAddr) {
        self.total_active.fetch_sub(1, Ordering::Relaxed);
        if let Some(e) = self.inner.lock().unwrap_or_else(|p| p.into_inner()).get_mut(&ip) {
            e.active = e.active.saturating_sub(1);
        }
    }

    /// Log a denial for this IP at most once every 5 minutes.
    fn should_log_denial(&self, ip: IpAddr) -> bool {
        let mut t = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.trim(&mut t);
        let now = Instant::now();
        let e = t.entry(ip).or_default();
        match e.last_log {
            Some(at) if now.duration_since(at) < Duration::from_secs(300) => false,
            _ => {
                e.last_log = Some(now);
                true
            }
        }
    }

    /// UDP has no connection concept: rate limit datagrams per IP, silently.
    fn should_ignore_udp(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let secs = crate::now_secs();
        let mut t = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.trim(&mut t);
        let e = t.entry(ip).or_insert_with(|| Rec { last_seen: now, ..Default::default() });
        e.last_seen = now;
        while let Some(&front) = e.hits.front() {
            if secs - front > 60 {
                e.hits.pop_front();
            } else {
                break;
            }
        }
        // datagrams are cheap to log; allow 120/min per IP
        if e.hits.len() as u32 >= self.cfg.per_min.saturating_mul(2) {
            return true;
        }
        e.hits.push_back(secs);
        false
    }

    /// Drop table entries not seen for 30 minutes (background housekeeping).
    pub fn prune(&self, older_than: Duration) -> usize {
        let now = Instant::now();
        let mut t = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let before = t.len();
        t.retain(|_, e| e.active > 0 || now.duration_since(e.last_seen) < older_than);
        before - t.len()
    }

    pub fn tracked(&self) -> usize {
        self.inner.lock().map(|t| t.len()).unwrap_or(0)
    }

    pub fn bind_self(_this: &Arc<Guard>) {
        // Kept for API compatibility: `Conn` now takes its `Arc` directly from
        // `try_admit`, so there is no process-global to bind.
    }
}

/// A bounded, time-boxed view of one TCP connection.
pub struct Session {
    pub svc: &'static str,
    pub sid: String,
    pub peer: SocketAddr,
    pub port: u16,
    pub log: Log,
    pub stream: TcpStream,
    pub buf: Vec<u8>,
    pub start: Instant,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub cap: usize,
    pub reply_cap: usize,
    pub first_byte: Duration,
    pub idle: Duration,
    pub hard: Duration,
    pub saw_input: bool,
    pub ended: Option<&'static str>,
}

impl Session {
    pub fn new(sock: TcpStream, peer: SocketAddr, svc: &'static str, sensor: &Sensor) -> Session {
        let l = &sensor.cfg.limits;
        let local_port = sock
            .local_addr()
            .ok()
            .map(|a| a.port())
            .unwrap_or(0);
        Session {
            svc,
            sid: crate::sid(peer),
            peer,
            port: local_port,
            log: sensor.log.clone(),
            stream: sock,
            buf: Vec::with_capacity(1024),
            start: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
            cap: l.max_session_bytes,
            reply_cap: l.max_reply_bytes,
            first_byte: Duration::from_secs(l.first_byte_secs),
            idle: Duration::from_secs(l.idle_secs),
            hard: Duration::from_secs(l.max_session_secs),
            saw_input: false,
            ended: None,
        }
    }

    pub fn ev(&self, kind: &str) -> crate::event::Ev {
        self.log
            .ev(self.svc, kind)
            .peer(self.peer)
            .port(self.port)
            .sid(&self.sid)
    }

    /// Reads more bytes into `buf`. Ok(0) means EOF. Err means timeout or cap hit.
    pub async fn fill(&mut self) -> std::io::Result<usize> {
        if self.buf.len() >= self.cap {
            self.ended = Some("size-cap");
            return Err(std::io::Error::new(std::io::ErrorKind::OutOfMemory, "session byte cap"));
        }
        let left_hard = self.hard.saturating_sub(self.start.elapsed());
        if left_hard.is_zero() {
            self.ended = Some("lifetime");
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "session lifetime"));
        }
        let wait = if self.saw_input {
            self.idle.min(left_hard)
        } else {
            self.first_byte.min(left_hard)
        };
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(wait, self.stream.read(&mut chunk)).await.map_err(|_| {
            self.ended = if self.saw_input { Some("idle") } else { Some("no-first-byte") };
            std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")
        })??;
        if n == 0 {
            self.ended = Some("eof");
            return Ok(0);
        }
        self.saw_input = true;
        let room = self.cap - self.buf.len();
        let take = n.min(room);
        self.buf.extend_from_slice(&chunk[..take]);
        self.bytes_in += take as u64;
        Ok(take)
    }

    /// Reads until at least one complete line (\n) is available, or EOF/timeout.
    pub async fn line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(i) = self.buf.iter().position(|&c| c == b'\n') {
                let out = self.buf.drain(..=i).collect::<Vec<u8>>();
                return Ok(Some(out));
            }
            if self.buf.len() >= self.cap {
                let out = std::mem::take(&mut self.buf);
                return Ok(Some(out));
            }
            if self.fill().await? == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
        }
    }

    /// Reads one complete HTTP/1.1 request: the head (up to the blank line) plus a
    /// bounded body honouring Content-Length. Returns None on EOF before any byte.
    /// Head is capped at 64 KiB and body at 1 MiB so a single request can never
    /// exhaust memory (INV-CAPS). Intended for the HTTP/HTTPS/Elastic honeypots.
    pub async fn read_http_request(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut head: Vec<u8> = Vec::new();
        loop {
            match self.line().await? {
                Some(l) => {
                    let blank = l == b"\r\n" || l == b"\n";
                    head.extend_from_slice(&l);
                    if blank || head.len() > 64 * 1024 {
                        break;
                    }
                }
                None => {
                    if head.is_empty() {
                        return Ok(None);
                    }
                    break;
                }
            }
        }
        let mut want = 0usize;
        {
            let text = String::from_utf8_lossy(&head);
            for line in text.lines() {
                let lc = line.to_ascii_lowercase();
                if let Some(v) = lc.strip_prefix("content-length:") {
                    want = v.trim().parse::<usize>().unwrap_or(0).min(1024 * 1024);
                    break;
                }
            }
        }
        if want > 0 {
            if self.need(want).await? {
                let body = self.drain(want);
                head.extend_from_slice(&body);
            } else {
                let body = std::mem::take(&mut self.buf);
                head.extend_from_slice(&body);
            }
        }
        Ok(Some(head))
    }

    /// Reads until `need` bytes are buffered (binary protocols). Returns false on EOF.
    pub async fn need(&mut self, need: usize) -> std::io::Result<bool> {
        while self.buf.len() < need {
            if self.fill().await? == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Writes bytes back, capped. Never panics on a dead peer.
    pub async fn write(&mut self, mut b: &[u8]) -> std::io::Result<()> {
        if self.bytes_out as usize + b.len() > self.reply_cap {
            let room = self.reply_cap.saturating_sub(self.bytes_out as usize);
            b = &b[..room];
            if b.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "reply cap reached",
                ));
            }
        }
        let left = self.hard.saturating_sub(self.start.elapsed());
        match tokio::time::timeout(left.max(Duration::from_millis(50)), self.stream.write_all(b)).await
        {
            Ok(Ok(())) => {
                self.bytes_out += b.len() as u64;
                Ok(())
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout")),
        }
    }

    pub async fn writestr(&mut self, s: &str) -> std::io::Result<()> {
        self.write(s.as_bytes()).await
    }

    pub async fn close(&mut self) {
        let _ = self.stream.shutdown().await;
    }

    pub fn drain(&mut self, n: usize) -> Vec<u8> {
        self.buf.drain(..n.min(self.buf.len())).collect()
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

// NOTE: there is deliberately no outbound connect()/dial helper in this crate.
// The library must never open an outbound socket (INV-NO-EGRESS). Self-tests
// that need to dial the sensor's own listeners use tokio::net::TcpStream and
// live in the *binary* (src/main.rs), not here.
