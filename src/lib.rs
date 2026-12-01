//! sentinel-hp — low-interaction honeypot sensor.
//!
//! Safety invariants (see AGENTS.md). Everything below is a promise the code keeps:
//!  * no attacker byte is ever executed (`std::process` is not used anywhere in this crate)
//!  * no outbound socket is ever opened (only accepted listeners + replies on them)
//!  * no attacker payload is ever written to disk (metadata + bounded escaped excerpt only)
//!  * every read/write is size- and time-bounded
//!  * UDP never replies (no reflection amplifier)
//!  * the dashboard binds loopback unless the owner opts in with a token

pub mod config;
pub mod event;
pub mod geo;
pub mod http;
pub mod md5;
pub mod net;
pub mod payload;
pub mod protos;
pub mod report;
pub mod secret;
pub mod sha256;
pub mod shell;
pub mod sigs;
pub mod tls;

pub use config::Config;
pub use event::{Event, Log};
pub use net::{Sensor, Session};

/// Crate-wide result alias.
pub type R<T> = std::result::Result<T, std::io::Error>;

/// Short session identifier, used to tie events of one connection together.
pub fn sid(peer: std::net::SocketAddr) -> String {
    use std::hash::{BuildHasher, Hasher, Hash};
    let h = std::collections::hash_map::RandomState::new().build_hasher();
    let mut hasher = h;
    match peer.ip() {
        std::net::IpAddr::V4(v4) => {
            v4.octets().hash(&mut hasher);
        }
        std::net::IpAddr::V6(v6) => {
            v6.octets().hash(&mut hasher);
        }
    }
    peer.port().hash(&mut hasher);
    let v = hasher.finish();
    let mut out = String::with_capacity(12);
    for i in (0..10).rev() {
        const A: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        out.push(A[((v >> (i * 5)) & 31) as usize] as char);
    }
    out
}

/// Human timestamp with local offset, e.g. `2026-12-01T14:02:33.114+06:00`.
pub fn ts_now() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
}

/// Unix seconds, local clock.
pub fn now_secs() -> i64 {
    chrono::Local::now().timestamp()
}
