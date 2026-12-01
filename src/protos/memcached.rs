//! Memcached honeypot (port 11211). ASCII protocol: get/set/stats/version/flush_all,
//! all logged. No data stored.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "memcached", &sensor);
    let log = sensor.log.clone();

    loop {
        let line = match sess.line().await {
            Ok(Some(l)) => l, Ok(None) => break, Err(_) => break
        };
        if line.is_empty() { continue; }
        let s = String::from_utf8_lossy(&line).trim().to_string();
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.is_empty() { continue; }

        let cmd = parts[0].to_ascii_lowercase();
        let (resp, done) = match cmd.as_str() {
            "get" | "gets" => ("END\r\n", false),
            "set" | "add" | "replace" | "append" | "prepend" | "cas" => {
                log.ev("memcached", "set")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary(s.chars().take(200).collect::<String>())
                    .sev(4)
                    .emit();
                // Read the value line(s) — bounded. `parts[4]` is attacker-controlled;
                // parse safely, clamp, and use saturating arithmetic so a huge or
                // malformed count cannot overflow or force a giant allocation.
                if parts.len() >= 5 {
                    let want = parts[4].parse::<usize>().unwrap_or(0).min(1 << 20);
                    let _ = sess.need(want.saturating_add(2)).await;
                }
                ("STORED\r\n", false)
            }
            "stats" => {
                let stats = "STAT pid 1234\nSTAT uptime 3600\nSTAT version 1.6.9\nSTAT libevent 2.1.12-stable\nSTAT pointer_size 64\nSTAT rusage_user 0.1\nSTAT rusage_system 0.2\nSTAT curr_items 0\nSTAT total_items 0\nSTAT bytes 0\nSTAT curr_connections 1\nSTAT total_connections 42\nSTAT connection_structures 2\nSTAT reserved_fds 20\nSTAT cmd_get 0\nSTAT cmd_set 0\nSTAT cmd_flush 0\nSTAT cmd_touch 0\nSTAT get_hits 0\nSTAT get_misses 0\nSTAT delete_misses 0\nSTAT delete_hits 0\nSTAT incr_hits 0\nSTAT incr_misses 0\nSTAT decr_hits 0\nSTAT decr_misses 0\nSTAT cas_hits 0\nSTAT cas_misses 0\nSTAT cas_badval 0\nSTAT touch_hits 0\nSTAT touch_misses 0\nSTAT auth_cmds 0\nSTAT auth_errors 0\nEND\r\n";
                (stats, false)
            }
            "version" => ("VERSION 1.6.9\r\n", false),
            "flush_all" => {
                log.ev("memcached", "flush")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .sev(6)
                    .emit();
                ("OK\r\n", false)
            }
            "quit" => ("BYE\r\n", true),
            "verbosity" => ("OK\r\n", false),
            _ => ("ERROR\r\n", false),
        };
        let _ = sess.writestr(resp).await;
        if done { break; }
    }
    let _ = sess.close().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn memcached_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.memcached, 11211);
        assert!(cfg.services.memcached);
    }
}