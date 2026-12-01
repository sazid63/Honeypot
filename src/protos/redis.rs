//! Redis honeypot (port 6379). Implements a minimal RESP protocol: PING, INFO,
//! AUTH, CONFIG, FLUSHALL, SLAVEOF, MODULE LOAD — all logged, never executed.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "redis", &sensor);
    let log = sensor.log.clone();

    loop {
        // Read either a RESP array (`*N` then `$len` bulk strings) or an inline
        // command. Real redis-cli always uses arrays, so parsing them is required
        // to capture AUTH / CONFIG / MODULE traffic at all.
        let args = match read_command(&mut sess).await {
            Some(a) => a,
            None => break,
        };
        if args.is_empty() { continue; }
        let cmd = args[0].to_ascii_uppercase();

        match cmd.as_str() {
            "PING" => { let _ = sess.writestr("+PONG\r\n").await; }
            "INFO" => {
                let info = "# Server\nredis_version:7.0.12\nos:Linux 5.15.0 x86_64\narch_bits:64\n";
                let _ = sess.writestr(&format!("${}\r\n{}\r\n", info.len(), info)).await;
            }
            "AUTH" => {
                // AUTH <pass>  or  AUTH <user> <pass> — the password is the LAST
                // argument in both forms (an earlier version logged the username
                // as the password for the two-argument form).
                let mut ev = log.ev("redis", "creds")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .sev(5);
                if args.len() >= 3 {
                    ev = ev.user(&args[1]).pass(&args[2]);
                } else if let Some(pass) = args.get(1) {
                    ev = ev.pass(pass);
                } else {
                    ev = ev.summary("AUTH with no password");
                }
                ev.emit();
                let _ = sess.writestr("+OK\r\n").await;
            }
            "CONFIG" => {
                if args.len() >= 2 && args[1].eq_ignore_ascii_case("SET") && args.len() >= 4 {
                    log.ev("redis", "config_set")
                        .peer(sess.peer)
                        .port(sess.port)
                        .sid(&sess.sid)
                        .summary(format!("{} {}", args[2], args[3]))
                        .sev(7)
                        .emit();
                }
                let _ = sess.writestr("+OK\r\n").await;
            }
            "FLUSHALL" | "FLUSHDB" => {
                log.ev("redis", "flush")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .sev(6)
                    .emit();
                let _ = sess.writestr("+OK\r\n").await;
            }
            "SLAVEOF" | "REPLICAOF" => {
                log.ev("redis", "slaveof")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary(args.join(" "))
                    .sev(7)
                    .emit();
                let _ = sess.writestr("+OK\r\n").await;
            }
            "MODULE" => {
                if args.len() >= 2 && args[1].eq_ignore_ascii_case("LOAD") {
                    log.ev("redis", "module_load")
                        .peer(sess.peer)
                        .port(sess.port)
                        .sid(&sess.sid)
                        .summary(args.get(2).cloned().unwrap_or_default())
                        .sev(8)
                        .emit();
                }
                let _ = sess.writestr("+OK\r\n").await;
            }
            "EVAL" | "EVALSHA" => {
                log.ev("redis", "eval")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary(args.get(1).cloned().unwrap_or_default())
                    .sev(6)
                    .emit();
                let _ = sess.writestr("-ERR unknown command\r\n").await;
            }
            "QUIT" => { let _ = sess.writestr("+OK\r\n").await; break; }
            _ => { let _ = sess.writestr("-ERR unknown command\r\n").await; }
        }
    }
    let _ = sess.close().await;
    })
}

/// Reads one command as a list of arguments, supporting both RESP arrays
/// (`*3\r\n$3\r\nSET\r\n...`) and inline commands (`PING\r\n`).
/// Returns `None` on EOF/error/timeout. All sizes are clamped.
async fn read_command(sess: &mut Session) -> Option<Vec<String>> {
    loop {
        let line = sess.line().await.ok()??;
        let t = String::from_utf8_lossy(&line).trim().to_string();
        if t.is_empty() { continue; }

        if let Some(rest) = t.strip_prefix('*') {
            let n: usize = rest.trim().parse::<usize>().ok()?.min(64);
            let mut args = Vec::with_capacity(n);
            for _ in 0..n {
                let hline = sess.line().await.ok()??;
                let ht = String::from_utf8_lossy(&hline).trim().to_string();
                let len: usize = ht
                    .strip_prefix('$')
                    .and_then(|x| x.trim().parse().ok())
                    .unwrap_or(0)
                    .min(1 << 20);
                // Need the payload plus its trailing CRLF.
                if sess.need(len.saturating_add(2)).await.ok() != Some(true) {
                    return None;
                }
                let data = sess.drain(len);
                let _crlf = sess.drain(2);
                args.push(String::from_utf8_lossy(&data).to_string());
            }
            return Some(args);
        }

        // Bulk-string continuation outside an array: ignore.
        if t.starts_with('$') { continue; }

        // Inline command.
        return Some(t.split_whitespace().map(|s| s.to_string()).collect());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn redis_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.redis, 6379);
        assert!(cfg.services.redis);
    }
}
