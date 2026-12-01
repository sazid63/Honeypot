//! SMTP honeypot (port 25). Records HELO/EHLO, MAIL FROM, RCPT TO, DATA, and
//! AUTH attempts. No mail is ever queued or delivered.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "smtp", &sensor);
    let log = sensor.log.clone();

    let _ = sess.writestr("220 mail.example.com ESMTP Postfix (Ubuntu)\r\n").await;

    let mut mail_from = String::new();
    let mut rcpt_to = Vec::new();
    let mut in_data = false;
    let mut data_buf = Vec::new();

    loop {
        let line = match sess.line().await {
            Ok(Some(l)) => l, Ok(None) => break, Err(_) => break
        };
        if line.is_empty() { continue; }
        let s = String::from_utf8_lossy(&line).trim().to_string();

        if in_data {
            if line == b".\r\n" || line == b".\n" {
                in_data = false;
                // Log the message metadata (not full content)
                log.ev("smtp", "mail")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary(format!("from={} to={} bytes={}", mail_from, rcpt_to.join(","), data_buf.len()))
                    .bytes(data_buf.len() as u64)
                    .emit();
                let _ = sess.writestr("250 2.0.0 Ok: queued as ABC123\r\n").await;
                data_buf.clear();
                mail_from.clear();
                rcpt_to.clear();
                continue;
            }
            // Keep only a bounded prefix: DATA content is attacker-controlled and
            // must not let one message grow the heap without limit (INV-CAPS).
            if data_buf.len() < 64 * 1024 {
                let room = 64 * 1024 - data_buf.len();
                let take = room.min(line.len());
                data_buf.extend_from_slice(&line[..take]);
            }
            continue;
        }

        let parts: Vec<&str> = s.splitn(2, ' ').collect();
        let cmd = parts[0].to_ascii_uppercase();
        let arg = parts.get(1).map(|x| *x).unwrap_or("");

        let (resp, done) = match cmd.as_str() {
            "HELO" | "EHLO" => {
                let extra = if cmd == "EHLO" {
                    "250-mail.example.com\n250-PIPELINING\n250-SIZE 10240000\n250-VRFY\n250-ETRN\n250-STARTTLS\n250-AUTH PLAIN LOGIN\n250 8BITMIME\r\n"
                } else {
                    "250 mail.example.com\r\n"
                };
                (extra, false)
            }
            "AUTH" => {
                if let Some(rest) = arg.strip_prefix("PLAIN") {
                    // `AUTH PLAIN <b64>` — rest may be empty; never slice by a fixed
                    // length because `arg` can be exactly "PLAIN" (len 5).
                    let auth_arg = rest.trim();
                    if let Ok(decoded) = base64_decode(auth_arg) {
                        // PLAIN auth: \0user\0pass
                        let parts: Vec<&str> = decoded.split('\0').collect();
                        if parts.len() >= 3 {
                            log.ev("smtp", "creds")
                                .peer(sess.peer)
                                .port(sess.port)
                                .sid(&sess.sid)
                                .user(parts[1])
                                .pass(parts[2])
                                .sev(5)
                                .emit();
                        }
                    }
                } else if let Some(rest) = arg.strip_prefix("LOGIN") {
                    let _auth_arg = rest.trim();
                    // Next line is user, then pass
                    if let Ok(Some(u)) = sess.line().await {
                        if let Ok(user) = base64_decode(String::from_utf8_lossy(&u).trim()) {
                            if let Ok(Some(p)) = sess.line().await {
                                if let Ok(pass) = base64_decode(String::from_utf8_lossy(&p).trim()) {
                                    log.ev("smtp", "creds")
                                        .peer(sess.peer)
                                        .port(sess.port)
                                        .sid(&sess.sid)
                                        .user(&user)
                                        .pass(&pass)
                                        .sev(5)
                                        .emit();
                                }
                            }
                        }
                    }
                }
                ("235 2.7.0 Authentication successful\r\n", false)
            }
            "MAIL" => {
                if arg.len() >= 5 && arg[..5].eq_ignore_ascii_case("FROM:") {
                    mail_from = arg[5..].trim().to_string();
                }
                ("250 2.1.0 Ok\r\n", false)
            }
            "RCPT" => {
                if arg.len() >= 3 && arg[..3].eq_ignore_ascii_case("TO:") {
                    if rcpt_to.len() < 100 {
                        rcpt_to.push(arg[3..].trim().to_string());
                    }
                }
                ("250 2.1.5 Ok\r\n", false)
            }
            "DATA" => {
                in_data = true;
                ("354 End data with <CR><LF>.<CR><LF>\r\n", false)
            }
            "RSET" => { mail_from.clear(); rcpt_to.clear(); ("250 2.0.0 Ok\r\n", false) }
            "VRFY" => ("252 2.0.0 Cannot verify user\r\n", false),
            "EXPN" => ("502 5.5.2 Error: command not recognized\r\n", false),
            "NOOP" => ("250 2.0.0 Ok\r\n", false),
            "QUIT" => ("221 2.0.0 Bye\r\n", true),
            "STARTTLS" => ("220 2.0.0 Ready to start TLS\r\n", false), // we don't actually do TLS
            _ => ("500 5.5.1 Command unrecognized\r\n", false),
        };
        let _ = sess.writestr(resp).await;
        if done { break; }
    }
    let _ = sess.close().await;
    })
}

fn base64_decode(s: &str) -> Result<String, ()> {
    // Tiny base64 decode for auth
    use std::collections::HashMap;
    let mut map = HashMap::new();
    for (i, c) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".chars().enumerate() {
        map.insert(c, i as u8);
    }
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.chars() {
        if c == '=' { break; }
        if let Some(&v) = map.get(&c) {
            buf = (buf << 6) | v as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn smtp_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.smtp, 25);
        assert!(cfg.services.smtp);
    }
}