//! PostgreSQL honeypot (port 5432). Speaks the startup packet handshake,
//! asks for password (MD5), logs the username and password hash.
//! Never allows queries.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;
use crate::secret;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "postgres", &sensor);
    let log = sensor.log.clone();

    // Startup phase: SSLRequest -> reply 'N' -> real StartupMessage. Real clients
    // (psql, drivers) try SSL first by default, so refusing and *continuing* is what
    // makes their username/password reachable at all. Framed by the length field.
    let mut user = String::new();
    let mut have_startup = false;
    for _ in 0..3 {
        let pkt = match read_frame(&mut sess).await {
            Some(p) => p,
            None => break,
        };
        if pkt.len() < 8 {
            break;
        }
        let proto = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        match proto {
            80877103 => {
                // SSLRequest: refuse, then wait for the real startup packet.
                log.ev("postgres", "ssl_request")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary("client requested TLS (refused)")
                    .sev(3)
                    .emit();
                let _ = sess.writestr("N").await;
            }
            80877102 => break, // CancelRequest: nothing to log
            196608 => {
                // Protocol 3.0: key\0value\0... pairs, terminated by an extra \0.
                let mut p = 8usize;
                while p < pkt.len() {
                    if pkt[p] == 0 {
                        break;
                    }
                    let key_end = pkt[p..].iter().position(|&c| c == 0).unwrap_or(0);
                    let key = String::from_utf8_lossy(&pkt[p..p + key_end]).to_string();
                    p += key_end + 1;
                    if p >= pkt.len() {
                        break;
                    }
                    let val_end = pkt[p..].iter().position(|&c| c == 0).unwrap_or(0);
                    let val = String::from_utf8_lossy(&pkt[p..p + val_end]).to_string();
                    if key == "user" {
                        user = val;
                    }
                    p += val_end + 1;
                }
                have_startup = true;
                break;
            }
            _ => break,
        }
    }

    if have_startup {
        // AuthenticationMD5Password request with a fixed salt. The client answers
        // with md5(md5(password+user)+salt), so we capture a verifiable hash shape
        // without ever storing the password itself.
        let mut auth_req = Vec::new();
        auth_req.push(b'R'); // authentication request
        auth_req.extend_from_slice(&[0, 0, 0, 12]); // length
        auth_req.extend_from_slice(&[0, 0, 0, 5]); // MD5
        auth_req.extend_from_slice(b"abcdabcd"); // salt
        let _ = sess.write(&auth_req).await;

        // PasswordMessage: 'p' + length(4) + password\0
        if let Some(pkt) = read_frame(&mut sess).await {
            if pkt.first() == Some(&b'p') && pkt.len() >= 5 {
                // Length covers the 4-byte field plus the password; the type byte
                // is not counted. Clamp everything: `len` is attacker-controlled.
                let plen = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]) as usize;
                if plen >= 4 {
                    let end = (plen + 1).min(pkt.len());
                    if end > 5 {
                        let raw = &pkt[5..end];
                        let raw = &raw[..raw.iter().position(|&c| c == 0).unwrap_or(raw.len())];
                        log.ev("postgres", "creds")
                            .peer(sess.peer)
                            .port(sess.port)
                            .sid(&sess.sid)
                            .user(&user)
                            .pass(&format!("md5:{}", secret::clean_bytes(raw, 64)))
                            .sev(5)
                            .emit();
                    }
                }
            }
        }
    }

    // Send auth failure. ErrorResponse = 'E' + int32 length (covers itself) + fields.
    let body: &[u8] = b"SFATAL\0C28P01\0MAccess denied for user\0\0";
    let mut err = Vec::with_capacity(1 + 4 + body.len());
    err.push(b'E');
    let len = (4 + body.len()) as u32;
    err.extend_from_slice(&len.to_be_bytes());
    err.extend_from_slice(body);
    let _ = sess.write(&err).await;

    let _ = sess.close().await;
    })
}

/// Reads one PostgreSQL frame. Two shapes exist: startup-phase messages are
/// `length(4) + body` (length includes itself), later messages are
/// `type(1) + length(4) + body`. Both are detected and bounded so a lying length
/// can neither hang the session nor exhaust memory (INV-CAPS).
async fn read_frame(sess: &mut Session) -> Option<Vec<u8>> {
    if sess.need(4).await.ok() != Some(true) {
        return None;
    }
    let first = u32::from_be_bytes([sess.buf[0], sess.buf[1], sess.buf[2], sess.buf[3]]) as usize;
    if (4..=8192).contains(&first) {
        if sess.need(first).await.ok() != Some(true) {
            return None;
        }
        return Some(sess.drain(first));
    }
    // Typed message: type byte then its own length field.
    if sess.need(5).await.ok() != Some(true) {
        return None;
    }
    let len = u32::from_be_bytes([sess.buf[1], sess.buf[2], sess.buf[3], sess.buf[4]]) as usize;
    if !(4..=8192).contains(&len) {
        return None;
    }
    let total = 1 + len;
    if sess.need(total).await.ok() != Some(true) {
        return None;
    }
    Some(sess.drain(total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn postgres_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.postgres, 5432);
        assert!(cfg.services.postgres);
    }
}
