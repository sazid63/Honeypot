//! MySQL honeypot (port 3306). Speaks the MySQL handshake protocol, accepts
//! authentication, logs username + password hash method, then closes.
//! Never allows queries.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "mysql", &sensor);
    let log = sensor.log.clone();

    // Server greeting packet
    let mut greet = Vec::new();
    greet.push(10); // protocol version
    greet.extend_from_slice(b"5.7.42-0ubuntu0.18.04.1\0"); // server version
    greet.extend_from_slice(&[0; 4]); // thread_id (placeholder)
    greet.extend_from_slice(b"abcdabcdabcdabcd\0"); // auth-plugin-data part 1 (8 bytes)
    greet.extend_from_slice(&[0; 1]); // filler
    greet.extend_from_slice(&[0xff, 0xf7]); // capabilities
    greet.push(0x21); // charset utf8mb4
    greet.extend_from_slice(&[0x02, 0x00]); // status flags
    greet.extend_from_slice(&[0x0f, 0x80, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // capabilities + auth plugin name
    greet.extend_from_slice(b"mysql_native_password\0");

    // Prepend packet header: length(3) + seq(1)
    let plen = greet.len() as u32;
    let mut pkt = Vec::with_capacity(4 + greet.len());
    pkt.extend_from_slice(&[plen as u8, (plen >> 8) as u8, (plen >> 16) as u8, 0]); // seq 0
    pkt.extend(greet);
    let _ = sess.write(&pkt).await;

    // Read the client handshake response: 4-byte header, then
    // capability_flags(4) max_packet(4) charset(1) reserved(23) username(0-term)
    // auth_response_len(1) auth_response. Frame by the packet length so we never
    // parse a partial packet, and bound the frame (INV-CAPS).
    if sess.need(4).await.ok() == Some(true) {
        let pkt_len = sess.buf[0] as usize
            | (sess.buf[1] as usize) << 8
            | (sess.buf[2] as usize) << 16;
        // A real handshake response is small; anything absurd is not a MySQL client.
        if (1..=8192).contains(&pkt_len) && sess.need(4 + pkt_len).await.ok() == Some(true) {
            let pkt = sess.drain(4 + pkt_len);
            let payload = &pkt[4..];
            let caps = if payload.len() >= 2 {
                payload[0] as u16 | (payload[1] as u16) << 8
            } else {
                0
            };
            // CLIENT_SSL (0x0800): we cannot terminate TLS, so say so and hang up
            // instead of pretending. Our greeting does not advertise SSL, so
            // compliant clients send the plaintext auth response and get logged.
            if caps & 0x0800 != 0 {
                log.ev("mysql", "ssl_request")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary("client requested TLS (not offered)")
                    .sev(3)
                    .emit();
            } else if payload.len() > 32 {
                let p = 32usize;
                let user_end = payload[p..].iter().position(|&c| c == 0).unwrap_or(0);
                let user = String::from_utf8_lossy(&payload[p..p + user_end]).to_string();
                let q = p + user_end + 1;
                if q < payload.len() {
                    let auth_len = payload[q] as usize;
                    // Bound the slice: `auth_len` is attacker-controlled and can point
                    // past the buffer, which would panic and abort the sensor.
                    let start = (q + 1).min(payload.len());
                    let end = start.saturating_add(auth_len).min(payload.len());
                    let pass_bytes = &payload[start..end];
                    let pass = if auth_len == 20 {
                        // mysql_native_password: SHA1(SHA1(password)) - we just show it's a hash
                        format!("mysql_native_hash:{}", hex::encode(pass_bytes))
                    } else {
                        hex::encode(pass_bytes)
                    };
                    log.ev("mysql", "creds")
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

    // Send auth failure (always)
    let mut fail = Vec::new();
    fail.push(0xff); // error packet
    fail.extend_from_slice(&[0x15, 0x04]); // error code 1045
    fail.push(b'#');
    fail.extend_from_slice(b"28000");
    fail.extend_from_slice(b"Access denied for user");
    let plen = fail.len() as u32;
    let mut pkt = Vec::with_capacity(4 + fail.len());
    pkt.extend_from_slice(&[plen as u8, (plen >> 8) as u8, (plen >> 16) as u8, 1]); // seq 1
    pkt.extend(fail);
    let _ = sess.write(&pkt).await;

    let _ = sess.close().await;
    })
}

mod hex {
    pub fn encode(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for &v in b {
            s.push(char::from_digit((v >> 4) as u32, 16).unwrap());
            s.push(char::from_digit((v & 0xf) as u32, 16).unwrap());
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn mysql_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.mysql, 3306);
        assert!(cfg.services.mysql);
    }
}