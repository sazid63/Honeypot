//! VNC (5900), RDP (3389), SMB (445), WinRM (5985) — raw capture only.
//! These protocols are complex; we just accept, log the connection, send a
//! minimal protocol banner, then close. Full protocol emulation would be
//! large and risky — this keeps the sensor safe and still captures the fact
//! that someone knocked.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
        let mut sess = Session::new(sock, peer, "raw", &sensor);
        let log = sensor.log.clone();
        let svc = match sess.port {
            5900 => "vnc",
            3389 => "rdp",
            445 => "smb",
            5985 => "winrm",
            _ => "raw",
        };

        log.ev(svc, "conn")
            .peer(sess.peer)
            .port(sess.port)
            .sid(&sess.sid)
            .sev(2)
            .emit();

        // Send a minimal banner / response based on the service
        let banner: &[u8] = match svc {
            "vnc" => b"RFB 003.008\n",
            "rdp" => &[
                0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            "smb" => &[
                0xff, b'S', b'M', b'B', 0x72, 0x00, 0x00, 0x00, 0x00, 0x18, 0x53, 0xc8, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            "winrm" => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            _ => b"",
        };
        if !banner.is_empty() {
            let _ = sess.write(banner).await;
        }

        // Read a little bit so we can record what the client actually sent, then
        // summarise it (metadata + hash only — INV-NO-DROP). If it looks like TLS,
        // parse the ClientHello for SNI/JA3 as well.
        let _ = sess.need(1024).await;
        if !sess.buf.is_empty() {
            let bytes = sess.buf.clone();
            let mut ev = log.ev(svc, "payload")
                .peer(sess.peer)
                .port(sess.port)
                .sid(&sess.sid)
                .bytes(bytes.len() as u64)
                .sev(3);
            if let Some((_, ch)) = crate::tls::parse(&bytes) {
                ev = ev.extra(serde_json::json!({
                    "tls": true,
                    "sni": ch.sni,
                    "ja3": ch.ja3,
                }));
            }
            let rec = crate::payload::capture(&bytes, &log.capture_cfg());
            ev = ev.payload(&rec);
            ev.emit();
        }

        let _ = sess.close().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn raw_service_ports() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.vnc, 5900);
        assert_eq!(cfg.ports.rdp, 3389);
        assert_eq!(cfg.ports.smb, 445);
        assert_eq!(cfg.ports.winrm, 5985);
    }
}