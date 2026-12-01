//! MongoDB honeypot (port 27017). Minimal wire protocol: OP_QUERY for hello/ismaster,
//! logs the client metadata. Never allows writes.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "mongodb", &sensor);
    let log = sensor.log.clone();

    // MongoDB wire protocol: length(4 LE) + request_id(4) + response_to(4) +
    // op_code(4) + body. We frame by the length field (never `line()` — the wire
    // format is binary and may contain no newline at all), cap the frame size,
    // and log when the body looks like a hello/ismaster handshake.
    loop {
        if sess.need(4).await.ok() != Some(true) { break; }
        let len = u32::from_le_bytes([sess.buf[0], sess.buf[1], sess.buf[2], sess.buf[3]]) as usize;
        // Sanity: a real message is at least the 16-byte header; refuse absurd sizes.
        if !(16..=256 * 1024).contains(&len) { break; }
        if sess.need(len).await.ok() != Some(true) { break; }
        let msg = sess.drain(len);

        let text = String::from_utf8_lossy(&msg).to_ascii_lowercase();
        if text.contains("ismaster") || text.contains("isMaster") || text.contains("hello") {
            log.ev("mongodb", "handshake")
                .peer(sess.peer)
                .port(sess.port)
                .sid(&sess.sid)
                .extra(serde_json::json!({
                    "len": msg.len(),
                    "preview": crate::secret::clean_bytes(&msg, 200),
                }))
                .sev(3)
                .emit();
            let resp = br#"{"ok":1,"ismaster":true,"maxBsonObjectSize":16777216,"maxMessageSizeBytes":48000000,"maxWriteBatchSize":100000,"localTime":{"$date":1234567890},"maxWireVersion":17,"minWireVersion":0,"readOnly":false}"#;
            let _ = sess.write(resp).await;
        }
    }
    let _ = sess.close().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn mongodb_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.mongodb, 27017);
        assert!(cfg.services.mongodb);
    }
}