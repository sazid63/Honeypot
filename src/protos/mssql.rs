//! MSSQL (TDS) honeypot (port 1433). Speaks the TDS 7.x pre-login handshake,
//! parses the LOGIN7 packet for username + obfuscated password, logs them, and
//! returns "login failed". Never allows queries.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "mssql", &sensor);
    let log = sensor.log.clone();

    // TDS header: type(1) status(1) length(2 BE, includes the header) spid(2)
    // packet_id(1) window(1). Frame by the length field and bound it (INV-CAPS).
    let mut logged_in = false;
    for _ in 0..4 {
        let pkt = match read_frame(&mut sess).await {
            Some(p) => p,
            None => break,
        };
        match pkt[0] {
            0x12 => {
                // TDS_PRELOGIN -> valid ServerPreLogin response, then wait for LOGIN7.
                let _ = sess.write(&prelogin_response()).await;
            }
            0x10 => {
                // TDS_LOGIN7. The fixed part is 36 bytes followed by offset/length
                // pairs. MS-TDS measures those offsets from the start of the LOGIN7
                // structure (after the 8-byte TDS header), but some tooling sends
                // them relative to the packet start, so try both and keep the
                // plausible one.
                let (user, pass_obf) = login7_fields(&pkt);
                let pass = deobfuscate(&pass_obf);
                let mut ev = log.ev("mssql", "creds")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .user(&user)
                    .sev(5);
                if let Ok(p) = String::from_utf8(pass) {
                    if !p.is_empty() {
                        ev = ev.pass(&p);
                    }
                }
                ev.emit();
                logged_in = true;
                break;
            }
            0x01 => {
                // SQL batch before login: log and stop pretending.
                log.ev("mssql", "batch")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .extra(serde_json::json!({
                        "preview": crate::secret::clean_bytes(&pkt, 200)
                    }))
                    .sev(4)
                    .emit();
                break;
            }
            _ => break,
        }
    }
    let _ = logged_in;

    // Send error response (login failed / not logged in)
    let mut err = Vec::new();
    err.push(0x04); // TDS_RESPONSE (was 0xAA, which is not a TDS packet type)
    err.push(0x01); // EOM status
    err.extend_from_slice(&[0x00, 0x3c]); // length 60
    err.extend_from_slice(&[0x00, 0x00]); // spid
    err.push(0x01); // packet_id
    err.push(0x00); // window
    // Error token: number(4) state(1) class(1) message(varchar) server(varchar) proc(varchar) line(4)
    err.push(0x14); // token type ERROR (0xAA is the "end of message" token; keep it at the end)
    err.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // number
    err.push(0x01); // state
    err.push(0x10); // class 16
    err.extend_from_slice(b"Login failed for user\0");
    err.extend_from_slice(b"sentinel\0");
    err.extend_from_slice(b"\0");
    err.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // line
    err.push(0xFD); // DONE token
    err.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // status
    err.extend_from_slice(&[0x00, 0x00]); // curcmd
    err.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // rowcount
    // Fix the header length to the real packet size.
    let total = err.len();
    err[2] = (total >> 8) as u8;
    err[3] = total as u8;
    let _ = sess.write(&err).await;

    let _ = sess.close().await;
    })
}

/// Reads one TDS packet: header(8) + payload, using the header's length field.
/// Returns the whole packet (header included) or None on EOF/absurd length.
async fn read_frame(sess: &mut Session) -> Option<Vec<u8>> {
    if sess.need(8).await.ok() != Some(true) {
        return None;
    }
    let len = u16::from_be_bytes([sess.buf[2], sess.buf[3]]) as usize;
    if !(8..=8192).contains(&len) {
        return None;
    }
    if sess.need(len).await.ok() != Some(true) {
        return None;
    }
    Some(sess.drain(len))
}

/// ServerPreLogin response advertising TDS 15.0 and ENCRYPT_OFF, so clients
/// continue with a plaintext LOGIN7 we can read.
fn prelogin_response() -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::with_capacity(39);
    // option table: token, offset, length (offsets are from the payload start)
    payload.extend_from_slice(&[0x00, 0x00, 0x06]); // VERSION
    payload.extend_from_slice(&[0x01, 0x06, 0x01]); // ENCRYPTION
    payload.extend_from_slice(&[0x02, 0x07, 0x01]); // INSTOPT
    payload.extend_from_slice(&[0x03, 0x08, 0x04]); // THREADID
    payload.extend_from_slice(&[0x04, 0x0C, 0x01]); // MARS
    payload.push(0xFF); // terminator
    // values
    payload.extend_from_slice(&[0x0F, 0x00, 0x07, 0xD0, 0x00, 0x00]); // 15.0.2000
    payload.push(0x00); // ENCRYPT_OFF
    payload.push(0x00); // INSTOPT
    payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // THREADID
    payload.push(0x00); // MARS off
    let total = 8 + payload.len();
    let mut out = Vec::with_capacity(total);
    out.push(0x04); // TDS_RESPONSE
    out.push(0x01); // EOM
    out.extend_from_slice(&[(total >> 8) as u8, total as u8]);
    out.extend_from_slice(&[0x00, 0x00]); // spid
    out.push(0x01); // packet id
    out.push(0x00); // window
    out.extend_from_slice(&payload);
    out
}

/// Extracts (username, obfuscated-password bytes) from a LOGIN7 packet.
///
/// The offset/length pairs live at LOGIN7 offset 40 (user) and 44 (password). A
/// client may measure them from the start of the LOGIN7 structure (after the
/// 8-byte TDS header) or from the start of the packet, so both are tried and the
/// first plausible one wins.
fn login7_fields(pkt: &[u8]) -> (String, Vec<u8>) {
    for base in [8usize, 0usize] {
        let user = match utf16_pair(pkt, base + 40) {
            Some(u) if !u.is_empty() => u,
            _ => continue,
        };
        if !user.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            continue;
        }
        let pass = utf16_pair_raw(pkt, base + 44).unwrap_or_default();
        return (user, pass);
    }
    (String::new(), Vec::new())
}

/// Reads an (offset, char-count) pair whose `ib`/`cch` fields sit at `pair_at`,
/// and returns the UTF-16LE bytes it points at (bounded, no panics).
fn utf16_pair_raw(pkt: &[u8], pair_at: usize) -> Option<Vec<u8>> {
    if pair_at + 4 > pkt.len() {
        return None;
    }
    let ib = u16::from_le_bytes([pkt[pair_at], pkt[pair_at + 1]]) as usize;
    let cch = u16::from_le_bytes([pkt[pair_at + 2], pkt[pair_at + 3]]) as usize;
    if cch == 0 || ib >= pkt.len() {
        return None;
    }
    let end = ib.saturating_add(cch.saturating_mul(2)).min(pkt.len());
    if end <= ib {
        return None;
    }
    Some(pkt[ib..end].to_vec())
}

/// Same as `utf16_pair_raw`, decoded to a String (lossy, bounded to 128 chars).
fn utf16_pair(pkt: &[u8], pair_at: usize) -> Option<String> {
    let raw = utf16_pair_raw(pkt, pair_at)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take(128)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// MSSQL LOGIN7 obfuscates the password: each byte is nibble-swapped and XORed
/// with 0xA5. Reverse it (XOR first, then swap) so the normal secret policy
/// (hash by default) applies.
fn deobfuscate(raw: &[u8]) -> Vec<u8> {
    raw.iter()
        .map(|&b| {
            let x = b ^ 0xA5;
            (x << 4) | (x >> 4)
        })
        .take(256)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn mssql_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.mssql, 1433);
        assert!(cfg.services.mssql);
    }

    #[test]
    fn prelogin_header_length_matches_body() {
        let p = prelogin_response();
        let len = u16::from_be_bytes([p[2], p[3]]) as usize;
        assert_eq!(len, p.len());
        assert_eq!(p[0], 0x04);
    }

    #[test]
    fn deobfuscates_password() {
        // "sa" in UTF-16LE, obfuscated the way SQL Server does it.
        let clear: Vec<u8> = "sa".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let obf: Vec<u8> = clear
            .iter()
            .map(|&b| (((b << 4) | (b >> 4)) ^ 0xA5))
            .collect();
        assert_eq!(deobfuscate(&obf), clear);
    }
}
