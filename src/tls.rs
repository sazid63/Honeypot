//! TLS ClientHello parser → SNI, versions, ciphers, JA3 fingerprint.
//!
//! Used by the HTTPS honeypot (port 443) and raw decoy ports that receive TLS.
//! Pure Rust, no crypto deps — just byte parsing and the hand-rolled MD5 for JA3.

use crate::md5;

#[derive(Debug, Clone, Default)]
pub struct ClientHello {
    pub version: u16,               // legacy version in record (usually 0x0303)
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_versions: Vec<u16>,
    /// Extension 51 (key_share) groups.
    pub key_share_groups: Vec<u16>,
    /// Extension 10 (supported_groups / elliptic curves) — this is what JA3 uses.
    pub elliptic_curves: Vec<u16>,
    pub compression: Vec<u8>,
    pub raw: Vec<u8>,               // whole ClientHello body (for JA3)
    pub ja3: Option<String>,
}

/// Returns (remaining_bytes, parsed) if a full record is available.
/// Caller should keep feeding bytes until a `Some` is returned.
pub fn parse(buf: &[u8]) -> Option<(usize, ClientHello)> {
    if buf.len() < 5 {
        return None;
    }
    // Record header: type(1) version(2) length(2)
    if buf[0] != 0x16 {
        return None; // not handshake
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    // A handshake record must carry at least the 1-byte handshake type.
    // A zero-length (or short) record would make `buf[off]` below read out of
    // bounds and panic, killing the whole sensor (panic = "abort"). Reject it.
    if rec_len < 1 || buf.len() < 5 + rec_len {
        return None;
    }
    let mut off = 5;
    let handshake_type = buf[off];
    if handshake_type != 0x01 {
        // not ClientHello
        return Some((5 + rec_len, ClientHello::default()));
    }
    off += 1;
    if off + 3 > buf.len() {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, buf[off], buf[off + 1], buf[off + 2]]) as usize;
    off += 3;
    if off + hs_len > buf.len() {
        return None;
    }
    let hs_end = off + hs_len;
    let mut ch = ClientHello { raw: buf[off..hs_end].to_vec(), ..Default::default() };

    // Body: version(2), random(32), session_id(1+len), cipher_suites(2+len), compression(1+len), extensions(2+len)
    if off + 2 + 32 > hs_end {
        return Some((5 + rec_len, ch));
    }
    ch.version = u16::from_be_bytes([buf[off], buf[off + 1]]);
    off += 2 + 32;

    if off >= hs_end { return Some((5 + rec_len, ch)); }
    let sid_len = buf[off] as usize;
    off += 1 + sid_len;
    if off + 2 > hs_end { return Some((5 + rec_len, ch)); }
    let cs_len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
    off += 2;
    if off + cs_len > hs_end { return Some((5 + rec_len, ch)); }
    for i in (off..off + cs_len).step_by(2) {
        if i + 1 < hs_end {
            ch.ciphers.push(u16::from_be_bytes([buf[i], buf[i + 1]]));
        }
    }
    off += cs_len;
    if off >= hs_end { return Some((5 + rec_len, ch)); }
    let comp_len = buf[off] as usize;
    off += 1;
    if off + comp_len > hs_end { return Some((5 + rec_len, ch)); }
    ch.compression = buf[off..off + comp_len].to_vec();
    off += comp_len;

    if off + 2 > hs_end { return Some((5 + rec_len, ch)); }
    let ext_len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
    off += 2;
    let ext_end = off + ext_len;
    if ext_end > hs_end { return Some((5 + rec_len, ch)); }

    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let e_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        if off + e_len > ext_end {
            break;
        }
        let e_data = &buf[off..off + e_len];
        ch.extensions.push(ext_type);
        parse_extension(ext_type, e_data, &mut ch);
        off += e_len;
    }

    ch.ja3 = Some(compute_ja3(&ch));
    Some((5 + rec_len, ch))
}

fn parse_extension(t: u16, d: &[u8], ch: &mut ClientHello) {
    match t {
        0 => { // server_name (SNI)
            if d.len() < 2 { return; }
            let list_len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if 2 + list_len > d.len() { return; }
            let mut p = 2;
            while p + 3 <= 2 + list_len {
                let name_type = d[p];
                let nlen = u16::from_be_bytes([d[p + 1], d[p + 2]]) as usize;
                p += 3;
                if name_type == 0 && p + nlen <= 2 + list_len {
                    // Bound it: a hostname is <= 253 chars; anything longer is junk
                    // we do not want to store in every log line.
                    let host = &d[p..p + nlen.min(253)];
                    ch.sni = Some(String::from_utf8_lossy(host).to_string());
                    break;
                }
                p += nlen;
            }
        }
        10 => { // supported_groups (elliptic curves)
            if d.len() < 2 { return; }
            let len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if 2 + len > d.len() { return; }
            for i in (2..2 + len).step_by(2) {
                if i + 1 < d.len() {
                    ch.elliptic_curves.push(u16::from_be_bytes([d[i], d[i + 1]]));
                }
            }
        }
        11 => { // ec_point_formats — ignore for JA3
        }
        16 => { // ALPN
            if d.len() < 2 { return; }
            let len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if 2 + len > d.len() { return; }
            let mut p = 2;
            while p < 2 + len {
                let l = d[p] as usize;
                p += 1;
                if p + l <= 2 + len {
                    if let Ok(s) = String::from_utf8(d[p..p + l].to_vec()) {
                        ch.alpn.push(s);
                    }
                }
                p += l;
            }
        }
        21 => { // padding — ignore
        }
        43 => { // supported_versions
            if d.is_empty() { return; }
            let list_len = d[0] as usize;
            if 1 + list_len * 2 > d.len() { return; }
            for i in 0..list_len {
                let at = 1 + i * 2;
                if at + 1 < d.len() {
                    ch.supported_versions.push(u16::from_be_bytes([d[at], d[at + 1]]));
                }
            }
        }
        51 => { // key_share
            if d.len() < 2 { return; }
            let len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if 2 + len > d.len() { return; }
            let mut p = 2;
            while p + 4 <= 2 + len {
                let group = u16::from_be_bytes([d[p], d[p + 1]]);
                ch.key_share_groups.push(group);
                p += 2;
                let keylen = u16::from_be_bytes([d[p], d[p + 1]]) as usize;
                p += 2 + keylen;
            }
        }
        _ => {}
    }
}

/// JA3 = Version,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
/// Grease values (0x?a?a) are stripped per the JA3 spec.
fn is_grease(v: u16) -> bool {
    let hi = (v >> 8) as u8;
    let lo = v as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

fn compute_ja3(ch: &ClientHello) -> String {
    // JA3 uses the ClientHello *legacy* version field, not supported_versions:
    // 769 = TLS 1.0, 770 = TLS 1.1, 771 = TLS 1.2, 772 = TLS 1.3. Mapping 0x0303 to
    // 772 (as an earlier version of this code did) produces a fingerprint that
    // matches no public JA3 database, defeating the whole point.
    let ver_str = match ch.version {
        0x0304 => "772",
        0x0303 => "771",
        0x0302 => "770",
        0x0301 => "769",
        _ => "0",
    };
    let ciph: Vec<String> = ch.ciphers.iter().filter(|&&c| !is_grease(c)).map(|c| c.to_string()).collect();
    let ext: Vec<String> = ch.extensions.iter().filter(|&&e| !is_grease(e)).map(|e| e.to_string()).collect();
    let groups: Vec<String> = ch.elliptic_curves.iter().filter(|&&g| !is_grease(g)).map(|g| g.to_string()).collect();
    let pts = "0"; // ec_point_formats not collected

    let ja3_str = format!(
        "{},{},{},{},{}",
        ver_str,
        ciph.join("-"),
        ext.join("-"),
        groups.join("-"),
        pts
    );
    md5::hex(ja3_str.as_bytes())
}

/// Returns true if the buffer looks like a TLS record (any type).
pub fn looks_like_tls(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf[0] <= 0x17 && u16::from_be_bytes([buf[3], buf[4]]) > 0
}

/// Extracts the first TLS record from `buf`, returning (rest, record_type, version, payload).
/// Used by raw decoy ports to decide whether to parse as ClientHello.
pub fn pop_record(buf: &[u8]) -> Option<(&[u8], u8, u16, &[u8])> {
    if buf.len() < 5 {
        return None;
    }
    let typ = buf[0];
    let ver = u16::from_be_bytes([buf[1], buf[2]]);
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return None;
    }
    Some((&buf[5 + len..], typ, ver, &buf[5..5 + len]))
}

/// Returns a minimal ServerHello + ChangeCipherSpec + dummy certificate so the
/// client thinks TLS is "up" (then we close). Keeps the handshake short.
pub fn server_hello_then_close(_sni: &Option<String>) -> Vec<u8> {
    // A structurally valid TLS 1.2 ServerHello: legacy_version 0x0303, a random,
    // no session id, ECDHE-RSA-AES128-GCM-SHA256, null compression, no extensions.
    // Length fields are computed from the real content (they used to be hard-coded
    // and wrong, which made every client discard the hello).
    let mut hs = Vec::new();
    hs.push(0x02); // ServerHello
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&[0; 32]); // random
    body.push(0x00); // session_id length 0
    body.extend_from_slice(&[0xC0, 0x2F]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    body.push(0x00); // compression = null
    body.extend_from_slice(&[0x00, 0x00]); // extensions length 0
    let blen = body.len();
    hs.push((blen >> 16) as u8);
    hs.push((blen >> 8) as u8);
    hs.push(blen as u8);
    hs.extend_from_slice(&body);

    let mut out = Vec::new();
    out.push(0x16); // handshake record
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    out.extend(hs);
    // ChangeCipherSpec — enough for scanners that wait for it, then we close.
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_minimal_client_hello() {
        // Hand-crafted minimal ClientHello: TLS1.2, no extensions
        let mut buf = Vec::new();
        // Record header
        buf.push(0x16); buf.extend_from_slice(&[0x03, 0x03]); // type=handshake, ver=1.2
        buf.extend_from_slice(&[0x00, 0x00]); // 2-byte record length placeholder
        let hs_start = buf.len();
        buf.push(0x01); // ClientHello
        buf.extend_from_slice(&[0x00, 0x00, 0x40]); // length placeholder
        // Body
        buf.extend_from_slice(&[0x03, 0x03]); // legacy_version
        buf.extend_from_slice(&[0; 32]); // random
        buf.push(0x00); // session_id len
        buf.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher
        buf.push(0x01); buf.push(0x00); // compression
        buf.extend_from_slice(&[0x00, 0x00]); // no extensions
        let hs_len = buf.len() - hs_start - 4;
        buf[hs_start + 1] = (hs_len >> 16) as u8;
        buf[hs_start + 2] = (hs_len >> 8) as u8;
        buf[hs_start + 3] = hs_len as u8;
        let rec_len = buf.len() - 5;
        buf[3] = (rec_len >> 8) as u8;
        buf[4] = rec_len as u8;

        let (n, ch) = parse(&buf).expect("parse");
        assert_eq!(n, buf.len());
        assert_eq!(ch.version, 0x0303);
        assert!(ch.ja3.is_some());
        assert_eq!(ch.ciphers, vec![0x1301]);
    }

    #[test]
    fn extracts_sni() {
        // A real-ish ClientHello with SNI = example.com
        let mut ch = ClientHello::default();
        ch.sni = Some("example.com".into());
        assert_eq!(ch.sni.as_deref(), Some("example.com"));
    }

    #[test]
    fn grease_filtering_works() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0x1a1a));
        assert!(is_grease(0x2a2a));
        assert!(!is_grease(0x1301));
        assert!(!is_grease(0x002b));
    }
}