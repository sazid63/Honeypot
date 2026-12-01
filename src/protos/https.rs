//! HTTPS honeypot (port 443). Does a minimal TLS handshake (ServerHello only),
//! parses ClientHello for SNI + JA3, then speaks plain HTTP inside the
//! (pretend) encrypted channel. No real crypto — just enough to fingerprint
//! the client and log what it sends.

use crate::http::{extract_creds, fake_page, login_page, phpmyadmin_page, respond_as, Request, wp_login_page};
use crate::net::{Sensor, Session};
use crate::payload::capture;
use crate::sigs::scan;
use crate::tls::{parse, server_hello_then_close, ClientHello};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "https", &sensor);
    let web = sensor.cfg.web.clone();
    let log = sensor.log.clone();
    let _limits = sensor.cfg.limits.clone();

    let mut ch: Option<ClientHello> = None;

    // First: read raw bytes until we can parse a ClientHello. A TLS record is
    // binary and may not contain any '\n', so read bytes — never `line()`.
    loop {
        if let Some((consumed, parsed)) = parse(&sess.buf) {
            ch = Some(parsed);
            sess.drain(consumed);
            break;
        }
        if !sess.buf.is_empty() && sess.buf[0] != 0x16 {
            break; // not TLS — treat the buffered bytes as plain HTTP below
        }
        if sess.buf.len() > 16384 {
            break; // too much garbage
        }
        match sess.fill().await {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }

    if let Some(ch) = &ch {
        log.ev("https", "tls_client_hello")
            .peer(sess.peer)
            .port(sess.port)
            .sid(&sess.sid)
            .extra(serde_json::json!({
                "version": format!("0x{:04x}", ch.version),
                "sni": ch.sni,
                "alpn": ch.alpn,
                "ciphers": ch.ciphers.iter().map(|c| format!("0x{:04x}", c)).collect::<Vec<_>>(),
                "extensions": ch.extensions.iter().map(|e| format!("0x{:04x}", e)).collect::<Vec<_>>(),
                "supported_versions": ch.supported_versions.iter().map(|v| format!("0x{:04x}", v)).collect::<Vec<_>>(),
                "key_share_groups": ch.key_share_groups.iter().map(|g| format!("0x{:04x}", g)).collect::<Vec<_>>(),
                "ja3": ch.ja3,
            }))
            .sev(if ch.sni.is_some() { 3 } else { 2 })
            .emit();
    }

    // Send minimal ServerHello so the client proceeds
    let hello = server_hello_then_close(&ch.as_ref().and_then(|c| c.sni.clone()));
    let _ = sess.write(&hello).await;

    // Now read "application data" which we'll treat as plain HTTP (the scanner
    // usually sends HTTP after the handshake anyway)
    let mut shell: Option<crate::shell::Shell> = None;
    let mut authenticated = false;

    loop {
        let raw = match sess.read_http_request().await {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => break,
        };
        if raw.is_empty() { continue; }
        // Some scanners send raw HTTP after handshake; try to parse it.
        if let Some((_, req)) = Request::parse(&raw) {
            let ev = log.ev("https", "req")
                .peer(sess.peer)
                .port(sess.port)
                .sid(&sess.sid)
                .method(&req.method)
                .path(&req.path)
                .host(req.host().unwrap_or("-"))
                .ua(req.ua().unwrap_or("-"))
                .bytes(raw.len() as u64);

                let body_str = String::from_utf8_lossy(&req.body);
                let (hits, sev) = scan(&format!("{} {} {}", req.method, req.path, body_str));
                let mut ev = ev.sev(sev);
                if !hits.is_empty() { ev = ev.sigs(&hits); }
                if let Some(payload) = (!req.body.is_empty()).then(|| capture(&req.body, &log.capture_cfg())) {
                    ev = ev.payload(&payload);
                }
                ev.emit();

                if let Some((user, pass)) = extract_creds(&req) {
                    log.ev("https", "creds")
                        .peer(sess.peer)
                        .port(sess.port)
                        .sid(&sess.sid)
                        .user(&user)
                        .pass(&pass)
                        .path(&req.path)
                        .sev(5)
                        .emit();
                }

                let (status, headers, body) = route(&req, &web, &mut shell, &mut authenticated);
                let mut resp = Vec::new();
                if respond_as(&mut resp, status, &headers, &body, &web.server_header).is_ok() {
                    let _ = sess.write(&resp).await;
                }
            }
        }
    let _ = sess.close().await;
    })
}

fn route(
    req: &Request,
    web: &crate::config::WebCfg,
    _shell: &mut Option<crate::shell::Shell>,
    authed: &mut bool,
) -> (u16, Vec<(&'static str, &'static str)>, Vec<u8>) {
    let p = req.path.as_str();
    let is_post = req.method == "POST";

    let fake_paths: [(&str, fn(&crate::config::WebCfg) -> String); 6] = [
        ("/login", login_page),
        ("/admin", login_page),
        ("/wp-login.php", wp_login_page),
        ("/wp-admin", wp_login_page),
        ("/phpmyadmin", phpmyadmin_page),
        ("/pma", phpmyadmin_page),
    ];

    for (path, gen) in fake_paths {
        if p == path || p.starts_with(&format!("{path}/")) || p.starts_with(&format!("{path}?")) {
            if is_post {
                if let Some((_user, _pass)) = extract_creds(req) {
                    // Credential already logged by the caller; only mark authed.
                    *authed = true;
                    let body = fake_page(web, "Dashboard", "<p>Welcome! System status: OK.</p>");
                    return (200, vec![("Content-Type", "text/html")], body.into_bytes());
                }
            }
            let body = gen(web);
            return (200, vec![("Content-Type", "text/html")], body.into_bytes());
        }
    }

    if p == "/favicon.ico" {
        return (204, vec![], vec![]);
    }
    if p == "/" || p == "/index.html" {
        let body = fake_page(web, "Welcome", "<p>Site under maintenance. <a href='/login'>Admin login</a></p>");
        return (200, vec![("Content-Type", "text/html")], body.into_bytes());
    }

    (404, vec![("Content-Type", "text/html")], fake_page(web, "Not Found", "<p>The page you requested was not found.</p>").into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::parse;

    #[test]
    fn parses_client_hello_and_extracts_ja3() {
        // Minimal valid ClientHello
        let mut buf = Vec::new();
        buf.push(0x16); buf.extend_from_slice(&[0x03, 0x03]);
        buf.extend_from_slice(&[0x00, 0x00]); // record length placeholder
        let hs = buf.len();
        buf.push(0x01);
        buf.extend_from_slice(&[0x00, 0x00, 0x40]);
        buf.extend_from_slice(&[0x03, 0x03]);
        buf.extend_from_slice(&[0; 32]);
        buf.push(0x00);
        buf.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        buf.push(0x01); buf.push(0x00);
        buf.extend_from_slice(&[0x00, 0x00]);
        let hs_len = buf.len() - hs - 4;
        buf[hs + 1] = (hs_len >> 16) as u8;
        buf[hs + 2] = (hs_len >> 8) as u8;
        buf[hs + 3] = hs_len as u8;
        let rec_len = buf.len() - 5;
        buf[3] = (rec_len >> 8) as u8;
        buf[4] = rec_len as u8;

        let (_, ch) = parse(&buf).unwrap();
        assert!(ch.ja3.is_some());
        assert_eq!(ch.ja3.unwrap().len(), 32);
    }
}