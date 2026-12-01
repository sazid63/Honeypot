//! HTTP honeypot (port 80). Serves convincing fake pages, extracts credentials,
//! records payloads, tags with signatures. Never executes anything.

use crate::http::{extract_creds, fake_page, login_page, phpmyadmin_page, respond_as, Request, wp_login_page};
use crate::net::{Sensor, Session};
use crate::payload::capture;
use crate::sigs::scan;
use crate::shell::Shell;
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
        let mut sess = Session::new(sock, peer, "http", &sensor);
        let web = sensor.cfg.web.clone();
        let log = sensor.log.clone();
        let _limits = sensor.cfg.limits.clone();

        let mut shell: Option<Shell> = None;
        let mut authenticated = false;

        loop {
            let raw = match sess.read_http_request().await {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(_) => break,
            };
            if raw.is_empty() { continue; }
            if let Some((_, req)) = Request::parse(&raw) {
                // Log the request
                let ev = log.ev("http", "req")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .method(&req.method)
                    .path(&req.path)
                    .host(req.host().unwrap_or("-"))
                    .ua(req.ua().unwrap_or("-"))
                    .bytes(raw.len() as u64);

                // Scan for attacks
                let body_str = String::from_utf8_lossy(&req.body);
                let (hits, sev) = scan(&format!("{} {} {}", req.method, req.path, body_str));
                let mut ev = ev.sev(sev);
                if !hits.is_empty() { ev = ev.sigs(&hits); }
                if let Some(payload) = (!req.body.is_empty()).then(|| capture(&req.body, &log.capture_cfg())) {
                    ev = ev.payload(&payload);
                }
                ev.emit();

                // Extract creds from POSTs
                if let Some((user, pass)) = extract_creds(&req) {
                    log.ev("http", "creds")
                        .peer(sess.peer)
                        .port(sess.port)
                        .sid(&sess.sid)
                        .user(&user)
                        .pass(&pass)
                        .path(&req.path)
                        .sev(5)
                        .emit();
                }

                // Route to fake pages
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

/// Simple fake router that mimics a few CMS admin panels and generic login pages.
fn route(
    req: &Request,
    web: &crate::config::WebCfg,
    _shell: &mut Option<Shell>,
    authed: &mut bool,
) -> (u16, Vec<(&'static str, &'static str)>, Vec<u8>) {
    let p = req.path.as_str();
    let is_post = req.method == "POST";

    // Common admin/login paths
    let fake_paths: [(&str, fn(&crate::config::WebCfg) -> String); 9] = [
        ("/login", login_page),
        ("/admin", login_page),
        ("/administrator", login_page),
        ("/wp-login.php", wp_login_page),
        ("/wp-admin", wp_login_page),
        ("/phpmyadmin", phpmyadmin_page),
        ("/pma", phpmyadmin_page),
        ("/phpMyAdmin", phpmyadmin_page),
        ("/adminer.php", phpmyadmin_page),
    ];

    for (path, gen) in fake_paths {
        if p == path || p.starts_with(&format!("{path}/")) || p.starts_with(&format!("{path}?")) {
            if is_post {
                if let Some((_user, _pass)) = extract_creds(req) {
                    // Credential already logged by the caller; just mark the session
                    // as authenticated and show the fake dashboard (avoids double-count).
                    *authed = true;
                    let body = fake_page(web, "Dashboard", "<p>Welcome! System status: OK.</p><p><a href='/'>Home</a></p>");
                    return (200, vec![("Content-Type", "text/html")], body.into_bytes());
                }
            }
            let body = gen(web);
            return (200, vec![("Content-Type", "text/html")], body.into_bytes());
        }
    }

    // Favicon
    if p == "/favicon.ico" {
        return (204, vec![], vec![]);
    }

    // Generic site root
    if p == "/" || p == "/index.html" || p == "/index.php" {
        let body = fake_page(web, "Welcome", "<p>Site under maintenance. <a href='/login'>Admin login</a></p>");
        return (200, vec![("Content-Type", "text/html")], body.into_bytes());
    }

    // Anything else: 404 but with server header (looks like a real site)
    (404, vec![("Content-Type", "text/html")], fake_page(web, "Not Found", "<p>The page you requested was not found.</p>").into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn route_returns_pages_for_known_paths() {
        let cfg = Config::default();
        let (status, _, body) = route(
            &crate::http::Request { method: "GET".into(), path: "/wp-login.php".into(), ..Default::default() },
            &cfg.web, &mut None, &mut false,
        );
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("WordPress"));
    }
}