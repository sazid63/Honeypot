//! Shared HTTP/1.1 request parsing + response writing (used by HTTP honeypot,
//! HTTPS honeypot, and the dashboard).

use std::collections::HashMap;
use crate::event::Log;

#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub complete: bool,
}

impl Request {
    pub fn parse(buf: &[u8]) -> Option<(usize, Request)> {
        // Locate the end of the header block in the RAW bytes so the body offset
        // is exact for both CRLF and bare-LF requests (the old code recomputed
        // lengths from `lines()` and drifted by one byte per CRLF).
        let term = find_headers_end(buf);
        let (body_start, complete) = match term {
            Some(b) => (b, true),
            None => (buf.len(), false),
        };
        let head = std::str::from_utf8(&buf[..body_start]).ok()?;
        let mut lines = head.lines();
        let first = lines.next()?;
        let parts: Vec<&str> = first.split_whitespace().collect();
        if parts.len() != 3 {
            return None;
        }
        let mut req = Request {
            method: parts[0].to_string(),
            path: parts[1].to_string(),
            version: parts[2].to_string(),
            ..Default::default()
        };
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                req.headers.insert(k.trim().to_lowercase(), v.trim().to_string());
            }
        }
        if body_start < buf.len() {
            req.body = buf[body_start..].to_vec();
        }
        req.complete = complete;
        Some((buf.len(), req))
    }

    pub fn ua(&self) -> Option<&str> {
        self.headers.get("user-agent").map(|s| s.as_str())
    }
    pub fn host(&self) -> Option<&str> {
        self.headers.get("host").map(|s| s.as_str())
    }
    pub fn content_type(&self) -> Option<&str> {
        self.headers.get("content-type").map(|s| s.as_str())
    }
    pub fn auth(&self) -> Option<&str> {
        self.headers.get("authorization").map(|s| s.as_str())
    }
    pub fn cookie(&self) -> Option<&str> {
        self.headers.get("cookie").map(|s| s.as_str())
    }
}

/// Returns the index just past the header-terminating blank line, if present.
fn find_headers_end(buf: &[u8]) -> Option<usize> {
    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(i + 4);
    }
    if let Some(i) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some(i + 2);
    }
    None
}

/// Minimal HTTP/1.1 response writer (default server banner).
pub fn respond<W: std::io::Write>(w: &mut W, status: u16, headers: &[(&str, &str)], body: &[u8]) -> std::io::Result<()> {
    respond_as(w, status, headers, body, &crate::config::WebCfg::default().server_header)
}

/// Same, but with the configured `Server:` banner so the honeypot's identity
/// actually follows `[web] server_header` instead of always the default.
pub fn respond_as<W: std::io::Write>(w: &mut W, status: u16, headers: &[(&str, &str)], body: &[u8], server: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK", 301 => "Moved Permanently", 302 => "Found",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden",
        404 => "Not Found", 500 => "Internal Server Error", 503 => "Service Unavailable",
        _ => "Unknown",
    };
    write!(w, "HTTP/1.1 {status} {reason}\r\n")?;
    write!(w, "Server: {server}\r\n")?;
    write!(w, "Content-Length: {}\r\n", body.len())?;
    write!(w, "Connection: close\r\n")?;
    for (k, v) in headers {
        write!(w, "{k}: {v}\r\n")?;
    }
    write!(w, "\r\n")?;
    w.write_all(body)?;
    w.flush()
}

/// Builds a canned HTML page for the web honeypot (looks like a real site).
pub fn fake_page(cfg: &crate::config::WebCfg, title: &str, body: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>{0}</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:720px;line-height:1.6;color:#222}}a{{color:#0066cc}}code{{background:#f4f4f4;padding:.1em .3em;border-radius:3px}}.card{{border:1px solid #ddd;border-radius:8px;padding:1.5rem;margin:1rem 0}}.btn{{display:inline-block;padding:.5rem 1rem;background:#0066cc;color:#fff;border-radius:4px;text-decoration:none}}.footer{{margin-top:3rem;font-size:.85rem;color:#666}}</style></head><body><h1>{0}</h1><div class="card">{1}</div><div class="footer">Powered by {2} • {3}</div></body></html>"#,
        title, body, cfg.powered_by, cfg.site_title
    )
}

pub fn login_page(cfg: &crate::config::WebCfg) -> String {
    fake_page(cfg, "Sign In", r#"<form method="POST" action="/login"><div style="margin:1rem 0"><label>Username</label><input name="username" style="width:100%;padding:.5rem;border:1px solid #ccc;border-radius:4px"></div><div style="margin:1rem 0"><label>Password</label><input type="password" name="password" style="width:100%;padding:.5rem;border:1px solid #ccc;border-radius:4px"></div><button class="btn" type="submit">Sign In</button></form>"#)
}

pub fn wp_login_page(cfg: &crate::config::WebCfg) -> String {
    fake_page(cfg, "WordPress › Log In", r#"<form name="loginform" id="loginform" action="/wp-login.php" method="post"><p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login" class="input" value="" size="20" autocomplete="username"></p><p><label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass" class="input" value="" size="20" autocomplete="current-password"></p><p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="Log In"></p></form>"#)
}

pub fn phpmyadmin_page(cfg: &crate::config::WebCfg) -> String {
    fake_page(cfg, "phpMyAdmin", r#"<form method="post" action="/index.php"><input type="hidden" name="target" value="index.php"><input type="hidden" name="token" value="abc123"><table><tr><td><label>Username:</label></td><td><input type="text" name="pma_username" value="" autocomplete="username"></td></tr><tr><td><label>Password:</label></td><td><input type="password" name="pma_password" autocomplete="current-password"></td></tr><tr><td colspan="2"><input type="submit" value="Go"></td></tr></table></form>"#)
}

/// Extracts credentials from common login POST bodies.
pub fn extract_creds(req: &Request) -> Option<(String, String)> {
    if req.method != "POST" || req.body.is_empty() {
        return None;
    }
    let s = String::from_utf8_lossy(&req.body);
    let mut user = String::new();
    let mut pass = String::new();
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let k = urlencoding::decode(k).ok()?.to_owned();
            let v = urlencoding::decode(v).ok()?.to_owned();
            match k.as_str() {
                "username" | "user" | "login" | "log" | "email" | "uid" | "user_login" | "pma_username" => user = v,
                "password" | "pass" | "pwd" | "user_pass" | "pma_password" => pass = v,
                _ => {}
            }
        }
    }
    if !user.is_empty() || !pass.is_empty() {
        Some((user, pass))
    } else {
        None
    }
}

/// Hook for the dashboard — returns (status, headers, body) for a request path.
pub fn handle_dashboard(req: &Request, log: &Log) -> (u16, Vec<(&'static str, &'static str)>, Vec<u8>) {
    // Ignore any query string (e.g. `?token=...`) when routing.
    let path = req.path.split('?').next().unwrap_or("");
    match path {
        "/favicon.ico" => (204, vec![], vec![]),
        "/api/snapshot" => {
            let snap = log.snapshot(20, 50);
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            (200, vec![("Content-Type", "application/json")], body)
        }
        "/api/events" => {
            let recent = log.recent(100);
            let body = serde_json::to_vec(&recent).unwrap_or_default();
            (200, vec![("Content-Type", "application/json")], body)
        }
        "/api/export.csv" => {
            let recent = log.recent(5000);
            let mut csv = String::from("ts,svc,kind,src_ip,summary,user,pass,method,path,ua,sev\n");
            for e in recent {
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{}\n",
                    csv_esc(&e.ts), csv_esc(&e.svc), csv_esc(&e.kind), csv_esc(&e.src_ip),
                    csv_esc(&e.summary), csv_esc(e.user.as_deref().unwrap_or("")),
                    csv_esc(e.pass.as_deref().unwrap_or("")), csv_esc(e.method.as_deref().unwrap_or("")),
                    csv_esc(e.path.as_deref().unwrap_or("")), csv_esc(e.ua.as_deref().unwrap_or("")), e.sev
                ));
            }
            (200, vec![("Content-Type", "text/csv")], csv.into_bytes())
        }
        "/" | "/index.html" | "/dashboard" => {
            let html = include_str!("../assets/dashboard.html");
            (200, vec![("Content-Type", "text/html; charset=utf-8")], html.as_bytes().to_vec())
        }
        _ => (404, vec![], b"Not found".to_vec()),
    }
}

/// Extracts a dashboard token from a request: `?token=` query, `X-Auth-Token`
/// header, or `Authorization: Bearer <t>`. Returns `None` if absent.
pub fn request_token(req: &Request) -> Option<String> {
    if let Some((_, q)) = req.path.split_once('?') {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "token" && !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    if let Some(t) = req.headers.get("x-auth-token") {
        if !t.is_empty() {
            return Some(t.clone());
        }
    }
    if let Some(a) = req.headers.get("authorization") {
        let a = a.trim();
        if let Some(t) = a.strip_prefix("Bearer ").or_else(|| a.strip_prefix("bearer ")) {
            let t = t.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Compares two tokens without leaking length/prefix via early exit.
pub fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn csv_esc(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

mod urlencoding {
    pub fn decode(s: &str) -> Result<String, std::string::FromUtf8Error> {
        let mut out = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => { out.push(' '); i += 1; }
                b'%' if i + 2 < bytes.len() => {
                    let hi = bytes[i + 1];
                    let lo = bytes[i + 2];
                    if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
                        let hi = hex_val(hi);
                        let lo = hex_val(lo);
                        out.push((hi << 4 | lo) as char);
                        i += 3;
                    } else {
                        out.push('%'); i += 1;
                    }
                }
                c => { out.push(c as char); i += 1; }
            }
        }
        Ok(out)
    }
    fn hex_val(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Log;
    use crate::config::Config;
    use std::io::Cursor;

    #[test]
    fn parses_get_request() {
        let b = b"GET /admin HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
        let (_, req) = Request::parse(b).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/admin");
        assert_eq!(req.host(), Some("example.com"));
        assert_eq!(req.ua(), Some("test"));
    }

    #[test]
    fn extracts_form_creds() {
        let mut req = Request { method: "POST".into(), path: "/login".into(), version: "HTTP/1.1".into(), body: b"username=admin&password=secret".to_vec(), ..Default::default() };
        assert_eq!(extract_creds(&req), Some(("admin".into(), "secret".into())));
    }

    #[test]
    fn writes_valid_http_response() {
        let mut buf = Cursor::new(Vec::new());
        respond(&mut buf, 200, &[("X-Test", "1")], b"hello").unwrap();
        let s = String::from_utf8(buf.into_inner()).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains("Content-Length: 5"));
        assert!(s.contains("X-Test: 1"));
        assert!(s.ends_with("hello"));
    }
}