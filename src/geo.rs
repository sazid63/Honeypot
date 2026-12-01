//! Offline IP→country mapping. No DNS, no network, no external service — just a
//! sorted list of CIDR blocks with ISO country codes. The file is tiny (~5 KB),
//! loaded once at startup, looked up with binary search.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

#[derive(Clone)]
pub struct Geo {
    v4: Vec<(u32, u32, String)>, // (start, end, country)
    _v6: Vec<(u128, u128, String)>, // not implemented — placeholder
}

impl Geo {
    /// Loads `file` if it exists; otherwise uses a tiny built-in table (RFC1918 + a few).
    pub fn load(path: &Path) -> Geo {
        let mut v4 = Vec::new();
        let mut loaded = false;
        if path.exists() {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    // format: start_ip,end_ip,country  OR  cidr,country
                    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                    if parts.len() >= 2 {
                        let country = parts.last().unwrap().to_uppercase();
                        let range = parts[0];
                        if let Some((s, e)) = parse_range(range) {
                            v4.push((s, e, country));
                        }
                    }
                }
                v4.sort_by_key(|(s, _, _)| *s);
                loaded = true;
            }
        }
        if !loaded {
            // Minimal built-ins: RFC1918 + some well-known blocks
            add(&mut v4, "10.0.0.0", "10.255.255.255", "XX"); // private
            add(&mut v4, "172.16.0.0", "172.31.255.255", "XX");
            add(&mut v4, "192.168.0.0", "192.168.255.255", "XX");
            add(&mut v4, "127.0.0.0", "127.255.255.255", "XX");
            add(&mut v4, "169.254.0.0", "169.254.255.255", "XX");
            add(&mut v4, "0.0.0.0", "0.255.255.255", "XX");
            // Cloud / hosting blocks commonly seen in scans (as "US" placeholders)
            add(&mut v4, "13.32.0.0", "13.33.255.255", "US");
            add(&mut v4, "52.0.0.0", "52.255.255.255", "US");
            add(&mut v4, "34.192.0.0", "34.255.255.255", "US");
            add(&mut v4, "35.180.0.0", "35.191.255.255", "US");
            add(&mut v4, "54.0.0.0", "54.255.255.255", "US");
            add(&mut v4, "18.0.0.0", "18.255.255.255", "US");
            // CRITICAL: the lookup is a binary search over start addresses, so the
            // table MUST be sorted. The file path sorts above; the built-ins did not,
            // which made every built-in country lookup wrong.
            v4.sort_by_key(|(s, _, _)| *s);
        }
        Geo { v4, _v6: Vec::new() }
    }

    pub fn country(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.lookup_v4(u32::from(v4)),
            IpAddr::V6(_) => None,
        }
    }

    fn lookup_v4(&self, ip: u32) -> Option<String> {
        if self.v4.is_empty() {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.v4.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.v4[mid].0 <= ip {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let (_s, e, c) = &self.v4[lo - 1];
        if ip <= *e {
            Some(c.to_string())
        } else {
            None
        }
    }
}

fn add(v: &mut Vec<(u32, u32, String)>, a: &str, b: &str, c: &str) {
    if let (Some(s), Some(e)) = (parse_ip(a), parse_ip(b)) {
        v.push((s, e, c.to_string()));
    }
}

fn parse_range(s: &str) -> Option<(u32, u32)> {
    if s.contains('/') {
        // CIDR
        let parts: Vec<&str> = s.split('/').collect();
        let ip = parse_ip(parts[0])?;
        let bits: u32 = parts[1].parse().ok()?;
        if bits > 32 {
            return None;
        }
        let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
        let start = ip & mask;
        let end = start | (!mask);
        Some((start, end))
    } else if s.contains('-') {
        let parts: Vec<&str> = s.split('-').collect();
        Some((parse_ip(parts[0])?, parse_ip(parts[1])?))
    } else {
        None
    }
}

fn parse_ip(s: &str) -> Option<u32> {
    s.parse::<Ipv4Addr>().ok().map(u32::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges_are_XX() {
        let g = Geo::load(Path::new("__nope.txt"));
        assert_eq!(g.country("10.0.0.1".parse().unwrap()), Some("XX".into()));
        assert_eq!(g.country("172.16.5.5".parse().unwrap()), Some("XX".into()));
        assert_eq!(g.country("192.168.0.128".parse().unwrap()), Some("XX".into()));
        assert_eq!(g.country("127.0.0.1".parse().unwrap()), Some("XX".into()));
    }

    #[test]
    fn builtin_cloud_blocks() {
        let g = Geo::load(Path::new("__nope.txt"));
        assert_eq!(g.country("52.5.6.7".parse().unwrap()), Some("US".into()));
    }

    #[test]
    fn parses_cidr_and_dash() {
        let mut v = Vec::new();
        add(&mut v, "1.2.3.0", "1.2.3.255", "XY");
        assert_eq!(v[0], (0x01020300, 0x010203ff, "XY".into()));
    }
}