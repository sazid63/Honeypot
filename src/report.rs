//! Text/JSON/CSV report generator for the CLI.

use crate::event::Log;

pub async fn report(log: &Log, last: &str, format: &str, min_sev: Option<u8>) -> Result<(), Box<dyn std::error::Error>> {
    let recent = log.recent(5000);
    let since = parse_window(last)?;

    let filtered: Vec<_> = recent.into_iter()
        .filter(|e| e.ts >= since || since.is_empty())
        .filter(|e| min_sev.map_or(true, |m| e.sev >= m))
        .collect();

    match format {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&filtered)?);
        }
        "csv" => {
            println!("ts,svc,kind,src_ip,summary,user,pass,method,path,ua,sev");
            for e in &filtered {
                println!("{},{},{},{},{},{},{},{},{},{},{}",
                    csv_esc(&e.ts), csv_esc(&e.svc), csv_esc(&e.kind), csv_esc(&e.src_ip),
                    csv_esc(&e.summary), csv_esc(e.user.as_deref().unwrap_or("")),
                    csv_esc(e.pass.as_deref().unwrap_or("")), csv_esc(e.method.as_deref().unwrap_or("")),
                    csv_esc(e.path.as_deref().unwrap_or("")), csv_esc(e.ua.as_deref().unwrap_or("")), e.sev);
            }
        }
        _ => {
            print_text(&filtered, log);
        }
    }
    Ok(())
}

fn parse_window(s: &str) -> Result<String, Box<dyn std::error::Error>> {
    let s = s.trim().to_lowercase();
    let (num, unit) = if s.ends_with('h') || s.ends_with('d') {
        (&s[..s.len()-1], &s[s.len()-1..])
    } else {
        return Ok(String::new());
    };
    let n: i64 = num.parse()?;
    let secs = match unit {
        "h" => n * 3600,
        "d" => n * 86400,
        _ => return Ok(String::new()),
    };
    let cutoff = chrono::Local::now().timestamp() - secs;
    Ok(chrono::TimeZone::timestamp_opt(&chrono::Local, cutoff, 0).single()
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, false))
        .unwrap_or_default())
}

fn print_text(events: &[crate::event::Event], log: &Log) {
    let snap = log.snapshot(20, 50);
    let sensor = snap.get("sensor").and_then(|v| v.as_object());
    let totals = snap.get("totals").and_then(|v| v.as_object());

    println!("=== sentinel-hp report ===");
    if let Some(s) = sensor {
        println!("Sensor: {}  •  Started: {}", s.get("name").and_then(|v| v.as_str()).unwrap_or("-"), s.get("started").and_then(|v| v.as_i64()).map(|t| chrono::TimeZone::timestamp_opt(&chrono::Local, t, 0).single().map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_else(|| "?".into())).unwrap_or_else(|| "?".into()));
    }
    if let Some(t) = totals {
        println!("Events: {}  Connections: {}  Cred attempts: {}  Attacks: {}  Throttled: {}  Unique IPs: {}  Bytes in: {}",
            t.get("events").and_then(|v| v.as_u64()).unwrap_or(0),
            t.get("conns").and_then(|v| v.as_u64()).unwrap_or(0),
            t.get("credential_attempts").and_then(|v| v.as_u64()).unwrap_or(0),
            t.get("attacks").and_then(|v| v.as_u64()).unwrap_or(0),
            t.get("throttled").and_then(|v| v.as_u64()).unwrap_or(0),
            t.get("unique_ips").and_then(|v| v.as_u64()).unwrap_or(0),
            human_bytes(t.get("bytes_in").and_then(|v| v.as_u64()).unwrap_or(0)));
    }
    println!();

    // Top attackers
    if let Some(ips) = snap.get("top_ips").and_then(|v| v.as_array()) {
        println!("Top attackers:");
        for (i, ip) in ips.iter().take(15).enumerate() {
            let ip_s = ip.get("ip").and_then(|v| v.as_str()).unwrap_or("-");
            let cty = ip.get("country").and_then(|v| v.as_str()).unwrap_or("-");
            let hits = ip.get("hits").and_then(|v| v.as_u64()).unwrap_or(0);
            let sev = ip.get("sev").and_then(|v| v.as_u64()).unwrap_or(0);
            let svcs = ip.get("svcs").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            let sigs = ip.get("sigs").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).take(5).collect::<Vec<_>>().join(", ")).unwrap_or_default();
            println!("  {}. {} ({})  hits={}  sev={}  svcs=[{}]  sigs=[{}]",
                i + 1, ip_s, cty, hits, sev, svcs, sigs);
        }
        println!();
    }

    // By service
    if let Some(svc) = snap.get("by_service").and_then(|v| v.as_array()) {
        println!("By service:");
        for s in svc.iter().take(15) {
            let k = s.get("k").and_then(|v| v.as_str()).unwrap_or("-");
            let n = s.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
            println!("  {:12}  {}", k, n);
        }
        println!();
    }

    // By signature
    if let Some(sig) = snap.get("by_signature").and_then(|v| v.as_array()) {
        println!("Top signatures:");
        for s in sig.iter().take(15) {
            let k = s.get("k").and_then(|v| v.as_str()).unwrap_or("-");
            let n = s.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
            println!("  {:20}  {}", k, n);
        }
        println!();
    }

    // Recent events
    println!("Recent events (newest first):");
    for e in events.iter().take(30) {
        let u = e.user.as_deref().unwrap_or("-");
        let p = e.pass.as_deref().unwrap_or("-");
        let m = e.method.as_deref().unwrap_or("-");
        let pa = e.path.as_deref().unwrap_or("-");
        let sigs = if e.sigs.is_empty() { String::new() } else { format!(" [{}]", e.sigs.iter().map(|s| s.id.as_str()).collect::<Vec<_>>().join(",")) };
        println!("  {}  {:8} {:10} {:15}  u={} p={}  {} {} {}{}",
            &e.ts[11..23], e.svc, e.kind, e.src_ip, u, p, m, pa, sigs, if e.sev >= 6 { " ⚠" } else { "" });
    }

    if events.len() > 30 {
        println!("  ... and {} more", events.len() - 30);
    }
}

fn human_bytes(n: u64) -> String {
    const U: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut i = 0;
    let mut v = n as f64;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{} {}", n, U[i]) } else { format!("{:.1} {}", v, U[i]) }
}

fn csv_esc(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows() {
        let w = parse_window("24h").unwrap();
        assert!(w.contains('T') && w.len() >= 20, "unexpected window: {w}");
        let w = parse_window("7d").unwrap();
        assert!(w.contains('T') && w.len() >= 20, "unexpected window: {w}");
    }

    #[test]
    fn csv_escape() {
        assert_eq!(csv_esc("hello"), "hello");
        assert_eq!(csv_esc("hello,world"), "\"hello,world\"");
        assert_eq!(csv_esc("he\"llo"), "\"he\"\"llo\"");
    }
}