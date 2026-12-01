//! Telnet honeypot (port 23). Speaks a convincing BusyBox / RouterOS / Cisco
//! login and shell. Every keystroke is logged; the fake shell hands back
//! canned responses — NO execution.

use crate::net::{Sensor, Session};
use crate::shell::Shell;
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "telnet", &sensor);
    let profile = sensor.cfg.telnet.profile;
    let log = sensor.log.clone();

    let mut sh = Shell::new(profile);
    let motd = sh.motd().to_string();
    let _ = sess.writestr(&motd).await;

    let mut authed = false;
    let mut user = String::new();

    // Login phase
    while !authed {
        let line = match sess.line().await {
            Ok(Some(l)) => l, Ok(None) => { let _ = sess.close().await; return; }
            Err(_) => { let _ = sess.close().await; return; }
        };
        if line.is_empty() { continue; }
        let s = String::from_utf8_lossy(&line).trim().to_string();
        if user.is_empty() {
            user = s.clone();
            let _ = sess.writestr("Password: ").await;
        } else {
            log.ev("telnet", "creds")
                .peer(sess.peer)
                .port(sess.port)
                .sid(&sess.sid)
                .user(&user)
                .pass(&s)
                .sev(5)
                .emit();
            // Accept after configured attempts
            if sensor.cfg.telnet.shell_after > 0 {
                authed = true;
                let _ = sess.writestr("\r\n").await;
            } else {
                let _ = sess.writestr("\r\nLogin incorrect\r\nLogin: ").await;
                user.clear();
            }
        }
    }

    // Shell phase
    loop {
        let prompt = sh.prompt().to_string();
        let _ = sess.writestr(&prompt).await;

        let line = match sess.line().await {
            Ok(Some(l)) => l, Ok(None) => break, Err(_) => break
        };
        if line.is_empty() { continue; }
        let s = String::from_utf8_lossy(&line);
        let (resp, close) = sh.feed(&s);
        let _ = sess.writestr(&resp).await;
        if close { break; }
        if sh.count() >= sensor.cfg.limits.max_cmds_per_session as u32 {
            break;
        }
    }
    let _ = sess.close().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, TelnetProfile};
    use crate::event::Log;
    use crate::net::Sensor;
    use std::sync::Arc;

    #[test]
    fn telnet_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.telnet, 23);
        assert!(cfg.services.telnet);
        assert!(matches!(cfg.telnet.profile, TelnetProfile::Busybox));
    }
}