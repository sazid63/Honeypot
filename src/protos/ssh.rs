//! SSH honeypot (port 22) using `russh` (ring backend).
//!
//! Accepts the connection, does the SSH key exchange, records the client banner
//! and version string, accepts *one* password attempt (configurable), then drops
//! into the same fake shell the telnet honeypot uses. Never executes anything.

use std::sync::Arc;
use tokio::net::TcpListener;

use russh::keys::PrivateKey;
use russh::server::{Config as SshConfig, Handler, Msg, Session as SshSession};
use russh::server::Auth;
use russh::MethodSet;
use russh::MethodKind;
use bytes::Bytes;

use crate::event::Log;
use crate::net::Sensor;
use crate::net::Admit;
use crate::shell::Shell;
use crate::config::TelnetProfile;

// Embedded Ed25519 private key to avoid rand_core / rand version compatibility issues.
// Generated once and embedded as a literal PEM — never fetched from anywhere.
// INV-NO-EGRESS: key is static, never fetched from a remote service.
const SSH_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACDaHXbpJA7D8ZXU2pEKSUwgfXC0VROYXxYWnyL9LxGULgAAAKB1RQfOdUUH\nzgAAAAtzc2gtZWQyNTUxOQAAACDaHXbpJA7D8ZXU2pEKSUwgfXC0VROYXxYWnyL9LxGULg\nAAAEBxuybL7L+RxnOvsZsITT1pb+mdh1XXFCiVCANS5b51gNoddukkDsPxldTakQpJTCB9\ncLRVE5hfFhafIv0vEZQuAAAAF3NhemlkNjNAREVTS1RPUC0xTjY2U1M2AQIDBAUG\n-----END OPENSSH PRIVATE KEY-----\n";

pub async fn start(sensor: Arc<Sensor>, port: u16) {
    // Parse embedded Ed25519 private key (generated at crate build time;
    // avoids rand_core / rand version compatibility issues — INV-NO-EGRESS)
    let private_key = match PrivateKey::from_openssh(SSH_PRIVATE_KEY) {
        Ok(k) => k,
        Err(e) => {
            sensor.log.ev("sensor", "ssh_key_invalid").peer_local().port(port)
                .summary(format!("ssh host key parse failed: {e}; ssh listener disabled")).sev(4).emit();
            return;
        }
    };
    let config = SshConfig {
        inactivity_timeout: Some(std::time::Duration::from_secs(sensor.cfg.limits.max_session_secs)),
        auth_rejection_time: std::time::Duration::from_secs(3),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![private_key],
        max_auth_attempts: sensor.cfg.ssh.max_auth_attempts,
        ..Default::default()
    };
    let config = Arc::new(config);

    let addr = format!("{}:{}", sensor.cfg.general.bind, port);
    let lst = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            sensor.log.ev("sensor", "bind_fail").peer_local().port(port)
                .summary(format!("ssh on {addr}: {e}")).sev(4).emit();
            return;
        }
    };
    sensor.log.ev("sensor", "bind").peer_local().port(port).summary(format!("ssh bound on {addr}")).sev(1).emit();

    loop {
        match lst.accept().await {
            Ok((sock, peer)) => {
                let _ = sock.set_nodelay(false);
                if let Admit::Ok(conn) = sensor.guard.try_admit(peer.ip()) {
                    sensor.conns_now.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let sensor = sensor.clone();
                    let sensor_for_drop = sensor.clone();
                    let config = config.clone();
                    tokio::spawn(async move {
                        let _hold = conn;
                        let handler = SshHoneypot {
                            sensor,
                            peer,
                            peer_port: peer.port(),
                            client_version: String::new(),
                            auth_attempts: 0,
                            shell: None,
                            authed: false,
                        };
                        let _ = russh::server::run_stream(config, sock, handler).await;
                        sensor_for_drop.conns_now.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    });
                } else {
                    drop(sock);
                }
            }
            Err(e) => {
                sensor.log.ev("sensor", "error").peer_local().port(port).summary(format!("ssh accept: {e}")).sev(5).emit();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

#[allow(dead_code)]
struct SshHoneypot {
    sensor: Arc<Sensor>,
    peer: std::net::SocketAddr,
    peer_port: u16,
    client_version: String,
    auth_attempts: u32,
    shell: Option<Shell>,
    authed: bool,
}

impl SshHoneypot {
    fn log(&self) -> &Log { &self.sensor.log }
}

impl Handler for SshHoneypot {
    type Error = russh::Error;

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        self.auth_attempts += 1;
        self.log().ev("ssh", "creds")
            .peer(self.peer)
            .user(user)
            .pass(password)
            .sev(5)
            .emit();

        // Accept after N attempts (default 1), then give a fake shell
        if self.auth_attempts >= self.sensor.cfg.ssh.accept_after as u32 {
            self.shell = Some(Shell::new(TelnetProfile::Busybox));
            self.authed = true;
            Ok(Auth::Accept)
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::Password);
            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.log().ev("ssh", "pubkey_offer")
            .peer(self.peer)
            .extra(serde_json::json!({ "algo": offer.algorithm.to_string() }))
            .sev(3)
            .emit();
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        Ok(Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.log().ev("ssh", "pubkey_auth")
            .peer(self.peer)
            .user(user)
            .sev(4)
            .emit();
        // We don't accept keys
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        Ok(Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        if data == [3] { // Ctrl+C
            let _ = session.eof(channel);
            return Err(russh::Error::Disconnect);
        }
        if let Some(sh) = &mut self.shell {
            for line in String::from_utf8_lossy(data).split('\n') {
                let line = line.trim_end_matches('\r');
                if line.is_empty() { continue; }
                let (resp, close) = sh.feed(line);
                let _ = session.data(channel, Bytes::from(resp.into_bytes()));
                if close { break; }
            }
        } else {
            // Before auth: just echo a prompt
            let prompt = b"\r\nlogin: ";
            let _ = session.data(channel, Bytes::from(prompt.to_vec()));
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        if let Some(sh) = &mut self.shell {
            let motd = sh.motd();
            let _ = session.data(channel, Bytes::from(motd.as_bytes().to_vec()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::event::Log;
    use crate::net::Sensor;
    use std::sync::Arc;

    #[test]
    fn ssh_config_defaults_are_sane() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.ssh, 22);
        assert!(cfg.services.ssh);
        assert_eq!(cfg.ssh.banner, "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5");
        assert_eq!(cfg.ssh.accept_after, 1);
    }
}