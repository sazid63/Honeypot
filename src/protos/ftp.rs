//! FTP honeypot (port 21). Implements the minimum command set to log anonymous
//! and credentialed login attempts. Never writes files to disk.

use crate::net::{Sensor, Session};
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "ftp", &sensor);
    let log = sensor.log.clone();

    let _ = sess.writestr("220 FTP Server ready (vsftpd 3.0.3)\r\n").await;

    let mut user = String::new();
    let mut authed = false;

    loop {
        let line = match sess.line().await {
            Ok(Some(l)) => l, Ok(None) => break, Err(_) => break
        };
        if line.is_empty() { continue; }
        let s = String::from_utf8_lossy(&line).trim().to_string();
        let parts: Vec<&str> = s.splitn(2, ' ').collect();
        let cmd = parts[0].to_ascii_uppercase();
        let arg = parts.get(1).map(|x| *x).unwrap_or("");

        let (resp, done) = match cmd.as_str() {
            "USER" => {
                user = arg.to_string();
                authed = false;
                ("331 Please specify the password.\r\n", false)
            }
            "PASS" => {
                log.ev("ftp", "creds")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .user(&user)
                    .pass(arg)
                    .sev(5)
                    .emit();
                authed = true;
                ("230 Login successful.\r\n", false)
            }
            "SYST" => ("215 UNIX Type: L8\r\n", false),
            "TYPE" => ("200 Switching to Binary mode.\r\n", false),
            "PWD" => ("257 \"/\" is the current directory\r\n", false),
            "LIST" | "NLST" => ("150 Here comes the directory listing.\r\n226 Directory send OK.\r\n", false),
            "CWD" => ("250 Directory successfully changed.\r\n", false),
            "PASV" => {
                if !authed {
                    ("530 Please login with USER and PASS.\r\n", false)
                } else {
                    ("227 Entering Passive Mode (127,0,0,1,192,168).\r\n", false)
                }
            }
            "PORT" => {
                // FTP-bounce attempt: the attacker asks *us* to connect to a third
                // party. We log the target and never dial it (INV-NO-EGRESS).
                let (h, p) = arg.split_once(',').unwrap_or((arg, ""));
                let target = format!("{h},{p}");
                log.ev("ftp", "bounce_attempt")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary(format!("PORT {}", crate::secret::clean(&target, 60)))
                    .sev(6)
                    .emit();
                ("200 PORT command successful.\r\n", false)
            }
            "RETR" => ("550 Failed to open file.\r\n", false),
            "STOR" | "APPE" => {
                // Log the filename attempt, never write
                log.ev("ftp", "upload")
                    .peer(sess.peer)
                    .port(sess.port)
                    .sid(&sess.sid)
                    .summary(format!("STOR {}", arg))
                    .sev(5)
                    .emit();
                ("150 Ok to send data.\r\n226 Transfer complete.\r\n", false)
            }
            "DELE" => ("250 Delete operation successful.\r\n", false),
            "MKD" => ("257 Directory created.\r\n", false),
            "RMD" => ("250 Remove directory operation successful.\r\n", false),
            "QUIT" => ("221 Goodbye.\r\n", true),
            "NOOP" => ("200 NOOP ok.\r\n", false),
            "FEAT" => ("211-Features:\n EPRT\n EPSV\n MDTM\n PASV\n REST STREAM\n SIZE\n TVFS\n UTF8\n211 End\r\n", false),
            _ => ("500 Unknown command.\r\n", false),
        };
        let _ = sess.writestr(resp).await;
        if done { break; }
    }
    let _ = sess.close().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn ftp_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.ftp, 21);
        assert!(cfg.services.ftp);
    }
}