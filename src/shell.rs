//! Fake shell — a text-in / canned-text-out REPL that mimics BusyBox / RouterOS /
//! Cisco IOS just well enough to record what the attacker tries. NO execution
//! ever happens. The shell is a pure state machine: command → canned response.

use crate::config::TelnetProfile;

#[derive(Default)]
pub struct Shell {
    profile: TelnetProfile,
    cwd: String,
    history: Vec<String>,
    cmds: u32,
    prompt: String,
    motd: String,
}

impl Shell {
    pub fn new(profile: TelnetProfile) -> Shell {
        let (motd, prompt) = match profile {
            TelnetProfile::Routeros => (
                "MikroTik RouterOS 6.48.6\nLogin: ".into(),
                "[admin@MikroTik] > ".into(),
            ),
            TelnetProfile::Cisco => (
                "Cisco IOS Software, C880 Software (C880DATA-UNIVERSALK9-M), Version 15.4(3)M\nRouter> ".into(),
                "Router> ".into(),
            ),
            TelnetProfile::Busybox => (
                "BusyBox v1.33.1 (2022-01-15 10:20:00 UTC) built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n/ # ".into(),
                "/ # ".into(),
            ),
        };
        Shell { profile, cwd: "/".into(), motd, prompt, ..Default::default() }
    }

    pub fn motd(&self) -> &str { &self.motd }
    pub fn prompt(&self) -> &str { &self.prompt }
    pub fn count(&self) -> u32 { self.cmds }

    /// Feed one line (already stripped of \r\n). Returns (response, should_close).
    pub fn feed(&mut self, line: &str) -> (String, bool) {
        if self.cmds >= 200 {
            return ("Too many commands in this session. Goodbye.\r\n".into(), true);
        }
        let raw = line.trim();
        if raw.is_empty() {
            return (format!("\r\n{}", self.prompt), false);
        }
        self.history.push(raw.to_string());
        self.cmds += 1;

        let (verb, args) = split_once(raw, ' ').unwrap_or((raw, ""));
        let verb = verb.to_ascii_lowercase();
        let args = args.trim();

        // Commands that are *common* across profiles (kept generic on purpose).
        let resp = match verb.as_str() {
            "exit" | "quit" | "logout" => return ("Bye\r\n".into(), true),
            "help" => self.help(),
            "pwd" => format!("{}\r\n", self.cwd),
            "echo" => format!("{}\r\n", crate::secret::clean(args, 200)),
            "env" | "printenv" | "set" => self.env(),
            "id" => "uid=0(root) gid=0(root) groups=0(root)\r\n".into(),
            "whoami" => "root\r\n".into(),
            "uname" => match args {
                "-a" => "Linux sentinel 5.15.0 #1 SMP x86_64 GNU/Linux\r\n".into(),
                _ => "Linux\r\n".into(),
            },
            "uptime" => " 12:34:56 up 42 days, 3 users, load average: 0.15, 0.10, 0.05\r\n".into(),
            "date" => {
                let now = chrono::Local::now().format("%a %b %d %H:%M:%S %Z %Y").to_string();
                format!("{now}\r\n")
            }
            "cat" => self.cat(args),
            "ls" => self.ls(args),
            "cd" => self.cd(args),
            "ps" | "ps aux" | "ps -ef" => self.ps(),
            "netstat" | "ss" => self.netstat(),
            "ifconfig" | "ip" => self.ifconfig(args),
            "df" | "df -h" => "Filesystem      Size  Used Avail Use% Mounted on\n/dev/root       7.2G  2.1G  4.8G  31% /\r\n".into(),
            "free" | "free -m" => "              total        used        free      shared  buff/cache   available\nMem:           7936        1245        5432         123        1258        6345\r\nSwap:          2047           0        2047\r\n".into(),
            "dmesg" => "[    0.000000] Linux version 5.15.0 (builder@kernel.org) #1 SMP\r\n[    0.000000] Command line: console=ttyS0 root=/dev/mmcblk0p2 rootwait\r\n".into(),
            "top" => "top - 12:34:56 up 42 days,  3 users,  load average: 0.15, 0.10, 0.05\nTasks:  56 total,   1 running,  55 sleeping,   0 stopped,   0 zombie\n%Cpu(s):  1.2 us,  0.3 sy,  0.0 ni, 98.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\nKiB Mem :  8123456 total,  5678901 free,  1234567 used,  1211988 buff/cache\r\nKiB Swap:  2097148 total,  2097148 free,        0 used.  6543210 avail Mem\n".into(),
            "wget" | "curl" => self.fake_download(args),
            "tftp" => "tftp: not found (or server unreachable)\r\n".into(),
            "chmod" | "chown" => "mode changed\r\n".into(),
            "mkdir" => "created\r\n".into(),
            "rm" | "rm -rf" => "removed\r\n".into(),
            "cp" | "mv" => "done\r\n".into(),
            "tar" => "tar: extracted\r\n".into(),
            "gzip" | "gunzip" => "done\r\n".into(),
            "python" | "python3" => "Python 3.11.2 (main, Feb 2023) [GCC 11.2.0] on linux\r\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\r\n>>> ".into(),
            "perl" => "This is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu\r\n".into(),
            "sh" | "bash" | "ash" | "dash" => {
                self.prompt = if self.profile == TelnetProfile::Routeros { "[admin@MikroTik] > ".into() } else if self.profile == TelnetProfile::Cisco { "Router> ".into() } else { "/ # ".into() };
                format!("(subshell) {}\r\n{}", self.prompt, self.prompt)
            }
            "su" | "sudo" => "Password: ".into(),
            "passwd" => "New password: ".into(),
            "enable" => {
                // Cisco/RouterOS: entering enable mode changes the prompt to '#'
                match self.profile {
                    TelnetProfile::Cisco => { self.prompt = "Router# ".into(); String::new() }
                    TelnetProfile::Routeros => { self.prompt = "[admin@MikroTik] > ".into(); String::new() }
                    _ => self.profile_specific(&verb, args),
                }
            }
            _ => self.profile_specific(&verb, args),
        };
        (format!("{}\r\n{}", resp, self.prompt), false)
    }

    fn help(&self) -> String {
        match self.profile {
            TelnetProfile::Routeros => "Built-in commands: interface, ip, system, routing, firewall, queue, tool, user, file, log, certificate\n".into(),
            TelnetProfile::Cisco => "Router commands: enable, configure terminal, show, ping, traceroute, copy, write, reload\n".into(),
            _ => "Built-in commands: ls, cd, pwd, cat, echo, ps, netstat, ifconfig, df, free, uptime, date, wget, curl, tar, gzip, python, perl, sh, exit\n".into(),
        }
    }

    fn env(&self) -> String {
        "HOSTNAME=sentinel\nTERM=vt100\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nHOME=/root\nSHELL=/bin/ash\n".into()
    }

    fn cat(&self, path: &str) -> String {
        if path.trim().is_empty() {
            return "cat: missing operand\r\n".into();
        }
        let p = path.trim();
        match p {
            "/etc/passwd" => "root:x:0:0:root:/root:/bin/ash\nbin:x:1:1:bin:/bin:/bin/false\ndaemon:x:2:2:daemon:/sbin:/bin/false\nadm:x:3:4:adm:/var/adm:/bin/false\n".into(),
            "/etc/shadow" => "cat: /etc/shadow: Permission denied\r\n".into(),
            "/etc/hosts" => "127.0.0.1\tlocalhost\n::1\tlocalhost\n".into(),
            "/etc/hostname" => "sentinel\r\n".into(),
            "/etc/os-release" => "PRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"11\"\nID=debian\r\n".into(),
            "/proc/version" => "Linux version 5.15.0 (builder@kernel.org) #1 SMP PREEMPT x86_64 GNU/Linux\r\n".into(),
            "/proc/cpuinfo" => "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) CPU @ 2.30GHz\r\n".into(),
            "/proc/meminfo" => "MemTotal:        8123456 kB\nMemFree:         5678901 kB\nMemAvailable:    6345678 kB\r\n".into(),
            _ => format!("cat: {p}: No such file or directory\r\n"),
        }
    }

    fn ls(&self, args: &str) -> String {
        let _show_a = args.contains("-a");
        let dir = if args.trim().is_empty() { &self.cwd } else { args.trim() };
        match dir {
            "/" => "bin  dev  etc  home  lib  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var\r\n".into(),
            "/root" => ".bash_history  .profile  .ssh  flag.txt\r\n".into(),
            "/home" => "admin  user\r\n".into(),
            "/tmp" => ".ICE-unix  .X11-unix  sess_abc123\r\n".into(),
            "/var/www" => "html  index.php  wp-config.php\r\n".into(),
            "/etc" => "passwd  group  shadow  hosts  hostname  os-release  ssh  nginx  apache2  cron.d  crontab  profile\r\n".into(),
            "/usr/bin" => "sh  bash  ash  python3  perl  wget  curl  nc  ncat  socat  tar  gzip  vim  nano\r\n".into(),
            _ => format!("ls: cannot access '{dir}': No such file or directory\r\n"),
        }
    }

    fn cd(&mut self, path: &str) -> String {
        let p = path.trim();
        if p.is_empty() || p == "~" {
            self.cwd = "/root".into();
            return String::new();
        }
        if p == ".." {
            if self.cwd != "/" {
                self.cwd = std::path::Path::new(&self.cwd).parent().map(|x| x.to_string_lossy().to_string()).unwrap_or("/".into());
            }
            return String::new();
        }
        let np = if p.starts_with('/') { p.to_string() } else { format!("{}/{}", self.cwd.trim_end_matches('/'), p) };
        let canon = std::path::Path::new(&np).components().fold(String::new(), |mut a, c| {
            match c {
                std::path::Component::RootDir => a.push('/'),
                std::path::Component::Normal(s) => { if a != "/" { a.push('/'); } a.push_str(&s.to_string_lossy()); }
                std::path::Component::ParentDir => { if let Some(pos) = a.rfind('/') { if pos > 0 { a.truncate(pos); } else { a.truncate(1); } } }
                _ => {}
            }
            a
        });
        let exists = matches!(canon.as_str(), "/" | "/root" | "/home" | "/tmp" | "/var" | "/var/www" | "/etc" | "/usr" | "/usr/bin" | "/bin" | "/sbin" | "/lib" | "/opt" | "/mnt" | "/media" | "/srv" | "/proc" | "/sys" | "/dev" | "/run");
        if exists {
            self.cwd = canon;
            String::new()
        } else {
            format!("cd: {p}: No such file or directory\r\n")
        }
    }

    fn ps(&self) -> String {
        "  PID USER       VSZ STAT COMMAND\n    1 root      1234 S    /sbin/init\n    2 root         0 SW   [kthreadd]\n    3 root         0 SW   [ksoftirqd/0]\n  123 root      2345 S    /usr/sbin/sshd -D\n  456 root      3456 S    /usr/sbin/nginx -g 'daemon off;'\n  789 www-data  4567 S    /usr/sbin/php-fpm7.4\r\n".into()
    }

    fn netstat(&self) -> String {
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\ntcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      123/sshd\ntcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      456/nginx\ntcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      789/mysqld\ntcp6       0      0 :::80                   :::*                    LISTEN      456/nginx\n".into()
    }

    fn ifconfig(&self, args: &str) -> String {
        if args.contains("a") {
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255\n        inet6 fe80::a00:27ff:fe12:3456  prefixlen 64  scopeid 0x20<link>\n        ether 08:00:27:12:34:56  txqueuelen 1000  (Ethernet)\n        RX packets 12345  bytes 12345678\n        TX packets 6789  bytes 9876543\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        RX packets 42  bytes 3456\n        TX packets 42  bytes 3456\n".into()
        } else {
            "eth0: inet 192.168.1.100  netmask 255.255.255.0\n".into()
        }
    }

    fn fake_download(&self, args: &str) -> String {
        // Never actually download. Just pretend it worked.
        let url = args.trim().split_whitespace().nth(1).unwrap_or("http://example.com/file");
        format!("Connecting to {url}...\r\nHTTP request sent, awaiting response... 200 OK\r\nLength: 12345 (12K) [application/octet-stream]\r\nSaving to: 'file'\r\n\r\nfile              100%[===================>]  12.0K  --.-KB/s    in 0.01s\r\n\r\n2024-01-15 12:34:56 (1.2 MB/s) - 'file' saved [12345/12345]\r\n")
    }

    fn profile_specific(&self, verb: &str, args: &str) -> String {
        match self.profile {
            TelnetProfile::Routeros => match verb {
                "interface" | "ip" | "system" | "routing" | "firewall" | "queue" | "tool" | "user" | "file" | "log" | "certificate" => {
                    format!("[admin@MikroTik] {verb} {args}\r\n[admin@MikroTik] > ")
                }
                "enable" => "[admin@MikroTik] > ".into(),
                _ => format!("bad command name {verb} (try '?')\r\n"),
            },
            TelnetProfile::Cisco => match verb {
                "enable" => "Router# ".into(),
                "configure" | "conf" => {
                    if args.starts_with("t") { "Router(config)# ".into() } else { "Router(config)# ".into() }
                }
                "show" => match args.trim() {
                    "running-config" => "Building configuration...\nCurrent configuration: 1234 bytes\n!\nversion 15.4\n!\ninterface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n!\nend\r\n".into(),
                    "version" => "Cisco IOS Software, C880 Software (C880DATA-UNIVERSALK9-M), Version 15.4(3)M\nTechnical Support: http://www.cisco.com/techsupport\nCopyright (c) 1986-2015 by Cisco Systems, Inc.\r\n".into(),
                    "ip interface brief" => "Interface                  IP-Address      OK? Method Status                Protocol\nGigabitEthernet0/0         192.168.1.1     YES manual up                    up\nGigabitEthernet0/1         unassigned      YES unset  administratively down down\n".into(),
                    _ => "show: incomplete command\r\n".into(),
                },
                "ping" => "Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to 8.8.8.8, timeout is 2 seconds:\n!!!!!\nSuccess rate is 100 percent (5/5)\r\n".into(),
                "exit" | "end" => {
                    if self.prompt.contains("(config") { "Router# ".into() } else { "Router> ".into() }
                }
                _ => format!("% Unrecognized command\r\n"),
            },
            _ => format!("{verb}: command not found\r\n"),
        }
    }
}

fn split_once(s: &str, c: char) -> Option<(&str, &str)> {
    let mut it = s.splitn(2, c);
    Some((it.next()?, it.next()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TelnetProfile;

    #[test]
    fn busybox_basic() {
        let mut sh = Shell::new(TelnetProfile::Busybox);
        let (r, c) = sh.feed("pwd");
        assert!(r.contains("/"));
        assert!(!c);
        let (r, c) = sh.feed("ls /");
        assert!(r.contains("bin"));
        assert!(!c);
        let (r, c) = sh.feed("cat /etc/passwd");
        assert!(r.contains("root:x:0:0"));
        assert!(!c);
        let (r, c) = sh.feed("exit");
        assert!(c);
    }
    #[test]
    fn routeros_motd() {
        let sh = Shell::new(TelnetProfile::Routeros);
        assert!(sh.motd().contains("MikroTik RouterOS"));
    }
    #[test]
    fn cisco_enable() {
        let mut sh = Shell::new(TelnetProfile::Cisco);
        let (r, _) = sh.feed("enable");
        assert_eq!(r.trim(), "Router#");
    }
}