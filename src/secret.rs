//! Credential handling. Default policy: keep the username, hash the password.
//! A honeypot password list is only useful as a *frequency* list ("root/root", "admin/1234"),
//! which the hash preserves across events without storing the secret itself.

use crate::config::SecretMode;

/// Returns the value to store for an attempted password.
pub fn pass(mode: SecretMode, p: &str) -> Option<String> {
    match mode {
        SecretMode::Off => None,
        SecretMode::Hash => {
            if p.is_empty() {
                return Some("<empty>".into());
            }
            Some(format!("sha256:{}", crate::sha256::short(p.as_bytes(), 16)))
        }
        SecretMode::Plain => Some(p.to_string()),
    }
}

/// A short, non-reversible tag so the same credential pair can be grouped.
pub fn pair(user: &str, pass: &str) -> String {
    crate::sha256::short(format!("{user}\u{1}{pass}").as_bytes(), 10)
}

/// Sanitise attacker-supplied text before it goes into a log or a terminal:
/// strip control/ANSI bytes (log-injection + terminal-poisoning vector), collapse
/// whitespace, hard length cap.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for ch in s.chars() {
        if out.len() >= max {
            out.push_str("…");
            break;
        }
        let u = ch as u32;
        if u < 0x20 || u == 0x7f {
            match ch {
                '\n' | '\r' | '\t' => out.push(' '),
                _ => out.push('?'),
            }
        } else if u == 0x1b || (0x80..=0x9f).contains(&u) {
            out.push('?');
        } else if u > 0x10ffff {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    while out.contains("  ") {
        out = out.replace("  ", " ");
    }
    out.trim().to_string()
}

/// Same sanitisation for raw bytes that may be binary.
pub fn clean_bytes(b: &[u8], max: usize) -> String {
    let mut s = String::with_capacity(b.len().min(max));
    for &c in b {
        if s.len() >= max {
            break;
        }
        s.push(if (0x20..=0x7e).contains(&c) { c as char } else { '.' });
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_by_default() {
        let h = pass(SecretMode::Hash, "hunter2").unwrap();
        assert!(h.starts_with("sha256:"));
        assert!(!h.contains("hunter2"));
        // stable across calls so pairs group
        assert_eq!(h, pass(SecretMode::Hash, "hunter2").unwrap());
        assert_ne!(h, pass(SecretMode::Hash, "hunter3").unwrap());
        assert_eq!(pass(SecretMode::Off, "hunter2"), None);
    }

    #[test]
    fn strips_control_and_ansi() {
        assert_eq!(clean("hi\u{1b}[31mred\u{0}you", 60), "hi?[31mred?you");
        assert_eq!(clean("a\n b\t c", 60), "a b c");
        let long = clean(&"x".repeat(500), 10);
        assert!(long.chars().count() <= 12);
    }
}
