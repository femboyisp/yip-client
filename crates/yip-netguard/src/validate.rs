//! Input validation. Interface names and domains end up inside nft scripts,
//! command arguments and resolv.conf, so anything outside a strict character
//! set is rejected before it gets there.

use crate::{NetguardError, Result};

/// Linux `IFNAMSIZ` minus the trailing NUL.
pub const MAX_IFNAME_LEN: usize = 15;

/// Checks a Linux interface name: 1 to 15 bytes of `[A-Za-z0-9_.-]`, not `.` or `..`.
pub fn ifname(name: &str) -> Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= MAX_IFNAME_LEN
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(name)
    } else {
        Err(NetguardError::invalid("interface name", name))
    }
}

/// Checks and normalises a DNS domain: lowercase LDH labels of 1 to 63
/// bytes, at most 253 bytes, with any leading `~` or `.` and trailing `.` removed.
/// The root domain is not accepted here; use the `route_all` switches instead.
pub fn domain(raw: &str) -> Result<String> {
    let d = raw
        .trim()
        .trim_start_matches('~')
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let labels_ok = !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if labels_ok {
        Ok(d)
    } else {
        Err(NetguardError::invalid("domain", raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifname_accepts_normal_names() {
        for n in [
            "yip0",
            "wlp3s0",
            "br-lan",
            "eth0.100",
            "a",
            "abcdefghijklmno",
        ] {
            assert_eq!(ifname(n).unwrap(), n);
        }
    }

    #[test]
    fn ifname_rejects_injection_and_overlong() {
        for n in [
            "",
            ".",
            "..",
            "abcdefghijklmnop",
            "yip0\"",
            "yip0 accept",
            "a;b",
            "a/b",
            "yip\n0",
            "ÿip0",
        ] {
            assert!(ifname(n).is_err(), "{n:?} should be rejected");
        }
    }

    #[test]
    fn domain_normalises_routing_prefix_and_case() {
        assert_eq!(domain("~Home.YIP.").unwrap(), "home.yip");
        assert_eq!(domain(".corp.example").unwrap(), "corp.example");
        assert_eq!(domain("x-1.yip").unwrap(), "x-1.yip");
    }

    #[test]
    fn domain_rejects_bad_labels() {
        let long_label = "a".repeat(64);
        let long_name = vec!["abcdefghi"; 26].join(".");
        for d in [
            "",
            "~",
            ".",
            "a..b",
            "-a.yip",
            "a-.yip",
            "a b.yip",
            "a\nnameserver 1.1.1.1",
            "a_b.yip",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(domain(d).is_err(), "{d:?} should be rejected");
        }
    }
}
