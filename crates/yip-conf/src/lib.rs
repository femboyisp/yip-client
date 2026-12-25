//! One reader for yipd's config file (`/etc/yip/yipd.conf`), shared by the
//! client crates: the privileged `yip-netguard` helper (#54), the upgrade
//! and doctor tooling (#60), and `yip-core` (re-exported as
//! `yip_core::yipd_conf`). It has no dependencies on purpose, so the root
//! helper does not pull in the rest of the client.
//!
//! The format is yipd's: one `key=value` per line, `#` comments, whitespace
//! around keys and values trimmed, unknown keys ignored, and `[peer]` (or
//! any `[section]`) starting a new block. Global keys are read only from the
//! lines before the first block, so a peer's `device=` or `endpoint=` can
//! never be mistaken for this node's. Values may be wrapped in matching
//! single or double quotes, which are removed.

#![forbid(unsafe_code)]

use std::path::Path;

/// Where the packages put yipd's config.
pub const DEFAULT_PATH: &str = "/etc/yip/yipd.conf";
/// The ports yipd tries when `listen=` has no port: 443, then 8443.
pub const AUTO_LISTEN_PORTS: [u16; 2] = [443, 8443];
/// The tunnel device yipd creates when `device=` is not set.
pub const DEFAULT_DEVICE: &str = "yip0";

/// One `[section]` block and its `key=value` lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Block {
    /// The section name, such as `peer`.
    pub name: String,
    /// The block's entries, in file order.
    pub entries: Vec<(String, String)>,
}

/// A parsed yipd config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct YipdConf {
    /// Entries before the first `[section]`, in file order.
    pub global: Vec<(String, String)>,
    /// The `[section]` blocks, in file order.
    pub blocks: Vec<Block>,
}

/// Trims whitespace and one pair of matching surrounding quotes.
pub fn unquote(v: &str) -> &str {
    let v = v.trim();
    for q in ['"', '\''] {
        if v.len() >= 2 && v.starts_with(q) && v.ends_with(q) {
            return &v[1..v.len() - 1];
        }
    }
    v
}

fn first<'a>(entries: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    entries
        .iter()
        .find(|(k, v)| keys.contains(&k.as_str()) && !v.is_empty())
        .map(|(_, v)| v.as_str())
}

impl YipdConf {
    /// Parses config text.
    pub fn parse(text: &str) -> Self {
        let mut conf = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                conf.blocks.push(Block {
                    name: name.trim().to_ascii_lowercase(),
                    entries: Vec::new(),
                });
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let entry = (k.trim().to_string(), unquote(v).to_string());
            match conf.blocks.last_mut() {
                Some(block) => block.entries.push(entry),
                None => conf.global.push(entry),
            }
        }
        conf
    }

    /// Reads and parses `path`; `None` when it cannot be read.
    pub fn load(path: &Path) -> Option<Self> {
        std::fs::read_to_string(path).ok().map(|t| Self::parse(&t))
    }

    /// The first non-empty global value for any of `keys` (aliases).
    pub fn value(&self, keys: &[&str]) -> Option<&str> {
        first(&self.global, keys)
    }

    /// The tunnel device (`device=`), or yipd's default.
    pub fn device(&self) -> &str {
        self.value(&["device"]).unwrap_or(DEFAULT_DEVICE)
    }

    /// Every non-empty value of `keys` in `[name]` blocks, in file order.
    pub fn block_values(&self, name: &str, keys: &[&str]) -> Vec<&str> {
        self.blocks
            .iter()
            .filter(|b| b.name == name)
            .filter_map(|b| first(&b.entries, keys))
            .collect()
    }

    /// Peer endpoints (`endpoint=` / `peer_endpoint=`), global and per peer.
    pub fn peer_endpoints(&self) -> Vec<&str> {
        const KEYS: &[&str] = &["endpoint", "peer_endpoint"];
        let mut out: Vec<&str> = self
            .global
            .iter()
            .filter(|(k, v)| KEYS.contains(&k.as_str()) && !v.is_empty())
            .map(|(_, v)| v.as_str())
            .collect();
        out.extend(self.block_values("peer", KEYS));
        out
    }

    /// The local port(s) yipd's tunnel sockets bind (every shard and every
    /// transport share it): the port of `listen=IP:port`, else yipd's
    /// automatic choice, 443 with its 8443 fallback.
    pub fn listen_ports(&self) -> Vec<u16> {
        // An unbracketed value with several colons is a bare IPv6 address.
        let with_port = self
            .value(&["listen"])
            .filter(|v| v.starts_with('[') || v.matches(':').count() == 1)
            .and_then(|v| v.rsplit_once(':'));
        match with_port {
            Some((host, port)) if !host.is_empty() => match port.parse::<u16>() {
                Ok(p) if p != 0 => vec![p],
                _ => AUTO_LISTEN_PORTS.to_vec(),
            },
            _ => AUTO_LISTEN_PORTS.to_vec(),
        }
    }

    /// Rendezvous servers (`rendezvous=` and `rendezvous_secondary=`),
    /// every occurrence.
    pub fn rendezvous(&self) -> Vec<&str> {
        self.global
            .iter()
            .filter(|(k, v)| {
                matches!(k.as_str(), "rendezvous" | "rendezvous_secondary") && !v.is_empty()
            })
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// The coordination server (`control_url=`), if set.
    pub fn control_url(&self) -> Option<&str> {
        self.value(&["control_url"]).filter(|v| !v.is_empty())
    }
}

/// `host:port` of an `http://` or `https://` URL such as yipd's
/// `control_url=`, with the scheme's port (80, 443) when it names none.
/// `None` for another scheme or no host.
pub fn url_host_port(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let default = match scheme.to_ascii_lowercase().as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // No user info in a server URL; refuse rather than guess.
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after {
            "" => default,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        return Some(format!("[{host}]:{port}"));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            Some(format!("{host}:{}", port.parse::<u16>().ok()?))
        }
        Some(_) => None,
        None => Some(format!("{authority}:{default}")),
    }
}

/// `host:port` from a yipd endpoint or rendezvous value: strips a
/// `scheme://` prefix (`tls://`, `reality://`, ...) and any `?query` or
/// `/path`. Returns `None` when there is no port.
pub fn host_port(value: &str) -> Option<&str> {
    let v = value.trim();
    let v = v.split_once("://").map_or(v, |(_, rest)| rest);
    let v = v.split(['?', '/']).next().unwrap_or(v);
    let (host, port) = v.rsplit_once(':')?;
    (!host.is_empty() && port.parse::<u16>().is_ok()).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "\
# yipd
device = \"yipz\"
dns_listen='[fd00::53]:53'
control_socket=/run/yipd/yip.sock
rendezvous=198.51.100.5:443
rendezvous=tls://relay.example.com:443
endpoint=
[peer]
device=evil0
endpoint=203.0.113.10:443
[peer]
peer_endpoint=[2001:db8::7]:4500
[other]
endpoint=192.0.2.99:1
";

    #[test]
    fn globals_ignore_blocks_and_strip_quotes() {
        let c = YipdConf::parse(CONF);
        assert_eq!(c.device(), "yipz");
        assert_eq!(c.value(&["dns_listen"]), Some("[fd00::53]:53"));
        assert_eq!(
            c.value(&["control_socket", "control"]),
            Some("/run/yipd/yip.sock")
        );
        assert_eq!(c.value(&["nope"]), None);
        assert_eq!(c.value(&["endpoint"]), None, "empty values are absent");
        assert_eq!(YipdConf::parse("").device(), DEFAULT_DEVICE);
        assert_eq!(
            YipdConf::parse("[peer]\ndevice=x\n").device(),
            DEFAULT_DEVICE
        );
    }

    #[test]
    fn endpoints_and_rendezvous() {
        let c = YipdConf::parse(CONF);
        assert_eq!(
            c.peer_endpoints(),
            vec!["203.0.113.10:443", "[2001:db8::7]:4500"]
        );
        assert_eq!(
            c.rendezvous(),
            vec!["198.51.100.5:443", "tls://relay.example.com:443"]
        );
        assert_eq!(c.blocks.len(), 3);
        assert_eq!(c.block_values("other", &["endpoint"]), vec!["192.0.2.99:1"]);
    }

    #[test]
    fn secondary_rendezvous_and_control_url() {
        let c = YipdConf::parse(
            "rendezvous=198.51.100.5:443\nrendezvous_secondary=198.51.100.6:4500\ncontrol_url=\"https://192.0.2.7/\"\n",
        );
        assert_eq!(
            c.rendezvous(),
            vec!["198.51.100.5:443", "198.51.100.6:4500"]
        );
        assert_eq!(c.control_url(), Some("https://192.0.2.7/"));
        assert_eq!(YipdConf::parse("").control_url(), None);
    }

    #[test]
    fn url_host_port_defaults_and_brackets() {
        let hp = |u: &str| url_host_port(u);
        assert_eq!(hp("https://192.0.2.7/").as_deref(), Some("192.0.2.7:443"));
        assert_eq!(hp("http://192.0.2.7").as_deref(), Some("192.0.2.7:80"));
        assert_eq!(
            hp("https://192.0.2.7:8443/api?x=1").as_deref(),
            Some("192.0.2.7:8443")
        );
        assert_eq!(
            hp("HTTPS://[2001:db8::7]/").as_deref(),
            Some("[2001:db8::7]:443")
        );
        assert_eq!(
            hp("https://[2001:db8::7]:9443").as_deref(),
            Some("[2001:db8::7]:9443")
        );
        assert_eq!(
            hp("https://ctrl.example.com").as_deref(),
            Some("ctrl.example.com:443")
        );
        assert_eq!(hp("tls://192.0.2.7:443"), None);
        assert_eq!(hp("https://user@192.0.2.7/"), None);
        assert_eq!(hp("https://192.0.2.7:99999/"), None);
        assert_eq!(hp("https://"), None);
        assert_eq!(hp("192.0.2.7:443"), None);
    }

    #[test]
    fn listen_ports_follow_yipd() {
        let ports = |t: &str| YipdConf::parse(t).listen_ports();
        assert_eq!(ports(""), vec![443, 8443]);
        assert_eq!(ports("listen=0.0.0.0\n"), vec![443, 8443]);
        assert_eq!(ports("listen=0.0.0.0:4600\n"), vec![4600]);
        assert_eq!(ports("listen=[::]:51000\n"), vec![51000]);
        assert_eq!(
            ports("listen=::\n"),
            vec![443, 8443],
            "bare IPv6 has no port"
        );
        assert_eq!(ports("listen=2001:db8:0:0:0:0:0:5\n"), vec![443, 8443]);
        assert_eq!(ports("listen=0.0.0.0:0\n"), vec![443, 8443]);
        assert_eq!(ports("[peer]\nlisten=1.2.3.4:9\n"), vec![443, 8443]);
    }

    #[test]
    fn host_port_forms() {
        assert_eq!(host_port("198.51.100.5:443"), Some("198.51.100.5:443"));
        assert_eq!(
            host_port("reality://relay.example.com:443?pbk=ab&sid=cd"),
            Some("relay.example.com:443")
        );
        assert_eq!(host_port("tls://h.example:8443/x"), Some("h.example:8443"));
        assert_eq!(host_port("[2001:db8::1]:53"), Some("[2001:db8::1]:53"));
        assert_eq!(host_port("relay.example.com"), None);
        assert_eq!(host_port(":443"), None);
        assert_eq!(host_port("h:notaport"), None);
    }

    #[test]
    fn unquote_only_matching_pairs() {
        assert_eq!(unquote(" \"a\" "), "a");
        assert_eq!(unquote("'a'"), "a");
        assert_eq!(unquote("\"a'"), "\"a'");
        assert_eq!(unquote("\""), "\"");
    }

    #[test]
    fn load_missing_file() {
        assert!(YipdConf::load(Path::new("/nonexistent/yipd.conf")).is_none());
    }
}
