//! Redaction for diagnostics bundles (`yipc doctor --bundle`).
//!
//! Structured input is default-deny; free text (logs, command output) is
//! scrubbed best-effort, with known secret values removed exactly. The
//! rules, in order of trust:
//! 1. Structured input (yipd config, profiles, control-socket JSON) keeps a
//!    value only when its key is on an allowlist. Every other key, including
//!    keys this code has never seen, has its value replaced.
//! 2. Every kept value and every free-text file (logs, routes, nft, resolved)
//!    then goes through [`Redactor::scrub_text`], which removes key material
//!    (long hex, base64, byte arrays, BIP39 phrases), secret-looking
//!    `key=value` pairs, URL credentials and query strings, and replaces IP and
//!    MAC addresses, the machine's hostname, DNS search/routing domains and
//!    usernames in home paths with per-bundle pseudonyms. Other names in
//!    free text (peer hostnames in a log line, say) are not recognised.
//! 3. [`SecretSet`] holds the actual secret values read from the config and
//!    profiles; the bundle writer removes any that survived 1 and 2, in any of
//!    their encodings, from every file before it is archived.
//!
//! Pseudonyms are keyed BLAKE3 tags under a random key that is never stored:
//! the same address gets the same tag inside one bundle, so routes and logs
//! still correlate, but tags cannot be reversed or matched across bundles.

use base64::Engine as _;
use regex::{Captures, Regex};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// Marker written in place of a removed value.
pub const REDACTED: &str = "<redacted>";

/// yipd config keys whose values are kept (then scrubbed). Everything else,
/// known secret or unknown, is replaced. From `bin/yipd/src/config.rs`.
pub const YIPD_CONFIG_ALLOW: &[&str] = &[
    "advertise",
    "advertise_routes",
    "advertise_routes_v4",
    "alias",
    "allow_plaintext_gossip",
    "allowed_ips",
    "allowed_ips_v4",
    "allowed_ips_v6",
    "ca_public",
    "ca_server",
    "cert",
    "control",
    "control_accept_routes",
    "control_admin",
    "control_allow_exit",
    "control_allow_unsigned_map",
    "control_ca",
    "control_endpoint",
    "control_insecure",
    "control_operate",
    "control_public",
    "control_read",
    "control_require_signed_map",
    "control_socket",
    "control_state",
    "control_url",
    "cover_traffic_ms",
    "crypto_threads",
    "crypto_workers",
    "daita",
    "daita_buckets",
    "daita_cover_burst_max",
    "daita_cover_interval_ms",
    "daita_jitter_max_ms",
    "daita_preset",
    "defense_buckets",
    "defense_cover_burst_max",
    "defense_cover_interval_ms",
    "defense_jitter_max_ms",
    "device",
    "device_kind",
    "driver",
    "endpoint",
    "engine",
    "fec",
    "fec_data_shards",
    "fec_k",
    "fec_m",
    "fec_parity_shards",
    "fec_preset",
    "fec_redundancy",
    "fec_redundancy_pct",
    "io_driver",
    "kem",
    "learn_address",
    "listen",
    "local_public",
    "metrics",
    "metrics_listen",
    "mtu",
    "network_id",
    "peer_endpoint",
    "peer_public",
    "pipeline",
    "pipeline_workers",
    "pq_key",
    "pq_kem",
    "pq_pk",
    "pq_public_key",
    "public_key",
    "rendezvous",
    "rendezvous_secondary",
    "roots",
    "shard_cpu_offset",
    "shards",
    "threads",
    "threshold_ca_server",
    "tls_sni",
    "traffic_defense",
    "transport",
    "xdp",
    "xdp_ifname",
    "xdp_mode",
];

/// yipd config keys that hold secrets. They are redacted anyway (they are
/// not on the allowlist); this list exists so their values are also added to
/// the [`SecretSet`] and searched for in every other file.
pub const YIPD_CONFIG_SECRETS: &[&str] = &[
    "local_private",
    "local_pq_seed",
    "member_sign_private",
    "obf_psk",
    "control_ticket",
    "control_sign_private",
];

/// Client profile (`profiles.json`) keys that are kept.
pub const PROFILE_ALLOW: &[&str] = &[
    "profiles",
    "active_profile_id",
    "active_id",
    "id",
    "name",
    "network_id",
    "endpoint",
    "assigned_ip",
    "route_mode",
    "split_tunnel",
    "enabled",
    "mode",
    "cidrs",
    "daita_enabled",
    "daita_config",
    "padding_enabled",
    "cover_traffic_enabled",
    "custom_buckets",
    "cover_interval_ms",
    "max_burst_packets",
    "max_jitter_ms",
    "auto_connect",
    "ca_server",
    "control_url",
    "control_mesh_id",
    "control_node_id",
    "relays",
    "exit_gateway_endpoint",
    "device_name",
    "mdns_enabled",
    "fec_config",
    "redundancy_pct",
    "data_shards",
    "parity_shards",
    "adaptive_scaling",
    "max_burst_recovery",
    "crypto_workers",
    "created_at",
];

/// Profile keys that hold secrets (see [`YIPD_CONFIG_SECRETS`]).
pub const PROFILE_SECRETS: &[&str] = &[
    "local_private_hex",
    "local_pq_seed_hex",
    "member_sign_private_hex",
    "obf_psk_hex",
    "control_ticket",
    "control_sign_private_hex",
];

/// yipd control-socket reply keys that are kept (`status`, `list_peers`,
/// `get_routes`, `get_split_tunnel`, `cert_status`).
pub const CONTROL_ALLOW: &[&str] = &[
    "ok",
    "error",
    "code",
    "version",
    "protocol_version",
    "node_addr",
    "device",
    "listen_port",
    "network_id",
    "peers_count",
    "uptime_secs",
    "ca_status",
    "spsc_queue_drops",
    "connected",
    "overlay_ip",
    "active_kem",
    "crypto_workers",
    "peers",
    "alias",
    "name",
    "endpoint",
    "state",
    "last_activity_ms",
    "tx_bytes",
    "rx_bytes",
    "tx_packets",
    "rx_packets",
    "fec_recovered",
    "transport",
    "rtt_ms",
    "fec_ratio_pct",
    "cert_status",
    "routes",
    "prefix",
    "dest",
    "destination",
    "via",
    "next_hop",
    "metric",
    "kind",
    "enabled",
    "mode",
    "cidrs",
    "bypassed_packets",
    "bypassed_bytes",
    "overlay_packets",
    "overlay_bytes",
    "not_before",
    "not_after",
    "ttl_remaining_secs",
    "renewal_threshold_secs",
    "is_threshold_ca",
    "renewal_in_progress",
    "renewals",
    "last_renewal_error",
    "cert_save_error",
];

/// Scrubs text and redacts structured input; see the module docs.
pub struct Redactor {
    key: [u8; 32],
    /// Machine hostnames and usernames to pseudonymise wherever they appear.
    names: Vec<String>,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Redactor { key: <redacted> }")
    }
}

struct Patterns {
    url_userinfo: Regex,
    url_query: Regex,
    secret_kv: Regex,
    bearer: Regex,
    byte_array: Regex,
    mac: Regex,
    ipv6_candidate: Regex,
    ipv4: Regex,
    hex: Regex,
    b64: Regex,
    word: Regex,
    home: Regex,
    dns_domains: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        url_userinfo: Regex::new(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@]+@").unwrap(),
        url_query: Regex::new(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s?#]*)\?[^\s#]*").unwrap(),
        secret_kv: Regex::new(
            r#"(?i)(\b[a-z0-9_.\-]*(?:private|secret|psk|token|ticket|passw(?:or)?d|seed|mnemonic|credential|api_?key|cookie)[a-z0-9_]*|\bpbk|\bsid)("?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}\]]+)"#,
        )
        .unwrap(),
        bearer: Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]+").unwrap(),
        byte_array: Regex::new(r"\[(?:\s*\d{1,3}\s*,){15,}\s*\d{1,3}\s*\]").unwrap(),
        mac: Regex::new(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b").unwrap(),
        ipv6_candidate: Regex::new(r"[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*").unwrap(),
        ipv4: Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap(),
        hex: Regex::new(r"\b[0-9A-Fa-f]{16,}\b").unwrap(),
        b64: Regex::new(r"[A-Za-z0-9+/_\-]{32,}={0,2}").unwrap(),
        word: Regex::new(r"[A-Za-z]+").unwrap(),
        home: Regex::new(r"(/home/|/Users/|/var/home/)([^/\s:]+)").unwrap(),
        dns_domains: Regex::new(
            r"(?im)^(\s*(?:dns domain|search domains?|search|domain|domains)\s*[:=]?\s+)(.+)$",
        )
        .unwrap(),
    })
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn safe_key(k: &str) -> String {
    if !k.is_empty()
        && k.len() <= 64
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        k.to_string()
    } else {
        REDACTED.to_string()
    }
}

impl Redactor {
    /// A redactor with a fresh random pseudonym key.
    pub fn new() -> Self {
        let mut key = [0u8; 32];
        // A failed RNG would make tags predictable, not leak secrets: tags are
        // only for IPs, MACs and non-secret hex. Fall back to a time-derived key.
        if getrandom::fill(&mut key).is_err() {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            key = *blake3::hash(&t.to_le_bytes()).as_bytes();
        }
        Self::with_key(key)
    }

    /// A redactor with a fixed key (tests).
    pub fn with_key(key: [u8; 32]) -> Self {
        Self {
            key,
            names: Vec::new(),
        }
    }

    /// Also pseudonymise these words (the machine's hostname, user names)
    /// wherever they appear as whole words. Names under 3 characters are
    /// ignored, as they would match too much.
    pub fn with_names(mut self, names: impl IntoIterator<Item = String>) -> Self {
        for n in names {
            let n = n.trim().to_string();
            if n.len() >= 3 && !self.names.iter().any(|m| m.eq_ignore_ascii_case(&n)) {
                self.names.push(n);
            }
        }
        // Longest first, so `host.example.org` goes before `host`.
        self.names.sort_by_key(|n| std::cmp::Reverse(n.len()));
        self
    }

    fn scrub_names(&self, s: &str) -> String {
        let mut out = s.to_string();
        for n in &self.names {
            let re = match Regex::new(&format!(r"(?i)\b{}\b", regex::escape(n))) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let tag = format!("<{}>", self.tag("name", &n.to_ascii_lowercase()));
            out = re.replace_all(&out, tag.as_str()).into_owned();
        }
        out
    }

    fn tag(&self, kind: &str, value: &str) -> String {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(kind.as_bytes());
        h.update(&[0]);
        h.update(value.as_bytes());
        let hex = crate::certificate::hex_encode(&h.finalize().as_bytes()[..3]);
        format!("{kind}-{hex}")
    }

    fn ipv4_pseudonym(&self, ip: Ipv4Addr) -> String {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() {
            return ip.to_string();
        }
        let o = ip.octets();
        let class = if ip.is_private() {
            "private"
        } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
            "cgnat"
        } else if ip.is_link_local() {
            "linklocal"
        } else if ip.is_multicast() {
            "multicast"
        } else {
            "public"
        };
        format!("<{}>", self.tag(&format!("ip4.{class}"), &ip.to_string()))
    }

    fn ipv6_pseudonym(&self, ip: Ipv6Addr) -> String {
        if ip.is_loopback() || ip.is_unspecified() {
            return ip.to_string();
        }
        if let Some(v4) = ip.to_ipv4_mapped() {
            return format!("::ffff:{}", self.ipv4_pseudonym(v4));
        }
        let seg0 = ip.segments()[0];
        let class = if (seg0 & 0xfe00) == 0xfc00 {
            "ula"
        } else if (seg0 & 0xffc0) == 0xfe80 {
            "linklocal"
        } else if ip.is_multicast() {
            "multicast"
        } else {
            "global"
        };
        format!("<{}>", self.tag(&format!("ip6.{class}"), &ip.to_string()))
    }

    /// Remove key material, secret-looking values and credentials from free
    /// text, and replace IP and MAC addresses with pseudonyms.
    pub fn scrub_text(&self, input: &str) -> String {
        let p = patterns();
        let s = p.url_userinfo.replace_all(input, "${1}<redacted>@");
        let s = p.url_query.replace_all(&s, "${1}?<redacted>");
        let s = p.secret_kv.replace_all(&s, |c: &Captures| {
            let v = &c[3];
            let q = if v.starts_with('"') {
                "\""
            } else if v.starts_with('\'') {
                "'"
            } else {
                ""
            };
            format!("{}{}{q}{REDACTED}{q}", &c[1], &c[2])
        });
        let s = p.bearer.replace_all(&s, "${1} <redacted>");
        let s = self.scrub_names(&s);
        let s = p.home.replace_all(&s, |c: &Captures| {
            format!("{}<{}>", &c[1], self.tag("user", &c[2]))
        });
        let s = p.dns_domains.replace_all(&s, |c: &Captures| {
            let doms: Vec<String> = c[2]
                .split_whitespace()
                .map(|d| {
                    let bare = d.trim_start_matches('~');
                    if bare == "." || bare.is_empty() {
                        d.to_string()
                    } else {
                        let tilde = if d.starts_with('~') { "~" } else { "" };
                        format!(
                            "{tilde}<{}>",
                            self.tag("domain", &bare.to_ascii_lowercase())
                        )
                    }
                })
                .collect();
            format!("{}{}", &c[1], doms.join(" "))
        });
        let s = p.byte_array.replace_all(&s, "[<redacted:bytes>]");
        let s = self.scrub_mnemonics(&s);
        let s = p.mac.replace_all(&s, |c: &Captures| {
            format!("<{}>", self.tag("mac", &c[0].to_ascii_lowercase()))
        });
        let s = self.scrub_ipv6(&s);
        let s = p
            .ipv4
            .replace_all(&s, |c: &Captures| match c[0].parse::<Ipv4Addr>() {
                Ok(ip) => self.ipv4_pseudonym(ip),
                Err(_) => c[0].to_string(),
            });
        let s = p.hex.replace_all(&s, |c: &Captures| {
            format!(
                "<hex{}:{}>",
                c[0].len() / 2,
                self.tag("hex", &c[0].to_ascii_lowercase())
            )
        });
        let s = p.b64.replace_all(&s, |c: &Captures| {
            let t = &c[0];
            let digit = t.bytes().any(|b| b.is_ascii_digit());
            let upper = t.bytes().any(|b| b.is_ascii_uppercase());
            let lower = t.bytes().any(|b| b.is_ascii_lowercase());
            let alpha = upper || lower;
            // An absolute path (`/run/user/1000/yipd/yip.sock`), not a key:
            // several short segments, none of base64's `+` or `=`.
            let path_like = t.starts_with('/')
                && t.matches('/').count() >= 2
                && !t.contains(['+', '='])
                && t.split('/').all(|seg| seg.len() < 24);
            if path_like {
                return t.to_string();
            }
            // Random key material mixes digits and both cases; long tokens of
            // 40+ alphanumerics are treated as opaque whatever their case.
            if (digit && upper && lower) || (t.len() >= 40 && digit && alpha) {
                "<redacted:token>".to_string()
            } else {
                t.to_string()
            }
        });
        s.into_owned()
    }

    fn scrub_ipv6(&self, s: &str) -> String {
        let p = patterns();
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for m in p.ipv6_candidate.find_iter(s) {
            let (start, end) = (m.start(), m.end());
            let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
            let after_ok = end == bytes.len() || !is_word_byte(bytes[end]);
            if !(before_ok && after_ok) {
                continue;
            }
            // Trailing ':' or '.' belongs to the sentence, not the address.
            let cand = m.as_str().trim_end_matches('.');
            let cand = if cand.ends_with(':') && !cand.ends_with("::") {
                &cand[..cand.len() - 1]
            } else {
                cand
            };
            if let Ok(ip) = cand.parse::<Ipv6Addr>() {
                out.push_str(&s[last..start]);
                out.push_str(&self.ipv6_pseudonym(ip));
                last = start + cand.len();
            }
        }
        out.push_str(&s[last..]);
        out
    }

    /// Replace runs of 12 or more BIP39 English words (a recovery phrase).
    fn scrub_mnemonics(&self, s: &str) -> String {
        let p = patterns();
        let words: Vec<_> = p.word.find_iter(s).collect();
        let mut spans = Vec::new();
        let mut i = 0;
        while i < words.len() {
            let mut j = i;
            while j < words.len()
                && bip39::Language::English
                    .find_word(&words[j].as_str().to_ascii_lowercase())
                    .is_some()
                && (j == i || s[words[j - 1].end()..words[j].start()].trim().is_empty())
            {
                j += 1;
            }
            if j - i >= 12 {
                spans.push((words[i].start(), words[j - 1].end()));
                i = j;
            } else {
                i += 1;
            }
        }
        if spans.is_empty() {
            return s.to_string();
        }
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for (a, b) in spans {
            out.push_str(&s[last..a]);
            out.push_str("<redacted:mnemonic>");
            last = b;
        }
        out.push_str(&s[last..]);
        out
    }

    /// Redact a yipd `key=value` config. Comments are dropped, `[peer]`
    /// headers kept, allowlisted values scrubbed, every other value replaced.
    /// Values of non-allowlisted keys are added to `secrets`.
    pub fn redact_yipd_config(&self, text: &str, secrets: &mut SecretSet) -> String {
        let allow: BTreeSet<&str> = YIPD_CONFIG_ALLOW.iter().copied().collect();
        let mut out = String::with_capacity(text.len());
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                out.push('\n');
                continue;
            }
            if line.starts_with('#') || line.starts_with(';') {
                out.push_str("# <comment removed>\n");
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                out.push_str(&self.scrub_text(line));
                out.push('\n');
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                out.push_str("<redacted line>\n");
                continue;
            };
            let lkey = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            let key = safe_key(&lkey);
            if allow.contains(lkey.as_str()) {
                out.push_str(&format!("{key}={}\n", self.scrub_text(val)));
            } else {
                // Unknown keys may hold secrets too: remember every value.
                secrets.add(val);
                out.push_str(&format!("{key}={REDACTED}\n"));
            }
        }
        out
    }

    /// Redact JSON: keys not in `allow` (at any depth) get `"<redacted>"`;
    /// kept strings are scrubbed. Values under other keys go to `secrets`.
    pub fn redact_json(&self, v: &Value, allow: &[&str], secrets: &mut SecretSet) -> Value {
        match v {
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, val) in map {
                    if allow.contains(&k.as_str()) {
                        out.insert(k.clone(), self.redact_json(val, allow, secrets));
                    } else {
                        secrets.add_json(val);
                        out.insert(safe_key(k), Value::String(REDACTED.to_string()));
                    }
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(
                a.iter()
                    .map(|x| self.redact_json(x, allow, secrets))
                    .collect(),
            ),
            Value::String(s) => Value::String(self.scrub_text(s)),
            other => other.clone(),
        }
    }
}

/// Secret values to search for in the finished bundle, in every encoding we
/// know of (as written, lower/upper case, base64 of the decoded bytes, and
/// the `[1,2,3]` byte-array form yipd uses for keys in JSON).
#[derive(Default)]
pub struct SecretSet {
    needles: BTreeSet<String>,
}

impl std::fmt::Debug for SecretSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretSet({} needles)", self.needles.len())
    }
}

impl SecretSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.needles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// Add a value that may be secret (an unknown key's value). Values
    /// shorter than 8 characters are ignored: they would match innocent text.
    pub fn add(&mut self, value: &str) {
        let v = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        if v.len() < 8 {
            return;
        }
        self.add_secret(v);
    }

    /// Add the value of a known secret field, however short: it is removed
    /// wherever it appears, even if that also hits innocent text.
    pub fn add_secret(&mut self, value: &str) {
        let v = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        if v.is_empty() {
            return;
        }
        self.needles.insert(v.to_string());
        self.needles.insert(v.to_ascii_lowercase());
        self.needles.insert(v.to_ascii_uppercase());
        if v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(bytes) = crate::certificate::hex_decode(v) {
                let std = base64::engine::general_purpose::STANDARD.encode(&bytes);
                let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
                self.needles.insert(std.trim_end_matches('=').to_string());
                self.needles.insert(url);
                let arr = bytes
                    .iter()
                    .map(|b| b.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                self.needles.insert(arr);
            }
        }
    }

    /// Add every string under a secret-looking key (`*private*`, `*secret*`,
    /// `*psk*`, `*ticket*`, `*token*`, `*seed*`, `*password*`), at any depth:
    /// for state and key files referenced from the config.
    pub fn add_secret_fields(&mut self, v: &Value) {
        let secretish = |k: &str| {
            let k = k.to_ascii_lowercase();
            !k.contains("public")
                && [
                    "private", "secret", "psk", "ticket", "token", "seed", "password", "passwd",
                ]
                .iter()
                .any(|w| k.contains(w))
        };
        match v {
            Value::Object(m) => {
                for (k, val) in m {
                    if secretish(k) {
                        match val {
                            Value::String(s) => self.add_secret(s),
                            other => self.add_json(other),
                        }
                    } else {
                        self.add_secret_fields(val);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| self.add_secret_fields(x)),
            _ => {}
        }
    }

    fn add_json(&mut self, v: &Value) {
        match v {
            Value::String(s) => self.add(s),
            Value::Array(a) => {
                if !a.is_empty() && a.iter().all(|x| x.as_u64().is_some_and(|n| n <= 255)) {
                    if a.len() >= 8 {
                        let joined = a
                            .iter()
                            .map(|x| x.to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        self.needles.insert(joined);
                    }
                } else {
                    a.iter().for_each(|x| self.add_json(x));
                }
            }
            Value::Object(m) => m.values().for_each(|x| self.add_json(x)),
            _ => {}
        }
    }

    /// Needles found in `haystack` (byte arrays are also matched with
    /// whitespace removed).
    pub fn find_in(&self, haystack: &str) -> Vec<String> {
        let compact: String = haystack.chars().filter(|c| !c.is_whitespace()).collect();
        self.needles
            .iter()
            .filter(|n| haystack.contains(n.as_str()) || compact.contains(n.as_str()))
            .cloned()
            .collect()
    }

    /// Remove every needle from `haystack`.
    pub fn strip(&self, haystack: &str) -> String {
        let mut s = haystack.to_string();
        // Longest first so a needle that contains another is removed whole.
        let mut needles: Vec<_> = self.needles.iter().collect();
        needles.sort_by_key(|n| std::cmp::Reverse(n.len()));
        for n in needles {
            if s.contains(n.as_str()) {
                s = s.replace(n.as_str(), "<redacted:secret>");
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Redactor {
        Redactor::with_key([7u8; 32])
    }

    #[test]
    fn scrubs_ipv4_with_stable_classed_pseudonyms() {
        let r = r();
        let out =
            r.scrub_text("peer 10.1.2.3:4433 via 10.1.2.3 and 8.8.8.8, lo 127.0.0.1 any 0.0.0.0");
        assert!(!out.contains("10.1.2.3"));
        assert!(!out.contains("8.8.8.8"));
        assert!(out.contains("127.0.0.1"));
        assert!(out.contains("0.0.0.0"));
        assert!(out.contains("<ip4.private-"));
        assert!(out.contains("<ip4.public-"));
        // Same address, same tag.
        let tags: Vec<_> = out.match_indices("<ip4.private-").collect();
        assert_eq!(tags.len(), 2);
        let a = &out[tags[0].0..tags[0].0 + 20];
        let b = &out[tags[1].0..tags[1].0 + 20];
        assert_eq!(a, b);
        // Other classes.
        assert!(r.scrub_text("100.64.1.1").contains("ip4.cgnat"));
        assert!(r.scrub_text("169.254.1.1").contains("ip4.linklocal"));
        assert!(r.scrub_text("224.0.0.251").contains("ip4.multicast"));
        assert_eq!(r.scrub_text("999.1.1.1"), "999.1.1.1");
    }

    #[test]
    fn pseudonyms_differ_between_bundles() {
        let a = Redactor::with_key([1; 32]).scrub_text("10.0.0.1");
        let b = Redactor::with_key([2; 32]).scrub_text("10.0.0.1");
        assert_ne!(a, b);
        let c = Redactor::new().scrub_text("10.0.0.1");
        assert!(c.starts_with("<ip4.private-"));
        assert!(format!("{:?}", Redactor::default()).contains("<redacted>"));
    }

    #[test]
    fn scrubs_ipv6_but_not_rust_paths_or_times() {
        let r = r();
        let out = r.scrub_text(
            "node fd87:3ce6:d206:c5f4:8559:62a1:9afa:3449, ep [2001:db8::1]:443 ll fe80::1 mc ff02::1 \
             at 14:10:47 in yipd::control and ::1 and :: mapped ::ffff:192.168.1.1 end fd00::1:",
        );
        assert!(!out.contains("fd87:3ce6"));
        assert!(!out.contains("2001:db8::1"));
        assert!(!out.contains("fe80::1"));
        assert!(!out.contains("192.168.1.1"));
        assert!(!out.contains("fd00::1"));
        assert!(out.contains("<ip6.ula-"));
        assert!(out.contains("<ip6.global-"));
        assert!(out.contains("<ip6.linklocal-"));
        assert!(out.contains("<ip6.multicast-"));
        assert!(out.contains("::ffff:<ip4.private-"));
        assert!(out.contains("14:10:47"));
        assert!(out.contains("yipd::control"));
        assert!(out.contains("::1 and :: mapped"));
    }

    #[test]
    fn scrubs_macs_hex_base64_and_byte_arrays() {
        let r = r();
        let key = "986590d0751560e38dff71028e032c0182c6de4c327b06eda5e0a476efd13eba";
        let out = r.scrub_text(&format!(
            "mac 52:54:00:AB:cd:01 key {key} b64 q2Fz9XbLmN0pQr4StUvWxYz1aBcDeFgHiJkL== arr [4,238,154,80,91,188,194,79,156,58,129,72,137,169,206,130,200]"
        ));
        assert!(!out.contains("52:54:00"));
        assert!(out.contains("<mac-"));
        assert!(!out.contains(key));
        assert!(out.contains("<hex32:hex-"));
        assert!(!out.contains("q2Fz9XbLmN0pQr4StUvWxYz1aBcDeFgHiJkL"));
        assert!(out.contains("<redacted:token>"));
        assert!(out.contains("[<redacted:bytes>]"));
        // Ordinary long identifiers and paths survive.
        let ident = "/usr/lib/systemd/system/yipd.service and some_really_long_function_name_here";
        assert_eq!(r.scrub_text(ident), ident);
        let path = "control_socket=/tmp/claude-1000/s/834548745640/scratchpad/e2e/w1/a.sock";
        assert_eq!(r.scrub_text(path), path);
        // 40+ alphanumerics with digits are opaque whatever the case.
        let tok = "yip1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9";
        assert!(!r.scrub_text(tok).contains(tok));
    }

    #[test]
    fn scrubs_secret_key_values_urls_and_bearer() {
        let r = r();
        let out = r.scrub_text(
            r#"obf_psk=abc12345 "control_ticket": "TICKETVALUE" password: hunter22 api_key='k' sid=ab pbk=cd
               https://user:pw@ctrl.example/v1?ticket=T0KEN&x=1 Authorization: Bearer eyJhbGciOi.payload.sig"#,
        );
        for leaked in [
            "abc12345",
            "TICKETVALUE",
            "hunter22",
            "'k'",
            "user:pw",
            "T0KEN",
            "eyJhbGciOi",
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked: {out}");
        }
        assert!(out.contains(r#""control_ticket": "<redacted>""#));
        assert!(out.contains("api_key='<redacted>'"));
        assert!(out.contains("https://<redacted>@ctrl.example/v1?<redacted>"));
        assert!(out.contains("Bearer <redacted>"));
    }

    #[test]
    fn scrubs_bip39_phrases_only_when_long_enough() {
        let r = r();
        let phrase =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let out = r.scrub_text(&format!("restore with: {phrase} ok"));
        assert_eq!(out, "restore with: <redacted:mnemonic> ok");
        // Short runs of ordinary words that happen to be BIP39 words survive.
        let s = "about access able";
        assert_eq!(r.scrub_text(s), s);
    }

    #[test]
    fn config_redaction_is_default_deny() {
        let r = r();
        let mut secrets = SecretSet::new();
        let cfg = "# local_private=deadbeefdeadbeefdeadbeef\n\
                   local_private=1111111111111111111111111111111111111111111111111111111111111111\n\
                   device = yip0\n\
                   brand_new_key=supersecretvalue99\n\
                   garbage line\n\
                   we!rd=x\n\
                   [peer]\n\
                   endpoint=203.0.113.9:4433\n\
                   \n";
        let out = r.redact_yipd_config(cfg, &mut secrets);
        assert!(out.contains("# <comment removed>"));
        assert!(!out.contains("deadbeef"));
        assert!(out.contains("local_private=<redacted>"));
        assert!(out.contains("device=yip0"));
        assert!(out.contains("brand_new_key=<redacted>"));
        assert!(!out.contains("supersecretvalue99"));
        assert!(out.contains("<redacted line>"));
        assert!(out.contains("<redacted>=<redacted>"));
        assert!(out.contains("[peer]"));
        assert!(out.contains("endpoint=<ip4.public-"));
        assert!(!secrets.find_in("x supersecretvalue99 y").is_empty());
    }

    #[test]
    fn json_redaction_is_default_deny_at_every_depth() {
        let r = r();
        let mut secrets = SecretSet::new();
        let v = serde_json::json!({
            "ok": true,
            "peers": [{"alias": "b", "public_key": [1,2,3,4,5,6,7,8,9], "endpoint": "10.0.0.2:1",
                       "new_field": "s3cr3tvalue", "state": "established", "rtt_ms": null}],
            "weird key!": "x",
        });
        let out = r.redact_json(&v, CONTROL_ALLOW, &mut secrets);
        let s = out.to_string();
        assert!(s.contains(r#""public_key":"<redacted>""#));
        assert!(s.contains(r#""new_field":"<redacted>""#));
        assert!(!s.contains("s3cr3tvalue"));
        assert!(!s.contains("10.0.0.2"));
        assert!(s.contains(r#""state":"established""#));
        assert!(s.contains(r#""<redacted>":"<redacted>""#));
        assert!(!secrets.find_in("1,2,3,4,5,6,7,8,9").is_empty());
        assert!(!secrets.find_in("s3cr3tvalue").is_empty());
    }

    #[test]
    fn secret_set_covers_encodings_and_strips() {
        let mut s = SecretSet::new();
        s.add("short");
        assert!(s.is_empty());
        let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        s.add(hex);
        assert!(!s.is_empty());
        assert!(s.len() >= 5);
        let b64 = base64::engine::general_purpose::STANDARD
            .encode(crate::certificate::hex_decode(hex).unwrap());
        let arr = "[0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255, 0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255]";
        assert!(!s.find_in(&hex.to_uppercase()).is_empty());
        assert!(!s.find_in(&b64).is_empty());
        assert!(!s.find_in(arr).is_empty());
        let stripped = s.strip(&format!("a {hex} b {}", hex.to_uppercase()));
        assert_eq!(stripped, "a <redacted:secret> b <redacted:secret>");
        assert!(format!("{s:?}").contains("needles"));
        // Arrays of non-bytes and nested objects recurse.
        let mut t = SecretSet::new();
        t.add_json(&serde_json::json!({"a": ["longsecretvalue", 1000], "b": [1, 2]}));
        assert!(!t.find_in("longsecretvalue").is_empty());
    }
}
