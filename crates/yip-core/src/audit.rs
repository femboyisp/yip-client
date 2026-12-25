#![forbid(unsafe_code)]

//! Cryptographic session audit trail, keylog export, PCAPng packet capture,
//! and Wireshark Lua dissector generator for YIP overlay network sessions.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Severity level for cryptographic session audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditLevel {
    Info,
    Warn,
    SecCrit,
}

impl AuditLevel {
    /// Return the canonical string identifier for the audit level.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::SecCrit => "SEC_CRIT",
        }
    }
}

impl std::fmt::Display for AuditLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for AuditLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_uppercase().as_str() {
            "INFO" => Ok(Self::Info),
            "WARN" | "WARNING" => Ok(Self::Warn),
            "SEC_CRIT" | "SECCRIT" | "CRITICAL" => Ok(Self::SecCrit),
            other => Err(format!("Unknown audit level: {other}")),
        }
    }
}

/// Category of cryptographic event recorded in the audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditEventType {
    KemRenegotiation,
    EpochRotation,
    FrostCertUpdate,
    AntiReplayAlert,
    PcapExport,
    KeylogExport,
}

impl AuditEventType {
    /// Return the canonical uppercase string code for the event type.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KemRenegotiation => "KEM_RENEGOTIATION",
            Self::EpochRotation => "EPOCH_ROTATION",
            Self::FrostCertUpdate => "FROST_CERT_UPDATE",
            Self::AntiReplayAlert => "ANTI_REPLAY_ALERT",
            Self::PcapExport => "PCAP_EXPORT",
            Self::KeylogExport => "KEYLOG_EXPORT",
        }
    }
}

impl std::fmt::Display for AuditEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// An entry in the cryptographic audit trail recording security-critical events.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditLogEntry {
    pub id: String,
    pub timestamp_ms: u64,
    pub level: AuditLevel,
    pub event_type: AuditEventType,
    pub peer_id: String,
    pub peer_name: Option<String>,
    /// The forward-secrecy epoch; `None` when the event did not report one
    /// (shown as a dash, never as a made-up 0).
    #[serde(default)]
    pub epoch: Option<u64>,
    pub kem_algo: String,
    pub summary: String,
    pub details: serde_json::Value,
}

/// In-memory bounded circular log store for cryptographic audit events.
#[derive(Debug, Clone)]
pub struct CryptoAuditStore {
    entries: VecDeque<AuditLogEntry>,
    capacity: usize,
}

impl Default for CryptoAuditStore {
    fn default() -> Self {
        Self::new(1000)
    }
}

impl CryptoAuditStore {
    /// Create a new audit store with the given capacity limit.
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(capacity.min(10_000)),
            capacity: capacity.max(1),
        }
    }

    /// Record a complete audit entry, evicting the oldest entry if capacity is reached.
    pub fn record(&mut self, entry: AuditLogEntry) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// Record an event with auto-generated ID and timestamp.
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &mut self,
        level: AuditLevel,
        event_type: AuditEventType,
        peer_id: impl Into<String>,
        peer_name: Option<String>,
        epoch: Option<u64>,
        kem_algo: impl Into<String>,
        summary: impl Into<String>,
        details: serde_json::Value,
    ) {
        let timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let id = format!("audit-{:016x}-{:04x}", timestamp_ms, self.entries.len());

        self.record(AuditLogEntry {
            id,
            timestamp_ms,
            level,
            event_type,
            peer_id: peer_id.into(),
            peer_name,
            epoch,
            kem_algo: kem_algo.into(),
            summary: summary.into(),
            details,
        });
    }

    /// Number of entries currently stored.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Capacity limit of the store.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clear all stored audit entries.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Return all audit entries in chronological order.
    pub fn entries(&self) -> Vec<AuditLogEntry> {
        self.entries.iter().cloned().collect()
    }

    /// Filter entries by level, text query, and optional minimum timestamp.
    pub fn filter(
        &self,
        level: Option<AuditLevel>,
        query: Option<&str>,
        min_ts: Option<u64>,
    ) -> Vec<AuditLogEntry> {
        let q_lower = query
            .map(|q| q.trim().to_lowercase())
            .filter(|q| !q.is_empty());

        self.entries
            .iter()
            .filter(|e| {
                if let Some(target_level) = level {
                    if e.level != target_level {
                        return false;
                    }
                }
                if let Some(min) = min_ts {
                    if e.timestamp_ms < min {
                        return false;
                    }
                }
                if let Some(ref q) = q_lower {
                    let matches_id = e.id.to_lowercase().contains(q);
                    let matches_peer = e.peer_id.to_lowercase().contains(q);
                    let matches_name = e
                        .peer_name
                        .as_ref()
                        .map(|n| n.to_lowercase().contains(q))
                        .unwrap_or(false);
                    let matches_summary = e.summary.to_lowercase().contains(q);
                    let matches_kem = e.kem_algo.to_lowercase().contains(q);
                    let matches_event = e.event_type.as_str().to_lowercase().contains(q);
                    let matches_level = e.level.as_str().to_lowercase().contains(q);

                    let matches_details = match &e.details {
                        serde_json::Value::String(s) => s.to_lowercase().contains(q),
                        other => other.to_string().to_lowercase().contains(q),
                    };

                    if !(matches_id
                        || matches_peer
                        || matches_name
                        || matches_summary
                        || matches_kem
                        || matches_event
                        || matches_level
                        || matches_details)
                    {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Export filtered entries as JSON.
    pub fn export_json(
        &self,
        level: Option<AuditLevel>,
        query: Option<&str>,
    ) -> Result<String, serde_json::Error> {
        let entries = self.filter(level, query, None);
        serde_json::to_string_pretty(&entries)
    }

    /// Export filtered entries as RFC 4180 compliant CSV.
    pub fn export_csv(&self, level: Option<AuditLevel>, query: Option<&str>) -> String {
        let entries = self.filter(level, query, None);
        let mut out = String::from(
            "id,timestamp_ms,level,event_type,peer_id,peer_name,epoch,kem_algo,summary,details\r\n",
        );

        for e in entries {
            let details_str = match &e.details {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };

            let row = format!(
                "{},{},{},{},{},{},{},{},{},{}\r\n",
                escape_csv(&e.id),
                e.timestamp_ms,
                escape_csv(e.level.as_str()),
                escape_csv(e.event_type.as_str()),
                escape_csv(&e.peer_id),
                escape_csv(e.peer_name.as_deref().unwrap_or("")),
                e.epoch.map(|n| n.to_string()).unwrap_or_default(),
                escape_csv(&e.kem_algo),
                escape_csv(&e.summary),
                escape_csv(&details_str),
            );
            out.push_str(&row);
        }

        out
    }
}

/// Helper to escape CSV fields according to RFC 4180.
fn escape_csv(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_string()
    }
}

/// Ephemeral session key entry for keylog export.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionKeyEntry {
    pub peer_id: String,
    pub peer_name: Option<String>,
    pub epoch: u64,
    pub cipher_suite: String,
    pub client_random: [u8; 32],
    pub traffic_secret: [u8; 32],
}

/// Generator for TLS SSLKEYLOGFILE and YIP session keylogs.
pub struct KeylogExporter;

impl KeylogExporter {
    /// Format session keys in SSLKEYLOGFILE standard format.
    pub fn export_sslkeylogfile(entries: &[SessionKeyEntry]) -> String {
        let mut out = String::new();
        out.push_str("# YIP SSLKEYLOGFILE Session Secret Export\r\n");
        out.push_str("# Compatible with Wireshark TLS / Forward-Secrecy Session Decryption\r\n");

        for e in entries {
            let client_rand_hex = hex_encode(&e.client_random);
            let secret_hex = hex_encode(&e.traffic_secret);
            out.push_str(&format!(
                "CLIENT_TRAFFIC_SECRET_0 {client_rand_hex} {secret_hex}\r\n"
            ));
        }

        out
    }

    /// Format session keys in YIP keylog format.
    pub fn export_yip_keylog(entries: &[SessionKeyEntry]) -> String {
        let mut out = String::new();
        out.push_str("# YIP Cryptographic Session Key Log (Forward Secrecy Ephemeral Keys)\r\n");
        out.push_str(
            "# Format: YIP_CLIENT_SESSION_KEY <peer_pubkey> <epoch> <traffic_secret_hex>\r\n",
        );

        for e in entries {
            let secret_hex = hex_encode(&e.traffic_secret);
            let name_comment = e
                .peer_name
                .as_ref()
                .map(|n| format!(" # peer={n} cipher={}", e.cipher_suite))
                .unwrap_or_default();
            out.push_str(&format!(
                "YIP_CLIENT_SESSION_KEY {} {} {}{}\r\n",
                e.peer_id, e.epoch, secret_hex, name_comment
            ));
        }

        out
    }
}

/// Exporter for the Wireshark Lua packet dissector script.
pub struct WiresharkDissectorExporter;

impl WiresharkDissectorExporter {
    /// Generate a standalone Wireshark Lua dissector script (`yip_dissector.lua`).
    pub fn generate_lua_dissector(ports: &[u16]) -> String {
        let active_ports = if ports.is_empty() {
            vec![443, 8443]
        } else {
            ports.to_vec()
        };

        let mut port_registrations = String::new();
        for p in active_ports {
            port_registrations.push_str(&format!("udp_table:add({p}, proto_yip)\n"));
        }

        format!(
            r#"-- Wireshark Packet Dissector for YIP Post-Quantum Overlay Tunnel Protocol
-- Automatically generated by YIP Cryptographic Audit Engine
-- Forbid unsafe code: strictly compliant with Wireshark Lua Dissector API

local proto_yip = Proto("yip", "YIP Post-Quantum Overlay Protocol")

local packet_types = {{
    [0] = "Handshake Init",
    [1] = "Handshake Response",
    [2] = "Data Packet",
    [3] = "Control Message",
    [4] = "Gossip Sync",
    [5] = "Decoy Traffic"
}}

local f_type        = ProtoField.uint8("yip.type", "Packet Type", base.DEC, packet_types)
local f_flags       = ProtoField.uint8("yip.flags", "Flags", base.HEX)
local f_epoch       = ProtoField.uint64("yip.epoch", "Forward-Secrecy Epoch", base.DEC)
local f_nonce       = ProtoField.uint64("yip.nonce", "Anti-Replay Counter", base.DEC)
local f_sender_id   = ProtoField.bytes("yip.sender_id", "Sender Index / Peer Hash", base.SPACE)
local f_payload_len = ProtoField.uint16("yip.payload_len", "Encrypted Payload Length", base.DEC)
local f_payload     = ProtoField.bytes("yip.payload", "Encrypted Payload", base.SPACE)
local f_auth_tag    = ProtoField.bytes("yip.auth_tag", "Authentication Tag (BLAKE3/Poly1305)", base.SPACE)

proto_yip.fields = {{
    f_type,
    f_flags,
    f_epoch,
    f_nonce,
    f_sender_id,
    f_payload_len,
    f_payload,
    f_auth_tag
}}

function proto_yip.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    if length < 28 then
        return
    end

    pinfo.cols.protocol = "YIP"

    local ptype = buffer(0, 1):uint()
    local type_str = packet_types[ptype] or string.format("Unknown (0x%02x)", ptype)
    local epoch = buffer(2, 8):uint64()
    local nonce = buffer(10, 8):uint64()

    pinfo.cols.info = string.format("[%s] Epoch=%s Nonce=%s Length=%d", type_str, tostring(epoch), tostring(nonce), length)

    local subtree = tree:add(proto_yip, buffer(), string.format("YIP Tunnel Packet (%d bytes)", length))
    subtree:add(f_type, buffer(0, 1))
    subtree:add(f_flags, buffer(1, 1))
    subtree:add(f_epoch, buffer(2, 8))
    subtree:add(f_nonce, buffer(10, 8))
    subtree:add(f_sender_id, buffer(18, 8))

    local declared_len = buffer(26, 2):uint()
    subtree:add(f_payload_len, buffer(26, 2))

    local header_len = 28
    local tag_len = 16

    if length >= header_len + tag_len then
        local payload_bytes = length - header_len - tag_len
        if payload_bytes > 0 then
            subtree:add(f_payload, buffer(header_len, payload_bytes))
        end
        subtree:add(f_auth_tag, buffer(length - tag_len, tag_len))
    elseif length > header_len then
        subtree:add(f_payload, buffer(header_len, length - header_len))
    end
end

local udp_table = DissectorTable.get("udp.port")
if udp_table then
{port_registrations}
end
"#
        )
    }
}

/// Pure Rust PCAPng packet capture builder conforming to RFC 9649.
///
/// Implemented strictly under `#![forbid(unsafe_code)]` without C dependencies.
#[derive(Debug, Clone)]
pub struct PcapngBuilder {
    buffer: Vec<u8>,
    interfaces_count: u32,
}

impl Default for PcapngBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PcapngBuilder {
    /// Create a new PCAPng builder and write the initial Section Header Block (SHB).
    pub fn new() -> Self {
        let mut builder = Self {
            buffer: Vec::new(),
            interfaces_count: 0,
        };
        builder.write_section_header_block();
        builder
    }

    /// Add an Interface Description Block (IDB).
    ///
    /// Standard link types:
    /// - 101: Raw IPv4/IPv6
    /// - 1: Ethernet (10MB)
    /// - 228: IPv4
    /// - 229: IPv6
    pub fn add_interface(&mut self, if_name: &str, link_type: u16, snap_len: u32) -> u32 {
        let interface_id = self.interfaces_count;
        self.interfaces_count += 1;

        // Block Type = 0x00000001
        let block_type: u32 = 0x00000001;
        let reserved: u16 = 0;

        // Option 2: if_name
        let mut options = Vec::new();
        if !if_name.is_empty() {
            let name_bytes = if_name.as_bytes();
            let opt_code: u16 = 2;
            let opt_len: u16 = name_bytes.len() as u16;
            options.extend_from_slice(&opt_code.to_le_bytes());
            options.extend_from_slice(&opt_len.to_le_bytes());
            options.extend_from_slice(name_bytes);
            let pad = (4 - (name_bytes.len() % 4)) % 4;
            options.extend_from_slice(&vec![0u8; pad]);
        }
        // Option 0: opt_endofopt
        if !options.is_empty() {
            options.extend_from_slice(&0u16.to_le_bytes());
            options.extend_from_slice(&0u16.to_le_bytes());
        }

        let body_len = 8 + options.len(); // link_type(2) + reserved(2) + snap_len(4) + options
        let total_len = (12 + body_len) as u32;

        self.buffer.extend_from_slice(&block_type.to_le_bytes());
        self.buffer.extend_from_slice(&total_len.to_le_bytes());
        self.buffer.extend_from_slice(&link_type.to_le_bytes());
        self.buffer.extend_from_slice(&reserved.to_le_bytes());
        self.buffer.extend_from_slice(&snap_len.to_le_bytes());
        self.buffer.extend_from_slice(&options);
        self.buffer.extend_from_slice(&total_len.to_le_bytes());

        interface_id
    }

    /// Add an Enhanced Packet Block (EPB) containing raw frame bytes.
    pub fn add_packet(&mut self, interface_id: u32, timestamp_us: u64, packet_data: &[u8]) {
        let block_type: u32 = 0x00000006;
        let ts_high = (timestamp_us >> 32) as u32;
        let ts_low = (timestamp_us & 0xFFFFFFFF) as u32;

        let cap_len = packet_data.len() as u32;
        let orig_len = cap_len;

        let pad = (4 - (packet_data.len() % 4)) % 4;
        let padded_packet_len = packet_data.len() + pad;

        // Header: block_type(4) + total_len(4) + if_id(4) + ts_high(4) + ts_low(4) + cap_len(4) + orig_len(4)
        // Data: padded_packet_len
        // Trailer: total_len(4)
        let total_len = (32 + padded_packet_len) as u32;

        self.buffer.extend_from_slice(&block_type.to_le_bytes());
        self.buffer.extend_from_slice(&total_len.to_le_bytes());
        self.buffer.extend_from_slice(&interface_id.to_le_bytes());
        self.buffer.extend_from_slice(&ts_high.to_le_bytes());
        self.buffer.extend_from_slice(&ts_low.to_le_bytes());
        self.buffer.extend_from_slice(&cap_len.to_le_bytes());
        self.buffer.extend_from_slice(&orig_len.to_le_bytes());
        self.buffer.extend_from_slice(packet_data);
        if pad > 0 {
            self.buffer.extend_from_slice(&vec![0u8; pad]);
        }
        self.buffer.extend_from_slice(&total_len.to_le_bytes());
    }

    /// Add a synthesized sanitized YIP packet frame.
    #[allow(clippy::too_many_arguments)]
    pub fn add_sanitized_yip_packet(
        &mut self,
        interface_id: u32,
        timestamp_us: u64,
        packet_type: u8,
        epoch: u64,
        nonce: u64,
        sender_id: &[u8; 8],
        payload_len: u16,
        auth_tag: &[u8; 16],
    ) {
        let mut frame = Vec::with_capacity(28 + payload_len as usize + 16);
        // Header
        frame.push(packet_type);
        frame.push(0x00); // flags
        frame.extend_from_slice(&epoch.to_le_bytes());
        frame.extend_from_slice(&nonce.to_le_bytes());
        frame.extend_from_slice(sender_id);
        frame.extend_from_slice(&payload_len.to_le_bytes());

        // Sanitized payload (deterministic filler bytes)
        for i in 0..payload_len {
            frame.push((i & 0xFF) as u8);
        }

        // Auth tag
        frame.extend_from_slice(auth_tag);

        self.add_packet(interface_id, timestamp_us, &frame);
    }

    /// Write Section Header Block (SHB) with standard byte-order magic.
    fn write_section_header_block(&mut self) {
        let block_type: u32 = 0x0A0D0D0A;
        let byte_order_magic: u32 = 0x1A2E3B4C;
        let major_version: u16 = 1;
        let minor_version: u16 = 0;
        let section_len: u64 = 0xFFFFFFFFFFFFFFFF; // unspecified length

        // Option 4: shb_userappl
        let app_name = "YIP Cryptographic Audit Capture Engine";
        let app_bytes = app_name.as_bytes();
        let mut options = Vec::new();
        let opt_code: u16 = 4;
        let opt_len: u16 = app_bytes.len() as u16;
        options.extend_from_slice(&opt_code.to_le_bytes());
        options.extend_from_slice(&opt_len.to_le_bytes());
        options.extend_from_slice(app_bytes);
        let pad = (4 - (app_bytes.len() % 4)) % 4;
        options.extend_from_slice(&vec![0u8; pad]);

        // End of options
        options.extend_from_slice(&0u16.to_le_bytes());
        options.extend_from_slice(&0u16.to_le_bytes());

        let body_len = 16 + options.len(); // magic(4) + versions(4) + section_len(8) + options
        let total_len = (12 + body_len) as u32;

        self.buffer.extend_from_slice(&block_type.to_le_bytes());
        self.buffer.extend_from_slice(&total_len.to_le_bytes());
        self.buffer
            .extend_from_slice(&byte_order_magic.to_le_bytes());
        self.buffer.extend_from_slice(&major_version.to_le_bytes());
        self.buffer.extend_from_slice(&minor_version.to_le_bytes());
        self.buffer.extend_from_slice(&section_len.to_le_bytes());
        self.buffer.extend_from_slice(&options);
        self.buffer.extend_from_slice(&total_len.to_le_bytes());
    }

    /// Consume the builder and return the serialized PCAPng file bytes.
    pub fn build(self) -> Vec<u8> {
        self.buffer
    }

    /// Generate a standard sample PCAPng capture file containing sanitized YIP packets.
    pub fn generate_sample_capture(packet_count: usize) -> Vec<u8> {
        let mut builder = Self::new();
        let if_id = builder.add_interface("yip0", 101, 65535);

        let base_ts = 1_700_000_000_000_000u64; // microsecond timestamp
        let sender_id = [0x59, 0x49, 0x50, 0x30, 0x01, 0x02, 0x03, 0x04];
        let auth_tag = [0xaa; 16];

        for i in 0..packet_count {
            let ptype = (i % 6) as u8;
            let epoch = 100 + (i / 10) as u64;
            let nonce = i as u64 + 1;
            let plen = 32 + ((i * 17) % 128) as u16;
            let ts = base_ts + (i as u64 * 50_000); // 50ms intervals

            builder.add_sanitized_yip_packet(
                if_id, ts, ptype, epoch, nonce, &sender_id, plen, &auth_tag,
            );
        }

        builder.build()
    }
}

/// Helper function to hex encode bytes.
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_store_retention_and_filter() {
        let mut store = CryptoAuditStore::new(3);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);

        store.record_event(
            AuditLevel::Info,
            AuditEventType::EpochRotation,
            "peer-1",
            Some("peer-alpha".to_string()),
            Some(1),
            "ML-KEM-768",
            "Epoch rotated to 1",
            serde_json::json!({ "reason": "timer" }),
        );
        store.record_event(
            AuditLevel::Warn,
            AuditEventType::AntiReplayAlert,
            "peer-2",
            None,
            Some(1),
            "ML-KEM-768",
            "Duplicate nonce received",
            serde_json::json!({ "nonce": 42 }),
        );
        store.record_event(
            AuditLevel::SecCrit,
            AuditEventType::FrostCertUpdate,
            "coordinator",
            Some("coordinator.mesh".to_string()),
            Some(2),
            "ML-KEM-1024",
            "FROST root certificate rotated",
            serde_json::json!({ "threshold": "2-of-3" }),
        );

        assert_eq!(store.len(), 3);

        // Filter by exact level
        let crit_entries = store.filter(Some(AuditLevel::SecCrit), None, None);
        assert_eq!(crit_entries.len(), 1);
        assert_eq!(crit_entries[0].level, AuditLevel::SecCrit);

        // Filter by text query
        let alpha_entries = store.filter(None, Some("peer-alpha"), None);
        assert_eq!(alpha_entries.len(), 1);

        // Adding a 4th entry evicts the oldest (peer-1)
        store.record_event(
            AuditLevel::Info,
            AuditEventType::PcapExport,
            "local",
            None,
            Some(2),
            "ML-KEM-768",
            "Exported PCAPng capture",
            serde_json::Value::Null,
        );
        assert_eq!(store.len(), 3);
        let alpha_after_evict = store.filter(None, Some("peer-alpha"), None);
        assert!(alpha_after_evict.is_empty());
    }

    #[test]
    fn test_audit_store_csv_and_json_export() {
        let mut store = CryptoAuditStore::new(10);
        store.record_event(
            AuditLevel::Warn,
            AuditEventType::KemRenegotiation,
            "node,special",
            Some("quoted \"name\"".to_string()),
            Some(12),
            "ML-KEM-768",
            "Summary, with comma",
            serde_json::json!({ "status": "ok" }),
        );

        let json = store.export_json(None, None).expect("json export failed");
        assert!(json.contains("KEM_RENEGOTIATION"));
        assert!(json.contains("node,special"));

        let csv = store.export_csv(None, None);
        assert!(csv.starts_with(
            "id,timestamp_ms,level,event_type,peer_id,peer_name,epoch,kem_algo,summary,details\r\n"
        ));
        assert!(csv.contains("\"node,special\""));
        assert!(csv.contains("\"quoted \"\"name\"\"\""));
        assert!(csv.contains("\"Summary, with comma\""));
    }

    #[test]
    fn test_keylog_exporter() {
        let entry = SessionKeyEntry {
            peer_id: "7a8b9c0d1e2f3a4b5c6d7e8f".to_string(),
            peer_name: Some("remote-gw".to_string()),
            epoch: 4,
            cipher_suite: "ChaCha20-Poly1305".to_string(),
            client_random: [0x11; 32],
            traffic_secret: [0x22; 32],
        };

        let sslkeylog = KeylogExporter::export_sslkeylogfile(std::slice::from_ref(&entry));
        assert!(sslkeylog.contains("CLIENT_TRAFFIC_SECRET_0"));
        assert!(
            sslkeylog.contains("1111111111111111111111111111111111111111111111111111111111111111")
        );
        assert!(
            sslkeylog.contains("2222222222222222222222222222222222222222222222222222222222222222")
        );

        let yip_keylog = KeylogExporter::export_yip_keylog(&[entry]);
        assert!(yip_keylog.contains("YIP_CLIENT_SESSION_KEY"));
        assert!(yip_keylog.contains("7a8b9c0d1e2f3a4b5c6d7e8f 4"));
        assert!(yip_keylog.contains("# peer=remote-gw"));
    }

    #[test]
    fn test_wireshark_dissector_exporter() {
        let script = WiresharkDissectorExporter::generate_lua_dissector(&[443, 8443]);
        assert!(script.contains("proto_yip = Proto(\"yip\""));
        assert!(script.contains("udp_table:add(443, proto_yip)"));
        assert!(script.contains("udp_table:add(8443, proto_yip)"));
        assert!(script.contains("f_epoch"));
        assert!(script.contains("f_nonce"));
    }

    #[test]
    fn test_pcapng_builder_structure() {
        let capture = PcapngBuilder::generate_sample_capture(5);
        assert!(capture.len() > 64);

        // Magic bytes of Section Header Block: 0x0A0D0D0A (LE: 0x0A, 0x0D, 0x0D, 0x0A)
        assert_eq!(&capture[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);

        // Byte order magic: 0x1A2E3B4C (LE: 0x4C, 0x3B, 0x2E, 0x1A)
        assert_eq!(&capture[8..12], &[0x4C, 0x3B, 0x2E, 0x1A]);

        // Total block length at [4..8] should match total block length at [len-4..len] of SHB
        let shb_len = u32::from_le_bytes(capture[4..8].try_into().unwrap()) as usize;
        let shb_len_trailer =
            u32::from_le_bytes(capture[shb_len - 4..shb_len].try_into().unwrap()) as usize;
        assert_eq!(shb_len, shb_len_trailer);

        // Next block is Interface Description Block (Type 0x00000001)
        assert_eq!(&capture[shb_len..shb_len + 4], &[0x01, 0x00, 0x00, 0x00]);
    }
}
