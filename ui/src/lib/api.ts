import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { decodeTicket } from './ticket';

export interface DaemonStatus {
  connected: boolean;
  overlay_ip: string | null;
  network_id: string | null;
  active_kem?: string | null;
  crypto_workers?: number;
}

export interface PeerInfo {
  /** The label shown: the operator's alias, else yipd's resolved name, else the controller's name, else a key-based name. */
  name: string;
  /** A stable id (public key in hex); empty when unknown. Addresses can repeat ("relayed"). */
  id?: string;
  /** The alias the operator set (yipd `alias`). */
  alias?: string;
  /** yipd's resolved DNS name (yipd `name`, yip #508). */
  resolved_name?: string | null;
  /** Where yipd's resolved name came from (`local_alias`, `ca_pinned`, `gossip_hint`, ...). */
  name_source?: string;
  /** The name the network's controller gave the peer (yip #596). */
  controller_name?: string;
  /** The shown name is a claim nobody vouched for (gossip hint, controller suggestion). */
  name_unverified?: boolean;
  /** yipd's resolved name when it is more than the alias in DNS-label form. */
  resolved_name_shown?: string;
  ip: string;
  /** null until measured; 0 is a real reading below 1 ms. */
  rtt_ms: number | null;
  /** null when nothing counted this peer's bytes (shown as NO DATA). */
  rx_bytes: number | null;
  tx_bytes: number | null;
  /** The path to a connected peer (direct or relayed); says nothing about a peer that is not connected. */
  direct: boolean;
  /** yipd's session state (`idle`, `handshaking`, `established`); see `peerConnected`. */
  state?: string | null;
  endpoint?: string | null;
  kem_algo?: string;
  pqc_hybrid?: boolean;
}

/**
 * Whether the peer has an established session (yipd's `state`, any case).
 * Idle, handshaking or unreported: not connected, so neither online nor
 * direct nor a relay hop. Same rule as `PeerInfo::is_connected` in Rust.
 */
export function peerConnected(peer: Pick<PeerInfo, 'state'>): boolean {
  return (peer.state ?? '').trim().toLowerCase() === 'established';
}

export interface TrayPreferences {
  close_to_tray: boolean;
  start_minimized: boolean;
  show_latency: boolean;
}

export interface MeshCertificate {
  version: number;
  member_pubkey: string;
  member_sign_pubkey: string;
  network_id: string;
  not_before: number;
  not_after: number;
  tags: [number, string][];
  ca_sig: string;
  is_revoked?: boolean;
  revocation_reason?: string;
}

/** The node certificate as yipd reports it (`cert_status`). */
export interface DaemonCertStatus {
  not_before: number;
  not_after: number;
  ttl_remaining_secs: number;
  renewal_threshold_secs: number;
  is_threshold_ca: boolean;
  renewal_in_progress: boolean;
  renewals: number;
  last_renewal_error: string | null;
  cert_save_error: string | null;
}

/**
 * Certificate state from yipd. The app has no CA of its own: when yipd cannot
 * be asked, `available` is false and `error` says why.
 */
export interface CertificateInfo {
  available: boolean;
  error: string | null;
  status: DaemonCertStatus | null;
  renewal_progress: number;
  is_due_for_renewal: boolean;
  is_expired: boolean;
}

/** yipd's answer to `cert_renew`; the renewal runs in the background. */
export interface CertRenewResult {
  renewed: boolean;
  message: string;
  new_not_after: number | null;
}

export type SplitMode = 'Exclude' | 'Include';

export type DaitaMode =
  | 'Disabled'
  | 'LowOverhead'
  | 'Balanced'
  | 'MaxResilience'
  | 'Off'
  | 'Conservative'
  | 'Aggressive';

export interface DaitaConfig {
  mode: DaitaMode;
  padding_enabled: boolean;
  cover_traffic_enabled: boolean;
  custom_buckets: number[];
  cover_interval_ms?: number | null;
  max_burst_packets: number;
  max_jitter_ms: number;
}

export interface DaitaStats {
  active_mode: DaitaMode;
  authentic_packets: number;
  authentic_bytes: number;
  padding_bytes: number;
  cover_packets: number;
  cover_bytes: number;
  overhead_percent: number;
  current_burst_jitter_ms: number;
}

export interface DaitaShapingResult {
  raw_len: number;
  padded_len: number;
  padding_bytes: number;
  bucket: number;
  overhead_pct: number;
}

/** `Unmeasured`: no RTT yet (null); 0 is a real reading below 1 ms. */
export type LatencyCategory = 'Optimal' | 'Normal' | 'Elevated' | 'Unmeasured';

export interface TopologyNode {
  id: string;
  label: string;
  ip: string;
  is_self: boolean;
  is_relay: boolean;
  /** null until measured; 0 is a real reading below 1 ms. */
  rtt_ms: number | null;
  kem_algo: string;
  /** null when nothing counted the node's bytes (the local node, a mobile peer sharing the tunnel's counters). */
  rx_bytes: number | null;
  tx_bytes: number | null;
  /** The peer has an established session; always true for the local node. */
  connected?: boolean;
  /** Where yipd's name for the peer comes from. */
  name_source?: string | null;
  /** The label is a name the peer chose itself or the controller only suggested. */
  name_unverified?: boolean;
}

export interface TopologyLink {
  source: string;
  target: string;
  /** Direct path to a connected peer; false when relayed or not connected. */
  direct: boolean;
  /** The peer has an established session. */
  connected?: boolean;
  /** null until measured; 0 is a real reading below 1 ms. */
  rtt_ms: number | null;
  latency_category: LatencyCategory;
}

export interface MeshTopologyGraph {
  nodes: TopologyNode[];
  links: TopologyLink[];
  total_peers: number;
  /** Connected peers over a direct path. */
  direct_peers: number;
  /** Connected peers over a relay. */
  relay_peers: number;
  /** Peers without an established session. */
  unconnected_peers?: number;
  /** null until a peer is measured; 0 is below 1 ms. */
  avg_rtt_ms: number | null;
}

export type NatType =
  | 'Unknown'
  | 'DirectPublic'
  | 'FullCone'
  | 'RestrictedCone'
  | 'PortRestricted'
  | 'Symmetric';

export type PortMappingProtocol = 'None' | 'Upnp' | 'NatPmp' | 'Pcp';

export interface PortMappingStatus {
  protocol: PortMappingProtocol;
  external_port: number | null;
  internal_port: number;
  lease_duration_secs: number;
  active: boolean;
}

export type IceCandidateType = 'Host' | 'Srflx' | 'Prflx' | 'Relay';

export interface IceCandidate {
  id: string;
  candidate_type: IceCandidateType;
  endpoint: string;
  protocol: string;
  priority: number;
  /** Measured STUN round trip; null when not measured. */
  rtt_ms: number | null;
  selected: boolean;
}

/** A real RFC 5389 binding probe from the app's own socket. */
export interface NatTraversalReport {
  stun_server: string;
  nat_type: NatType;
  external_ip: string | null;
  local_endpoint: string;
  /** Not tested by a binding request: null. */
  hairpinning: boolean | null;
  ipv6_direct: boolean | null;
  candidates: IceCandidate[];
  probe_timestamp: string;
  notes: string[];
}

export interface SplitTunnelConfig {
  enabled: boolean;
  mode: SplitMode;
  cidrs: string[];
  domains: string[];
  apps: string[];
}

export interface BypassStats {
  bypassed_packets: number;
  bypassed_bytes: number;
  overlay_routed_packets: number;
  overlay_routed_bytes: number;
  active_excluded_apps: number;
  active_excluded_cidrs: number;
  active_excluded_domains: number;
}

export type FecMode = 'Adaptive' | 'Off' | 'Low' | 'HostileWan' | 'Hostile';

export interface FecConfig {
  mode: FecMode;
  redundancy_pct: number;
  data_shards: number;
  parity_shards: number;
  adaptive_scaling: boolean;
  max_burst_recovery: number;
}

export type PacketSlotStatus =
  | 'DataIntact'
  | 'DataRecovered'
  | 'DataUnrecoverable'
  | 'ParityIntact'
  | 'ParityLost';

export interface FecSimulationResult {
  total_shards: number;
  data_shards: number;
  parity_shards: number;
  dropped_count: number;
  recovered_count: number;
  unrecoverable_count: number;
  recovery_successful: boolean;
  loss_ratio_pct: number;
  effective_goodput_pct: number;
  packet_slots: PacketSlotStatus[];
}

export type DnsProtocol = 'DoH' | 'DoT' | 'PlainUdp';

export type DohProvider = 'Cloudflare' | 'Quad9' | 'Mullvad' | { Custom: string };

export interface UpstreamDns {
  server: string;
  protocol: DnsProtocol;
  port: number;
}

export interface DnsRecord {
  name: string;
  record_type: string;
  value: string;
  ttl_secs: number;
}

export interface MagicDnsConfig {
  enabled: boolean;
  magic_domain: string;
  search_domains: string[];
  upstreams: UpstreamDns[];
  doh_provider: DohProvider;
  route_all_dns: boolean;
  mdns_enabled?: boolean;
  records: DnsRecord[];
}

export interface DnsResolutionResult {
  query: string;
  resolved_ips: string[];
  resolver_type: string;
  /** The peer's measured tunnel RTT for a mesh peer answer, else null. */
  latency_ms: number | null;
  dnssec_authenticated: boolean;
  authority: string;
  /** For a mesh peer answer: where yipd's name for it comes from. */
  name_source?: string | null;
  /** The peer's shown name is unverified (as in the peer list). */
  name_unverified?: boolean;
  /** Other peers answer to the queried name too. */
  name_conflict?: boolean;
}

/** Which secrets a profile holds; their values never reach the web view. */
export interface ProfileSecrets {
  local_private_key: boolean;
  member_signing_key: boolean;
  obfuscation_key: boolean;
  control_ticket: boolean;
  control_signing_key: boolean;
}

export interface Profile {
  /** Present on profiles from the app; ignored when sent back. */
  secrets?: ProfileSecrets;
  id: string;
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  split_tunnel?: SplitTunnelConfig;
  daita_config?: DaitaConfig;
  fec_config?: FecConfig;
  magic_dns?: MagicDnsConfig;
  endpoint?: string;
  assigned_ip?: string;
  daita_enabled?: boolean;
  auto_connect?: boolean;
  certificate?: MeshCertificate;
  ca_server?: string;
  ca_root_pubkey?: string;
  /** Peer-directory node ID set by the mobile apps (#114); kept unchanged. */
  directory_node_id?: string | null;
  created_at?: string;
  updated_at?: string;
  mnemonic_backup?: MnemonicBackupStatus | null;
  crypto_workers?: number;
  device_name?: string | null;
  mdns_enabled?: boolean;
  relays?: string[];
}

export interface MnemonicGenerationResult {
  phrase: string;
  words: string[];
  word_count: number;
  entropy_hex: string;
  node_ed25519_pubkey: string;
  node_mlkem768_pubkey_fingerprint: string;
  overlay_ipv6: string;
  checksum_valid: boolean;
}

export interface MnemonicValidationResult {
  valid: boolean;
  word_count: number;
  error?: string | null;
  checksum_valid: boolean;
  derived_ipv6?: string | null;
  derived_pubkey?: string | null;
}

export interface QuizQuestion {
  slot: number;
  options: string[];
  correct_word: string;
}

export interface BackupQuiz {
  questions: QuizQuestion[];
}

export interface MnemonicBackupStatus {
  profile_id: string;
  backed_up: boolean;
  verified_at: string | null;
  fingerprint: string;
}

export interface NodeRestoreResult {
  success: boolean;
  profile_id: string;
  profile_name: string;
  network_id: string;
  overlay_ipv6: string;
  /** Hash of the restored public keys. */
  fingerprint: string;
  /** Invalid settings sections reset to defaults (display-safe). */
  reset_settings: string[];
}

/** What a backup would restore, shown before anything changes. */
export interface ProfileSetting {
  field: string;
  value: string;
  /** The uncut (still escaped) value, when `value` was cut. */
  full_value?: string;
}

export interface ProfileDifference {
  field: string;
  current: string;
  backup: string;
  full_current?: string;
  full_backup?: string;
}

export interface ExistingProfileInfo {
  profile_name: string;
  /** Empty when the existing profile holds no keys. */
  fingerprint: string;
  same_keys: boolean;
  /** Settings that differ from the backup's. */
  differences: ProfileDifference[];
  /** Hash of the existing profile as previewed: passed back on restore. */
  profile_hash: string;
  /** Keys or settings differ: restoring needs explicit confirmation. */
  needs_confirmation: boolean;
}

export interface KeyBackupPreview {
  profile_id: string;
  profile_name: string;
  network_id: string;
  fingerprint: string;
  created_at: string;
  /** Everything in the backup that affects traffic or trust. */
  settings: ProfileSetting[];
  /** Hash of the exact file text previewed: passed back on restore. */
  backup_hash: string;
  /** Set when a profile with the same id already exists. */
  existing: ExistingProfileInfo | null;
  /** Other profiles (different id) with the same name or network ID. */
  similar_profiles: SimilarProfile[];
  /** Invalid sections that the restore resets; the keys still restore. */
  reset_settings: string[];
  /** Sealed fields this version does not know and drops. */
  unknown_fields: string[];
  /** Secrets besides the private keys, by name (never shown). */
  extra_secrets: string[];
}

/** A profile with a different id that shares the backup's name or network. */
export interface SimilarProfile {
  profile_name: string;
  same_name: boolean;
  same_network: boolean;
}

/** Largest backup file the app reads, in bytes (matches the Rust side). */
export const MAX_BACKUP_BYTES = 256 * 1024;

/** A sealed key backup file (keys sealed under the recovery phrase). */
export interface KeyBackupFile {
  file_name: string;
  contents: string;
  fingerprint: string;
  network_id: string;
}

/** Outcome of saving a split-tunnel policy. */
export interface SplitTunnelUpdate {
  profile: Profile;
  applied: boolean;
  message: string;
}

export interface FecCounters {
  transmitted_symbols: number;
  recovered_packets: number;
  unrecoverable_burst_drops: number;
  data_symbols?: number;
  parity_symbols?: number;
  current_redundancy_pct?: number;
}

export interface RouteEntry {
  prefix: string;
  next_hop: string;
  peer_name: string;
  direct: boolean;
  mtu: number;
  margin: number;
  metric: number;
}

export interface JitterHistogram {
  buckets: [string, number][];
  p50_ms: number;
  p90_ms: number;
  p99_ms: number;
  jitter_ms: number;
  /** How many RTT samples the figures come from; 0 means no data. */
  sample_count?: number;
}

export interface TelemetrySnapshot {
  /** null until a rate is measured between two counter readings (NO DATA), never 0. */
  down_mbps: number | null;
  up_mbps: number | null;
  fec_recovery_rate: number;
  /** null until a peer is measured; 0 is below 1 ms. */
  avg_rtt_ms: number | null;
  /** Throughput history; null is an unmeasured sample, drawn as a gap. */
  sparkline_samples: (number | null)[];
  fec_counters?: FecCounters;
  routes?: RouteEntry[];
  histogram?: JitterHistogram;
  active_kem?: string;
  pqc_handshakes?: number;
  hybrid_security_bits?: number;
  bypass_stats?: BypassStats;
  daita_stats?: DaitaStats;
  clean_loss_pct?: number | null;
  crypto_workers?: number;
}

export type AuditLevel = 'INFO' | 'WARN' | 'SEC_CRIT';

export type AuditEventType =
  | 'KEM_RENEGOTIATION'
  | 'EPOCH_ROTATION'
  | 'FROST_CERT_UPDATE'
  | 'ANTI_REPLAY_ALERT'
  | 'PCAP_EXPORT'
  | 'KEYLOG_EXPORT';

export interface AuditLogEntry {
  id: string;
  timestamp_ms: number;
  level: AuditLevel;
  event_type: AuditEventType;
  peer_id: string;
  peer_name?: string | null;
  /** null when the event reported no epoch (shown as a dash). */
  epoch: number | null;
  kem_algo: string;
  summary: string;
  details: any;
}

export interface PeerCryptoStatus {
  peer: string;
  node_addr?: string | null;
  endpoint?: string | null;
  session_state: string;
  cipher_suite: string;
  current_epoch?: number | null;
  current_epoch_age_secs?: number | null;
  next_epoch?: number | null;
  previous_epoch?: number | null;
  rekey_in_flight: boolean;
  send_counter?: number | null;
  replay_floor?: number | null;
  replay_latest?: number | null;
  last_accepted_init_tai64n?: number | null;
}

// In-browser mock fallback state for testing and browser preview
let mockConnected = true;
let mockActiveProfileId = 'femboy-core';
// Set by any switch: until then, `__YIP_PREVIEW_NO_ACTIVE_PROFILE__` makes
// the preview start with no saved active profile.
let mockSwitchedSinceLoad = false;

let mockProfiles: Profile[] = [
  {
    id: 'femboy-core',
    name: 'femboy-mesh',
    network_id: 'femboy-mesh-primary',
    route_mode: 'MeshOnly',
    split_tunnel: {
      enabled: false,
      mode: 'Exclude',
      cidrs: ['192.168.1.0/24', '10.0.0.0/8'],
      domains: ['*.netflix.com', 'internal.lan'],
      apps: ['steam', 'discord'],
    },
    daita_config: {
      mode: 'Balanced',
      padding_enabled: true,
      cover_traffic_enabled: true,
      custom_buckets: [],
      cover_interval_ms: 500,
      max_burst_packets: 2,
      max_jitter_ms: 2,
    },
    fec_config: {
      mode: 'Adaptive',
      redundancy_pct: 12,
      data_shards: 10,
      parity_shards: 2,
      adaptive_scaling: true,
      max_burst_recovery: 2,
    },
    daita_enabled: true,
    created_at: '2026-10-27T18:00:00Z',
    updated_at: '2026-10-27T18:00:00Z',
  },
  {
    id: 'lab-pqc',
    name: 'lab-quantum-net',
    network_id: 'lab-pqc-net',
    route_mode: 'SplitTunnel',
    split_tunnel: {
      enabled: true,
      mode: 'Exclude',
      cidrs: ['172.16.0.0/12'],
      domains: ['*.corp.internal'],
      apps: ['slack'],
    },
    daita_config: {
      mode: 'MaxResilience',
      padding_enabled: true,
      cover_traffic_enabled: true,
      custom_buckets: [],
      cover_interval_ms: 150,
      max_burst_packets: 4,
      max_jitter_ms: 4,
    },
    daita_enabled: true,
    created_at: '2026-10-27T18:30:00Z',
    updated_at: '2026-10-27T18:30:00Z',
  },
  {
    id: 'exit-relay',
    name: 'us-east-exit',
    network_id: 'us-east-egress',
    route_mode: 'ExitNode',
    daita_config: {
      mode: 'LowOverhead',
      padding_enabled: true,
      cover_traffic_enabled: true,
      custom_buckets: [],
      cover_interval_ms: 800,
      max_burst_packets: 1,
      max_jitter_ms: 1,
    },
    daita_enabled: true,
    created_at: '2026-10-27T19:00:00Z',
    updated_at: '2026-10-27T19:00:00Z',
  },
];

let mockPeers: PeerInfo[] = [
  {
    name: 'core-relay-us-east',
    state: 'established',
    ip: 'fd00:yip:4f9a::1',
    rtt_ms: 12.4,
    rx_bytes: 14205800,
    tx_bytes: 8430200,
    direct: false,
    kem_algo: 'ML-KEM-768',
    pqc_hybrid: true,
  },
  {
    name: 'node-tokyo-edge',
    state: 'established',
    // A name the peer claimed itself; the controller calls it otherwise.
    resolved_name: 'node-tokyo-edge',
    name_source: 'gossip_hint',
    controller_name: 'tokyo-1',
    name_unverified: true,
    ip: 'fd00:yip:4f9a::fe',
    rtt_ms: 84.1,
    rx_bytes: 924000,
    tx_bytes: 412000,
    direct: true,
    kem_algo: 'ML-KEM-768',
    pqc_hybrid: true,
  },
  {
    name: 'arch-workstation',
    state: 'established',
    ip: 'fd00:yip:4f9a::3c',
    rtt_ms: 4.2,
    rx_bytes: 48920000,
    tx_bytes: 12040000,
    direct: true,
    kem_algo: 'ML-KEM-768',
    pqc_hybrid: true,
  },
  {
    name: 'hetzner-backup-gw',
    state: 'established',
    // The operator's alias; yipd gave the DNS name a suffix.
    alias: 'hetzner-backup-gw',
    resolved_name: 'hetzner-backup-gw-2',
    name_source: 'local_alias',
    resolved_name_shown: 'hetzner-backup-gw-2',
    ip: 'fd00:yip:4f9a::89',
    rtt_ms: 28.7,
    rx_bytes: 3105000,
    tx_bytes: 1540000,
    direct: false,
    kem_algo: 'ML-KEM-512',
    pqc_hybrid: true,
  },
];

/**
 * Browser preview only: set `window.__YIP_PREVIEW_LONG_PEER_NAME__ = true`
 * to add a peer with a 63-character self-chosen name (used by the E2E
 * suite to check that the unverified marker stays visible).
 */
const LONG_PEER_NAME = 'a'.repeat(30) + '-' + 'b'.repeat(32);
function previewPeers(): PeerInfo[] {
  const long =
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_LONG_PEER_NAME__?: boolean }).__YIP_PREVIEW_LONG_PEER_NAME__ === true;
  const relayed =
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_RELAYED_PEERS__?: boolean }).__YIP_PREVIEW_RELAYED_PEERS__ === true;
  const extra: PeerInfo[] = [];
  if (relayed) {
    // Three relayed mobile peers: same "relayed" address, told apart by
    // id. One has no RTT yet, one was measured below 1 ms.
    for (const [id, rtt] of [
      ['aa01aa01', null],
      ['bb02bb02', 40],
      ['cc03cc03', 0],
    ] as const) {
      extra.push({
        name: `relayed-${id}`,
        id,
        ip: 'relayed',
        rtt_ms: rtt,
        // The tunnel's counters cover several peers: none counted per peer.
        rx_bytes: null,
        tx_bytes: null,
        direct: false,
        state: 'established',
        kem_algo: 'unknown',
        pqc_hybrid: false,
      });
    }
  }
  const unreached =
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_UNREACHED_PEER__?: boolean }).__YIP_PREVIEW_UNREACHED_PEER__ === true;
  if (unreached) {
    // A peer yipd knows but never reached: idle, no endpoint, nothing
    // measured or counted. Not online, not a relay hop.
    extra.push({
      name: 'never-reached-peer',
      id: 'dd04dd04',
      ip: 'fd00:yip:4f9a::d4',
      rtt_ms: null,
      rx_bytes: null,
      tx_bytes: null,
      direct: false,
      state: 'idle',
      endpoint: null,
      kem_algo: 'unknown',
      pqc_hybrid: false,
    });
  }
  if (!long) return [...mockPeers, ...extra];
  return [
    ...mockPeers,
    ...extra,
    {
      name: LONG_PEER_NAME,
      resolved_name: LONG_PEER_NAME,
      name_source: 'gossip_hint',
      name_unverified: true,
      ip: 'fd00:yip:4f9a::77',
      rtt_ms: 9.5,
      rx_bytes: 1000,
      tx_bytes: 1000,
      direct: true,
      state: 'established',
      kem_algo: 'ML-KEM-768',
      pqc_hybrid: true,
    },
  ];
}

const mockSparklines: number[] = [
  18, 24, 32, 28, 45, 52, 60, 58, 64, 72, 85, 78, 65, 70, 80,
  88, 92, 85, 76, 79, 84, 91, 95, 88, 82, 86, 90, 94, 92, 89
];

let mockAuditLogs: AuditLogEntry[] = [
  {
    id: 'audit-1731000000000-0001',
    timestamp_ms: Date.now() - 320000,
    level: 'INFO',
    event_type: 'KEM_RENEGOTIATION',
    peer_id: '7a8b9c0d1e2f3a4b',
    peer_name: 'core-relay-us-east',
    epoch: 1,
    kem_algo: 'ML-KEM-768 (FIPS 203)',
    summary: 'Initial post-quantum hybrid KEM handshake established',
    details: {
      cipher_suite: 'ChaCha20Poly1305-BLAKE3',
      pq_security_level: 3,
      rekey_interval_secs: 1800
    }
  },
  {
    id: 'audit-1731000000000-0002',
    timestamp_ms: Date.now() - 185000,
    level: 'INFO',
    event_type: 'EPOCH_ROTATION',
    peer_id: '7a8b9c0d1e2f3a4b',
    peer_name: 'core-relay-us-east',
    epoch: 2,
    kem_algo: 'ML-KEM-768 (FIPS 203)',
    summary: 'Forward-secrecy epoch rotation completed',
    details: {
      prev_epoch: 1,
      new_epoch: 2,
      trigger: 'scheduled_timer'
    }
  },
  {
    id: 'audit-1731000000000-0003',
    timestamp_ms: Date.now() - 42000,
    level: 'WARN',
    event_type: 'ANTI_REPLAY_ALERT',
    peer_id: '4b3c2d1e0f9a8b7c',
    peer_name: 'home-nas',
    epoch: 2,
    kem_algo: 'ML-KEM-768 (FIPS 203)',
    summary: 'Out-of-window packet rejected by sliding replay filter',
    details: {
      packet_counter: 12,
      replay_floor: 40,
      action: 'dropped'
    }
  },
  {
    id: 'audit-1731000000000-0004',
    timestamp_ms: Date.now() - 15000,
    level: 'SEC_CRIT',
    event_type: 'FROST_CERT_UPDATE',
    peer_id: 'ca-coordinator-01',
    peer_name: 'coordinator.yip.mesh',
    epoch: 2,
    kem_algo: 'ML-KEM-1024',
    summary: 'Quorum threshold signature re-enrolled (2-of-3 threshold)',
    details: {
      quorum: '2/3',
      threshold_root: 'ca-root-frost-v2'
    }
  }
];

let mockCryptoSessions: PeerCryptoStatus[] = [
  {
    peer: '7a8b9c0d1e2f3a4b',
    node_addr: 'fd00:yip:4f9a::1',
    endpoint: '198.51.100.10:443',
    session_state: 'Established',
    cipher_suite: 'ML-KEM-768+X25519-ChaCha20Poly1305',
    current_epoch: 4,
    current_epoch_age_secs: 185,
    next_epoch: 5,
    previous_epoch: 3,
    rekey_in_flight: false,
    send_counter: 14209,
    replay_floor: 14100,
    replay_latest: 14209,
    last_accepted_init_tai64n: null
  },
  {
    peer: '4b3c2d1e0f9a8b7c',
    node_addr: 'fd00:yip:4f9a::12',
    endpoint: '203.0.113.45:443',
    session_state: 'Established',
    cipher_suite: 'ML-KEM-768+X25519-ChaCha20Poly1305',
    current_epoch: 2,
    current_epoch_age_secs: 42,
    next_epoch: null,
    previous_epoch: 1,
    rekey_in_flight: false,
    send_counter: 3840,
    replay_floor: 3800,
    replay_latest: 3840,
    last_accepted_init_tai64n: null
  }
];

function inTauri(): boolean {
  return typeof window !== 'undefined' && ('__TAURI_INTERNALS__' in window || '__TAURI__' in window);
}

/**
 * True only in the browser preview: the Vite dev server (`npm run dev`, which
 * the Playwright suite uses) or a build with `VITE_YIP_PREVIEW=1`, and never
 * inside the desktop app. Only then do the in-memory demo mocks below answer;
 * a release bundle opened outside Tauri calls `invoke` and fails, showing no
 * data rather than invented data (#110). The UI shows a banner while true.
 */
export const PREVIEW_MODE: boolean =
  !inTauri() && (import.meta.env.DEV || import.meta.env.VITE_YIP_PREVIEW === '1');

/** False only in the browser preview, where the demo mocks answer instead. */
function isTauriEnvironment(): boolean {
  return !PREVIEW_MODE;
}

/**
 * Browser preview only: set `window.__YIP_PREVIEW_YIPD_OFFLINE__ = true` to
 * make the preview behave as if yipd stopped (used by the E2E suite).
 */
function previewYipdOffline(): boolean {
  return (
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_YIPD_OFFLINE__?: boolean }).__YIP_PREVIEW_YIPD_OFFLINE__ === true
  );
}

/**
 * Browser preview only: set `window.__YIP_PREVIEW_SPLIT_PUSH_FAILS__ = true`
 * to make yipd refuse split rules on a profile switch (E2E suite).
 */
function previewSplitPushFails(): boolean {
  return (
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_SPLIT_PUSH_FAILS__?: boolean }).__YIP_PREVIEW_SPLIT_PUSH_FAILS__ === true
  );
}
let mockSplitWarning: string | null = null;

/** Why yipd is not applying a profile's split rules, and which profile. */
export interface SplitPushWarning {
  profile_id: string | null;
  message: string;
}

/** What importing a network ticket would add (#115). */
export interface TicketImportPreview {
  profile_name: string;
  network_id: string;
  route_mode: string;
  /** True when the ticket carries this node's private keys. */
  has_keys: boolean;
  /** Every non-default setting the profile will hold (escaped, capped). */
  settings: ProfileSetting[];
  /** Settings beyond a normal ticket (exit gateway, DNS, ...): need confirming. */
  unusual_settings: string[];
  similar_profiles: SimilarProfile[];
  /** Hash of the exact ticket text: passed back to `importTicket`. */
  ticket_hash: string;
  needs_confirmation: boolean;
}

export async function previewTicketImport(ticket: string): Promise<TicketImportPreview> {
  if (isTauriEnvironment()) {
    return await invoke<TicketImportPreview>('preview_ticket_import', { ticket });
  }
  // E2E hook: stand in for a Rust reading that differs from decodeTicket's.
  const override = (window as unknown as { __YIP_PREVIEW_TICKET_PREVIEW__?: TicketImportPreview })
    .__YIP_PREVIEW_TICKET_PREVIEW__;
  if (override) return override;
  const t = decodeTicket(ticket);
  const similar = mockProfiles
    .filter((p) => p.name.toLowerCase() === t.name.toLowerCase() || p.network_id === t.network_id)
    .map((p) => ({
      profile_name: p.name,
      same_name: p.name.toLowerCase() === t.name.toLowerCase(),
      same_network: p.network_id === t.network_id,
    }));
  const settings: ProfileSetting[] = [];
  if (t.endpoint) settings.push({ field: 'endpoint', value: t.endpoint });
  if (t.local_private) settings.push({ field: 'private keys or tickets', value: 'present (not shown)' });
  return {
    profile_name: t.name,
    network_id: t.network_id,
    route_mode: t.route_mode,
    has_keys: !!t.local_private,
    settings,
    unusual_settings: [],
    similar_profiles: similar,
    ticket_hash: previewSealTag(ticket, ''),
    needs_confirmation: similar.length > 0,
  };
}

/**
 * Import a network ticket as a new profile, keeping its keys, certificate,
 * CA and PSK (#115). Returns the new profile's id.
 */
export async function importTicket(ticket: string, ticketHash: string, confirm = false): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('import_ticket', { ticket, ticketHash, confirm });
  }
  const preview = await previewTicketImport(ticket);
  if (preview.ticket_hash !== ticketHash) {
    throw new Error('The ticket differs from the one previewed; paste it again');
  }
  if (preview.needs_confirmation && !confirm) {
    throw new Error('A profile with this name or network ID already exists; confirm adding another');
  }
  const t = decodeTicket(ticket);
  const id = `prof-${Date.now()}`;
  mockProfiles = [
    ...mockProfiles,
    { id, name: t.name, network_id: t.network_id, route_mode: t.route_mode, endpoint: t.endpoint },
  ];
  // A ticket without keys gives a keyless profile, which cannot be backed up.
  mockBackupStatus[id] = {
    profile_id: id,
    backed_up: false,
    verified_at: null,
    fingerprint: t.local_private ? PREVIEW_FINGERPRINT : '',
  };
  return id;
}

/** Why the selected profile is not the network yipd runs, if it is not (#115). */
export async function getYipdNetworkWarning(): Promise<string | null> {
  if (isTauriEnvironment()) {
    return await invoke<string | null>('get_yipd_network_warning');
  }
  return null;
}

/** How yipd's split rules differ from the active profile's (display-safe). */
export interface SplitDrift {
  profile_id: string;
  /** Set when yipd could not say what rules it holds; yipd_* are empty then. */
  unreadable: string | null;
  yipd_enabled: boolean;
  yipd_mode: string;
  yipd_cidrs: string[];
  profile_enabled: boolean;
  profile_mode: string;
  profile_cidrs: string[];
  /** Disconnected, and yipd (still running) still applies these rules. */
  after_disconnect?: boolean;
}

/**
 * Browser preview only: set `window.__YIP_PREVIEW_CLI_SPLIT_RULES__ = true`
 * to have the mock yipd run other split rules than the active profile, as
 * after a change with the yipd CLI, until the profile's are applied.
 */
let mockCliRulesReplaced = false;
function previewCliSplitRules(): boolean {
  return (
    !mockCliRulesReplaced &&
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_CLI_SPLIT_RULES__?: boolean }).__YIP_PREVIEW_CLI_SPLIT_RULES__ === true
  );
}

/** How yipd's split rules differ from the active profile's, if they do (#115). */
export async function getSplitDrift(): Promise<SplitDrift | null> {
  if (isTauriEnvironment()) {
    return await invoke<SplitDrift | null>('get_split_drift');
  }
  if (
    (window as unknown as { __YIP_PREVIEW_SPLIT_DRIFT_FAILS__?: boolean }).__YIP_PREVIEW_SPLIT_DRIFT_FAILS__ === true
  ) {
    throw new Error('preview: get_split_drift failed');
  }
  if (!previewCliSplitRules()) return null;
  const active = mockProfiles.find((p) => p.id === mockActiveProfileId);
  return {
    profile_id: mockActiveProfileId,
    unreadable: null,
    yipd_enabled: true,
    yipd_mode: 'exclude',
    yipd_cidrs: ['0.0.0.0/0'],
    profile_enabled: active?.split_tunnel?.enabled ?? false,
    profile_mode: (active?.split_tunnel?.mode ?? 'Exclude').toLowerCase(),
    profile_cidrs: active?.split_tunnel?.cidrs ?? [],
  };
}

/** Replace yipd's split rules with the active profile's (#115). */
export async function applyActiveSplitRules(): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('apply_active_split_rules');
    return;
  }
  assertPreviewYipdOnline();
  mockCliRulesReplaced = true;
}

/** The last failed tray action, once (#115). */
export async function takeTrayError(): Promise<string | null> {
  if (isTauriEnvironment()) {
    return await invoke<string | null>('take_tray_error');
  }
  return null;
}

/** Called when a tray action fails (#115). */
export async function subscribeTrayError(onError: (message: string) => void): Promise<() => void> {
  if (!isTauriEnvironment()) {
    return () => {};
  }
  return await listen<string>('tray-error', (event) => {
    onError(event.payload);
  });
}

/** Why yipd is not applying the active profile's split rules, if it is not. */
export async function getSplitPushWarning(): Promise<SplitPushWarning | null> {
  if (isTauriEnvironment()) {
    return await invoke<SplitPushWarning | null>('get_split_push_warning');
  }
  return mockSplitWarning === null ? null : { profile_id: mockActiveProfileId, message: mockSplitWarning };
}

function assertPreviewYipdOnline() {
  if (previewYipdOffline()) {
    throw new Error('yipd is not running (preview)');
  }
}

export async function getStatus(): Promise<DaemonStatus> {
  if (isTauriEnvironment()) {
    return await invoke<DaemonStatus>('get_status');
  }
  assertPreviewYipdOnline();
  return {
    connected: mockConnected,
    overlay_ip: mockConnected ? 'fd00:yip:4f9a::2a' : null,
    network_id: mockConnected ? (mockProfiles.find(p => p.id === mockActiveProfileId)?.network_id ?? 'femboy-mesh-primary') : null,
  };
}

export async function connectProfile(profileId: string): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('connect_profile', { profileId });
    return;
  }
  assertPreviewYipdOnline();
  mockConnected = true;
  mockActiveProfileId = profileId;
  mockSwitchedSinceLoad = true;
  // A connect pushes the profile's split rules.
  mockCliRulesReplaced = true;
  if (previewSplitPushFails()) {
    mockSplitWarning =
      "yipd did not apply this network's split rules (preview: refused); split tunnel was turned off in yipd instead, so no split rules are enforced";
    throw new Error(`Switched profile, but ${mockSplitWarning}`);
  }
  mockSplitWarning = null;
}

export async function disconnect(): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('disconnect');
    return;
  }
  mockConnected = false;
}

export async function listProfiles(): Promise<Profile[]> {
  if (isTauriEnvironment()) {
    return await invoke<Profile[]>('list_profiles');
  }
  return [...mockProfiles];
}

/**
 * Why the saved networks couldn't be read, or null. Nothing is saved then.
 * Browser preview only: set `window.__YIP_PREVIEW_PROFILES_UNREADABLE__` to a
 * message (E2E suite).
 */
export async function profilesUnreadable(): Promise<string | null> {
  if (isTauriEnvironment()) {
    return await invoke<string | null>('profiles_unreadable');
  }
  return (
    (window as unknown as { __YIP_PREVIEW_PROFILES_UNREADABLE__?: string }).__YIP_PREVIEW_PROFILES_UNREADABLE__ ?? null
  );
}

/** Add a new profile; an existing id is refused (adding never replaces). */
export async function addProfile(profile: Profile): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('add_profile', { profile });
    return;
  }
  if (mockProfiles.some((p) => p.id === profile.id)) {
    throw new Error(`A profile with id ${profile.id} already exists`);
  }
  mockProfiles.push({ ...profile, created_at: new Date().toISOString(), updated_at: new Date().toISOString() });
}

export async function saveProfile(profile: Profile): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('save_profile', { profile });
    return;
  }
  const idx = mockProfiles.findIndex(p => p.id === profile.id);
  if (idx >= 0) {
    mockProfiles[idx] = { ...profile, updated_at: new Date().toISOString() };
  } else {
    mockProfiles.push({
      ...profile,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
  }
}

export async function deleteProfile(profileId: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    return await invoke<boolean>('delete_profile', { profileId });
  }
  const prevLen = mockProfiles.length;
  mockProfiles = mockProfiles.filter(p => p.id !== profileId);
  return mockProfiles.length < prevLen;
}

export async function listPeers(): Promise<PeerInfo[]> {
  if (isTauriEnvironment()) {
    return await invoke<PeerInfo[]>('list_peers');
  }
  assertPreviewYipdOnline();
  return mockConnected ? [...previewPeers()] : [];
}

function previewRoutes(): RouteEntry[] {
  const on =
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_ROUTES__?: boolean }).__YIP_PREVIEW_ROUTES__ === true;
  return on ? [...mockRoutes] : [];
}

const mockRoutes: RouteEntry[] = [
  {
    prefix: 'fd00:yip:4f9a::/64',
    next_hop: 'fd00:yip:4f9a::1',
    peer_name: 'core-relay-us-east',
    direct: false,
    mtu: 1420,
    margin: 140,
    metric: 10,
  },
  {
    prefix: 'fd00:yip:4f9a::fe/128',
    next_hop: 'fd00:yip:4f9a::fe',
    peer_name: 'node-tokyo-edge',
    direct: true,
    mtu: 1380,
    margin: 100,
    metric: 25,
  },
  {
    prefix: 'default (0.0.0.0/0)',
    next_hop: 'fd00:yip:4f9a::89',
    peer_name: 'hetzner-backup-gw',
    direct: false,
    mtu: 1280,
    margin: 0,
    metric: 50,
  },
];

export async function getTelemetry(): Promise<TelemetrySnapshot> {
  if (isTauriEnvironment()) {
    return await invoke<TelemetrySnapshot>('get_telemetry');
  }
  assertPreviewYipdOnline();

  if (!mockConnected) {
    // Not connected: nothing measured, so no rates (NO DATA) and no graph.
    return {
      down_mbps: null,
      up_mbps: null,
      fec_recovery_rate: 100.0,
      avg_rtt_ms: null,
      sparkline_samples: [],
      fec_counters: {
        transmitted_symbols: 0,
        recovered_packets: 0,
        unrecoverable_burst_drops: 0,
      },
      routes: [],
      histogram: {
        buckets: [
          ['< 5ms', 0],
          ['5-10ms', 0],
          ['10-25ms', 0],
          ['25-50ms', 0],
          ['50-100ms', 0],
          ['> 100ms', 0],
        ],
        p50_ms: 0.0,
        p90_ms: 0.0,
        p99_ms: 0.0,
        jitter_ms: 0.0,
        sample_count: 0,
      },
    };
  }

  // Simulated live jitter
  const t = Date.now() / 2000;
  const down = +(24.8 + Math.sin(t) * 3.4).toFixed(1);
  const up = +(6.2 + Math.cos(t * 1.5) * 0.9).toFixed(1);
  const rtt = +(6.2 + (Math.sin(t * 2) > 0.8 ? 1.4 : 0.0)).toFixed(1);

  // Shift sparkline
  mockSparklines.shift();
  const nextSample = Math.min(100, Math.max(10, Math.round((down / 35.0) * 100)));
  mockSparklines.push(nextSample);

  return {
    down_mbps: down,
    up_mbps: up,
    fec_recovery_rate: 100.0,
    avg_rtt_ms: rtt,
    sparkline_samples: [...mockSparklines],
    fec_counters: {
      transmitted_symbols: 1482920,
      recovered_packets: 3412,
      unrecoverable_burst_drops: 0,
    },
    // Like the app: nothing reports routes yet. The E2E suite sets
    // __YIP_PREVIEW_ROUTES__ to check the table that would show them.
    routes: previewRoutes(),
    // Like the app: nothing records RTT samples yet (yipd reports one
    // handshake round trip per peer), so there are no percentiles to show.
    histogram: {
      buckets: [
        ['< 5ms', 0],
        ['5-10ms', 0],
        ['10-25ms', 0],
        ['25-50ms', 0],
        ['50-100ms', 0],
        ['> 100ms', 0],
      ],
      p50_ms: 0.0,
      p90_ms: 0.0,
      p99_ms: 0.0,
      jitter_ms: 0.0,
      sample_count: 0,
    },
    active_kem: 'ML-KEM-768 (FIPS 203)',
    pqc_handshakes: 14,
    hybrid_security_bits: 320,
    bypass_stats: {
      bypassed_packets: 4128,
      bypassed_bytes: 5892400,
      overlay_routed_packets: 18492,
      overlay_routed_bytes: 24820100,
      active_excluded_apps: 2,
      active_excluded_cidrs: 2,
      active_excluded_domains: 2,
    },
    daita_stats: {
      active_mode: 'Balanced',
      authentic_packets: 14205,
      authentic_bytes: 18450000,
      padding_bytes: 3240000,
      cover_packets: 1250,
      cover_bytes: 640000,
      overhead_percent: 17.4,
      current_burst_jitter_ms: 2,
    },
  };
}

/** The Linux kill switch's settings as the helper saved them. */
export interface KillSwitchSettings {
  tunnel_ifname: string;
  exit_node: boolean;
  /** This host may reach private and link-local addresses outside the tunnel (not their DNS). */
  allow_lan: boolean;
  /** Forwarded traffic (containers, VMs) may reach them too. */
  allow_forward: boolean;
}

/** `yip-netguard killswitch status`: what the kernel has, and any error. */
export interface KillSwitchStatus {
  armed: boolean;
  /** The state can't be trusted (summary missing, unreadable, old or future-dated): never shown as armed. */
  unknown?: boolean;
  status: {
    nft_table: boolean;
    blocked_packets?: number | null;
  };
  saved: { config: KillSwitchSettings } | null;
  /** The saved settings are not applied yet (arming failed; the watch service retries). */
  pending?: boolean;
  /** What the kill switch holds back for now (a local-network exception waiting for the tunnel's routes). */
  warnings?: string[];
  /** Why the state cannot be trusted or shown (unreadable, old, a refused exit-node state), if so. */
  error?: string | null;
  /** When the helper wrote this summary (seconds since the Unix epoch). */
  updated_unix?: number;
}

export interface KillSwitchArmOptions {
  tunnel: string;
  exitNode: boolean;
  allowLan: boolean;
  allowForward: boolean;
  /** Run the admin helper, which asks for an administrator password. */
  admin?: boolean;
}

/** Why arming is refused for an exit node (until yipd marks its own traffic, femboyisp/yip#573). */
export const KILL_SWITCH_EXIT_NODE_REFUSED =
  "the kill switch can't be armed for an exit node yet: it needs a yip release in which yipd marks its own traffic";

/** Whether a helper refusal can be retried with the administrator password. */
export function killSwitchNeedsAdmin(error: string): boolean {
  return error.includes('needs administrator authentication');
}

/** Browser preview of the kill switch (no helper outside the desktop app). */
const mockKillSwitch: { status: KillSwitchStatus } = {
  status: {
    armed: false,
    status: { nft_table: false, blocked_packets: null },
    saved: null,
    error: null,
  },
};

/** The status to show when the state can't be read. */
export function unknownKillSwitchStatus(why: string): KillSwitchStatus {
  return {
    armed: false,
    unknown: true,
    status: { nft_table: false, blocked_packets: null },
    saved: null,
    error: why,
  };
}

function mockKillSwitchError(): string | null {
  const w = typeof window !== 'undefined' ? (window as unknown as Record<string, unknown>) : {};
  return typeof w.__yipMockKillSwitchError === 'string' ? (w.__yipMockKillSwitchError as string) : null;
}

export async function getKillSwitchStatus(): Promise<KillSwitchStatus> {
  if (isTauriEnvironment()) {
    return await invoke<KillSwitchStatus>('netguard_killswitch_status');
  }
  const w = typeof window !== 'undefined' ? (window as unknown as Record<string, unknown>) : {};
  if (typeof w.__yipMockKillSwitchUnknown === 'string') {
    return unknownKillSwitchStatus(w.__yipMockKillSwitchUnknown as string);
  }
  // Tests: armed elsewhere (by the helper or another window) with these settings.
  const armedElsewhere = w.__yipMockKillSwitchArmedWith as KillSwitchSettings | undefined;
  if (armedElsewhere && typeof armedElsewhere === 'object') {
    return {
      armed: true,
      status: { nft_table: true, blocked_packets: 0 },
      saved: { config: armedElsewhere },
      error: null,
    };
  }
  return { ...mockKillSwitch.status, error: mockKillSwitchError() ?? mockKillSwitch.status.error };
}

export async function armKillSwitch(opts: KillSwitchArmOptions): Promise<{ warnings: string[] }> {
  if (isTauriEnvironment()) {
    // The helper refuses an exit node too; this saves the password prompt.
    if (opts.exitNode) throw new Error(KILL_SWITCH_EXIT_NODE_REFUSED);
    return await invoke<{ warnings: string[] }>('netguard_killswitch_arm', {
      tunnel: opts.tunnel,
      exitNode: opts.exitNode,
      allowLan: opts.allowLan,
      allowForward: opts.allowForward,
      admin: opts.admin ?? false,
    });
  }
  if (opts.exitNode) throw new Error(KILL_SWITCH_EXIT_NODE_REFUSED);
  if (typeof window !== 'undefined') {
    // Tests read what the card sent.
    (window as unknown as Record<string, unknown>).__yipLastKillSwitchArm = { ...opts };
  }
  mockKillSwitch.status = {
    armed: true,
    status: { nft_table: true, blocked_packets: 0 },
    saved: {
      config: {
        tunnel_ifname: opts.tunnel,
        exit_node: opts.exitNode,
        allow_lan: opts.allowLan,
        allow_forward: opts.allowForward,
      },
    },
    error: null,
  };
  return { warnings: [] };
}

export async function disarmKillSwitch(): Promise<{ warnings: string[] }> {
  if (isTauriEnvironment()) {
    return await invoke<{ warnings: string[] }>('netguard_killswitch_disarm');
  }
  mockKillSwitch.status = {
    armed: false,
    status: { nft_table: false, blocked_packets: null },
    saved: null,
    error: null,
  };
  return { warnings: [] };
}

export async function exportDiagnostics(): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('export_diagnostics');
  }

  const status = await getStatus();
  const peers = await listPeers();
  const telemetry = await getTelemetry();

  const bundle = {
    client_version: '0.3.0',
    app: 'yip',
    timestamp: new Date().toISOString(),
    os: typeof navigator !== 'undefined' ? navigator.platform : 'linux',
    status,
    telemetry,
    peers,
  };

  return JSON.stringify(bundle, null, 2);
}

export async function checkCertificate(): Promise<CertificateInfo> {
  if (isTauriEnvironment()) {
    return await invoke<CertificateInfo>('check_certificate');
  }
  assertPreviewYipdOnline();

  // Browser preview: yipd answered without certificate details (E2E).
  if (
    typeof window !== 'undefined' &&
    (window as unknown as { __YIP_PREVIEW_CERT_NO_DETAILS__?: boolean }).__YIP_PREVIEW_CERT_NO_DETAILS__ === true
  ) {
    return {
      available: true,
      error: null,
      status: null,
      renewal_progress: 0,
      is_due_for_renewal: false,
      is_expired: false,
    };
  }

  // Browser preview (no Tauri, no yipd): demo values only.
  const now = Math.floor(Date.now() / 1000);
  const status: DaemonCertStatus = {
    not_before: now - 3600,
    not_after: now + 82800,
    ttl_remaining_secs: 82800,
    renewal_threshold_secs: Math.floor(86400 * 0.7),
    is_threshold_ca: false,
    renewal_in_progress: false,
    renewals: 0,
    last_renewal_error: null,
    cert_save_error: null,
  };
  return {
    available: true,
    error: null,
    status,
    renewal_progress: (3600 / 86400) * 100,
    is_due_for_renewal: false,
    is_expired: false,
  };
}

export async function renewCertificate(): Promise<CertRenewResult> {
  if (isTauriEnvironment()) {
    return await invoke<CertRenewResult>('renew_certificate');
  }
  return { renewed: false, message: 'certificate renewal started', new_not_after: null };
}

export async function setCryptoWorkers(workers: number): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('set_crypto_workers', { workers });
  }
}

export async function deriveNodeIpv6(publicKeyHex: string): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('derive_node_ipv6', { publicKeyHex });
  }
  const hex = publicKeyHex.trim().replace(/^0x/, '');
  const prefix = hex.slice(0, 4) || 'beef';
  const suffix = hex.slice(-4) || 'cafe';
  return `fd00:yip:4f9a:${prefix}::${suffix}`;
}

let mockTrayPreferences: TrayPreferences = {
  close_to_tray: true,
  start_minimized: false,
  show_latency: true,
};

export async function getTrayPreferences(): Promise<TrayPreferences> {
  if (isTauriEnvironment()) {
    return await invoke<TrayPreferences>('get_tray_preferences');
  }
  return { ...mockTrayPreferences };
}

export async function setTrayPreferences(
  preferences: TrayPreferences
): Promise<TrayPreferences> {
  if (isTauriEnvironment()) {
    return await invoke<TrayPreferences>('set_tray_preferences', {
      preferences,
    });
  }
  mockTrayPreferences = { ...preferences };
  return { ...mockTrayPreferences };
}

export async function updateTrayMenu(): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke('update_tray_menu');
  }
}

export async function getSplitTunnelConfig(
  profileId: string
): Promise<SplitTunnelConfig> {
  if (isTauriEnvironment()) {
    return await invoke<SplitTunnelConfig>('get_split_tunnel_config', {
      profileId,
    });
  }
  const prof = mockProfiles.find((p) => p.id === profileId);
  return (
    prof?.split_tunnel ?? {
      enabled: false,
      mode: 'Exclude',
      cidrs: [],
      domains: [],
      apps: [],
    }
  );
}

export async function updateSplitTunnelConfig(
  profileId: string,
  config: SplitTunnelConfig
): Promise<SplitTunnelUpdate> {
  if (isTauriEnvironment()) {
    return await invoke<SplitTunnelUpdate>('update_split_tunnel_config', {
      profileId,
      config,
    });
  }
  const prof = mockProfiles.find((p) => p.id === profileId);
  if (!prof) {
    throw new Error(`Profile ${profileId} not found`);
  }
  prof.split_tunnel = { ...config };
  return {
    profile: { ...prof },
    applied: false,
    message: 'Saved to profile, not applied: browser preview has no yipd',
  };
}

export async function evaluateSplitRoute(
  profileId: string,
  ip?: string,
  domain?: string,
  app?: string
): Promise<boolean> {
  if (isTauriEnvironment()) {
    return await invoke<boolean>('evaluate_split_route', {
      profileId,
      ip: ip || null,
      domain: domain || null,
      app: app || null,
    });
  }

  const prof = mockProfiles.find((p) => p.id === profileId);
  const cfg = prof?.split_tunnel;
  if (!cfg || !cfg.enabled) {
    return true;
  }

  let matched = false;

  if (ip) {
    const trimmedIp = ip.trim();
    for (const cidr of cfg.cidrs) {
      const base = cidr.split('/')[0].trim();
      if (trimmedIp === base || trimmedIp.startsWith(base.slice(0, base.lastIndexOf('.')))) {
        matched = true;
        break;
      }
    }
  }

  if (!matched && domain) {
    const trimmedDom = domain.trim().toLowerCase();
    for (let pattern of cfg.domains) {
      pattern = pattern.trim().toLowerCase();
      if (pattern.startsWith('*.')) {
        pattern = pattern.slice(2);
      } else if (pattern.startsWith('.')) {
        pattern = pattern.slice(1);
      }
      if (trimmedDom === pattern || trimmedDom.endsWith('.' + pattern)) {
        matched = true;
        break;
      }
    }
  }

  if (!matched && app) {
    const targetApp = app.trim().toLowerCase();
    for (const pattern of cfg.apps) {
      const p = pattern.trim().toLowerCase();
      if (targetApp === p || targetApp.endsWith('/' + p) || targetApp.endsWith('\\' + p) || p.endsWith('/' + targetApp)) {
        matched = true;
        break;
      }
    }
  }

  return cfg.mode === 'Exclude' ? !matched : matched;
}

export async function getDaitaConfig(profileId: string): Promise<DaitaConfig> {
  if (isTauriEnvironment()) {
    return await invoke<DaitaConfig>('get_daita_config', { profileId });
  }
  const prof = mockProfiles.find((p) => p.id === profileId);
  return (
    prof?.daita_config ?? {
      mode: 'Balanced',
      padding_enabled: true,
      cover_traffic_enabled: true,
      custom_buckets: [],
      cover_interval_ms: 500,
      max_burst_packets: 2,
      max_jitter_ms: 2,
    }
  );
}

export async function updateDaitaConfig(
  profileId: string,
  config: DaitaConfig
): Promise<Profile> {
  if (isTauriEnvironment()) {
    return await invoke<Profile>('update_daita_config', { profileId, config });
  }
  const prof = mockProfiles.find((p) => p.id === profileId);
  if (!prof) {
    throw new Error(`Profile ${profileId} not found`);
  }
  prof.daita_config = { ...config };
  prof.daita_enabled = config.mode !== 'Disabled';
  return { ...prof };
}

export async function simulateDaitaShaping(
  profileId: string,
  rawPacketLen: number
): Promise<DaitaShapingResult> {
  if (isTauriEnvironment()) {
    return await invoke<DaitaShapingResult>('simulate_daita_shaping', {
      profileId,
      rawPacketLen,
    });
  }

  const prof = mockProfiles.find((p) => p.id === profileId);
  const cfg = prof?.daita_config ?? {
    mode: 'Balanced',
    padding_enabled: true,
    cover_traffic_enabled: true,
    custom_buckets: [],
    cover_interval_ms: 500,
    max_burst_packets: 2,
    max_jitter_ms: 2,
  };

  if (!cfg.padding_enabled || cfg.mode === 'Disabled') {
    return {
      raw_len: rawPacketLen,
      padded_len: rawPacketLen,
      padding_bytes: 0,
      bucket: rawPacketLen,
      overhead_pct: 0,
    };
  }

  const buckets =
    cfg.custom_buckets.length > 0
      ? cfg.custom_buckets
      : cfg.mode === 'LowOverhead'
      ? [256, 1024, 1420]
      : cfg.mode === 'MaxResilience'
      ? [512, 1420]
      : [256, 512, 1024, 1420];

  let target = 1420;
  for (const b of buckets) {
    if (b >= rawPacketLen) {
      target = b;
      break;
    }
  }
  const padded = Math.min(1420, Math.max(rawPacketLen, target));
  const padding = padded - rawPacketLen;
  const overhead = rawPacketLen > 0 ? (padding / rawPacketLen) * 100 : 0;

  return {
    raw_len: rawPacketLen,
    padded_len: padded,
    padding_bytes: padding,
    bucket: padded,
    overhead_pct: +overhead.toFixed(1),
  };
}

export async function getMeshTopology(): Promise<MeshTopologyGraph> {
  if (isTauriEnvironment()) {
    return await invoke<MeshTopologyGraph>('get_mesh_topology');
  }

  const selfNode: TopologyNode = {
    id: 'node-self',
    label: mockProfiles.find((p) => p.id === mockActiveProfileId)?.name ?? 'femboy-mesh',
    ip: mockConnected ? 'fd00:yip:4f9a::2a' : '::/128',
    is_self: true,
    is_relay: false,
    rtt_ms: null,
    kem_algo: 'ML-KEM-768',
    // Like the app: nothing counts the local node's bytes (NO DATA, not 0 B).
    rx_bytes: null,
    tx_bytes: null,
    connected: true,
  };

  if (!mockConnected) {
    return {
      nodes: [selfNode],
      links: [],
      total_peers: 0,
      direct_peers: 0,
      relay_peers: 0,
      unconnected_peers: 0,
      avg_rtt_ms: null,
    };
  }

  const nodes: TopologyNode[] = [selfNode];
  const links: TopologyLink[] = [];
  let directPeers = 0;
  let relayPeers = 0;
  let unconnectedPeers = 0;
  let totalRtt = 0;
  let measured = 0;

  for (const peer of previewPeers()) {
    // By the peer's id, like the app: addresses can repeat ("relayed").
    const peerId = `node-${(peer.id || peer.ip).replace(/[:.]/g, '-')}`;
    // Like the app: a peer without a session is neither direct nor relayed.
    const connected = peerConnected(peer);
    const direct = connected && peer.direct;
    if (!connected) {
      unconnectedPeers++;
    } else if (direct) {
      directPeers++;
    } else {
      relayPeers++;
    }
    // An unmeasured peer (null) does not pull the average down.
    if (peer.rtt_ms !== null) {
      totalRtt += peer.rtt_ms;
      measured++;
    }

    nodes.push({
      id: peerId,
      label: peer.name,
      ip: peer.ip,
      is_self: false,
      is_relay: connected && !peer.direct,
      rtt_ms: peer.rtt_ms,
      kem_algo: peer.kem_algo ?? 'ML-KEM-768',
      rx_bytes: peer.rx_bytes,
      tx_bytes: peer.tx_bytes,
      connected,
      name_source: peer.name_source ?? null,
      name_unverified: peer.name_unverified ?? false,
    });

    const cat: LatencyCategory = latencyCategoryOf(peer.rtt_ms);

    links.push({
      source: 'node-self',
      target: peerId,
      direct,
      connected,
      rtt_ms: peer.rtt_ms,
      latency_category: cat,
    });
  }

  const avgRtt = measured > 0 ? +(totalRtt / measured).toFixed(1) : null;

  return {
    nodes,
    links,
    total_peers: previewPeers().length,
    direct_peers: directPeers,
    relay_peers: relayPeers,
    unconnected_peers: unconnectedPeers,
    avg_rtt_ms: avgRtt,
  };
}

export async function getFecConfig(profileId: string): Promise<FecConfig> {
  if (isTauriEnvironment()) {
    return await invoke<FecConfig>('get_fec_config', { profileId });
  }

  const profile = mockProfiles.find((p) => p.id === profileId);
  return (
    profile?.fec_config ?? {
      mode: 'Adaptive',
      redundancy_pct: 12,
      data_shards: 10,
      parity_shards: 2,
      adaptive_scaling: true,
      max_burst_recovery: 2,
    }
  );
}

export async function updateFecConfig(
  profileId: string,
  config: FecConfig
): Promise<Profile> {
  if (isTauriEnvironment()) {
    return await invoke<Profile>('update_fec_config', { profileId, config });
  }

  const profile = mockProfiles.find((p) => p.id === profileId);
  if (!profile) {
    throw new Error(`Profile ${profileId} not found`);
  }
  profile.fec_config = { ...config };
  return { ...profile };
}

export async function simulateFecLoss(
  dataShards: number,
  parityShards: number,
  droppedIndices: number[]
): Promise<FecSimulationResult> {
  if (isTauriEnvironment()) {
    return await invoke<FecSimulationResult>('simulate_fec_loss', {
      dataShards,
      parityShards,
      droppedIndices,
    });
  }

  const k = Math.max(1, dataShards);
  const m = parityShards;
  const n = k + m;
  const droppedSet = new Set(droppedIndices.filter((idx) => idx < n));
  const droppedCount = droppedSet.size;
  const recoverySuccessful = droppedCount <= m;

  let recoveredCount = 0;
  let unrecoverableCount = 0;
  const packetSlots: PacketSlotStatus[] = [];

  for (let i = 0; i < n; i++) {
    const isData = i < k;
    const isDropped = droppedSet.has(i);

    let status: PacketSlotStatus;
    if (isData) {
      if (isDropped) {
        if (recoverySuccessful) {
          recoveredCount++;
          status = 'DataRecovered';
        } else {
          unrecoverableCount++;
          status = 'DataUnrecoverable';
        }
      } else {
        status = 'DataIntact';
      }
    } else if (isDropped) {
      status = 'ParityLost';
    } else {
      status = 'ParityIntact';
    }
    packetSlots.push(status);
  }

  const lossRatioPct = n > 0 ? +((droppedCount / n) * 100).toFixed(1) : 0;
  const deliveredData = recoverySuccessful ? k : Math.max(0, k - unrecoverableCount);
  const effectiveGoodputPct = n > 0 ? +((deliveredData / n) * 100).toFixed(1) : 0;

  return {
    total_shards: n,
    data_shards: k,
    parity_shards: m,
    dropped_count: droppedCount,
    recovered_count: recoveredCount,
    unrecoverable_count: unrecoverableCount,
    recovery_successful: recoverySuccessful,
    loss_ratio_pct: lossRatioPct,
    effective_goodput_pct: effectiveGoodputPct,
    packet_slots: packetSlots,
  };
}

let mockNatReport: NatTraversalReport | null = null;

/** The last real STUN probe, or null if none ran. */
export async function getNatStatus(): Promise<NatTraversalReport | null> {
  if (isTauriEnvironment()) {
    return await invoke<NatTraversalReport | null>('get_nat_status');
  }
  return mockNatReport ? { ...mockNatReport } : null;
}

/** Run a real STUN binding probe against `stunServer` (required). */
export async function runStunProbe(stunServer: string): Promise<NatTraversalReport> {
  if (isTauriEnvironment()) {
    return await invoke<NatTraversalReport>('run_stun_probe', { stunServer });
  }
  if (!stunServer.trim()) {
    throw new Error('Enter a STUN server (host:port) to probe');
  }
  // Preview only: documentation addresses (RFC 5737), clearly not a real probe.
  mockNatReport = {
    stun_server: stunServer.trim(),
    nat_type: 'Unknown',
    external_ip: '203.0.113.10',
    local_endpoint: '192.0.2.10:50000',
    hairpinning: null,
    ipv6_direct: null,
    candidates: [
      { id: 'host-v4', candidate_type: 'Host', endpoint: '192.0.2.10:50000', protocol: 'UDP', priority: 2130706431, rtt_ms: null, selected: false },
      { id: 'srflx-v4', candidate_type: 'Srflx', endpoint: '203.0.113.10:50000', protocol: 'UDP', priority: 1694498815, rtt_ms: 12.5, selected: false },
    ],
    probe_timestamp: new Date().toISOString(),
    notes: ['Browser preview: demo data, no packet was sent.'],
  };
  return { ...mockNatReport };
}

let mockDnsConfig: MagicDnsConfig = {
  enabled: true,
  magic_domain: 'yip',
  search_domains: ['yip', 'femboy.mesh'],
  upstreams: [
    { server: '1.1.1.1', protocol: 'DoH', port: 443 },
    { server: '9.9.9.9', protocol: 'DoH', port: 443 },
  ],
  doh_provider: 'Cloudflare',
  route_all_dns: true,
  mdns_enabled: false,
  records: [],
};
const defaultMockDnsConfig: MagicDnsConfig = { ...mockDnsConfig };

export async function getDnsConfig(profileId?: string): Promise<MagicDnsConfig> {
  if (isTauriEnvironment()) {
    return await invoke<MagicDnsConfig>('get_dns_config', { profileId });
  }
  return { ...(mockProfiles.find((p) => p.id === profileId)?.magic_dns ?? defaultMockDnsConfig) };
}

export async function updateDnsConfig(
  profileId: string,
  config: MagicDnsConfig
): Promise<Profile> {
  if (isTauriEnvironment()) {
    return await invoke<Profile>('update_dns_config', { profileId, config });
  }
  mockDnsConfig = { ...config };
  const prof = mockProfiles.find((p) => p.id === profileId) ?? mockProfiles[0];
  prof.magic_dns = { ...config };
  // As yip-core does.
  if (config.mdns_enabled !== undefined) prof.mdns_enabled = config.mdns_enabled;
  return { ...prof };
}

/**
 * A measured RTT for display: "<1 ms" below one millisecond (yipd and the
 * mobile engine count whole milliseconds, so 0 is a real reading); null
 * when not measured.
 */
export function formatRtt(ms: number | null | undefined, digits = 1): string | null {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return null;
  return ms < 1 ? '<1 ms' : `${ms.toFixed(digits)} ms`;
}

/** The latency category of a reading; null (not measured) is its own. */
export function latencyCategoryOf(ms: number | null | undefined): LatencyCategory {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'Unmeasured';
  return ms < 15 ? 'Optimal' : ms <= 50 ? 'Normal' : 'Elevated';
}

export function sanitizeDnsLabel(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63)
    .replace(/-+$/g, '');
  return cleaned || 'device';
}

export async function renameProfileDevice(
  profileId: string,
  deviceName: string
): Promise<Profile> {
  if (isTauriEnvironment()) {
    return await invoke<Profile>('rename_profile_device', { profileId, deviceName });
  }
  const prof = mockProfiles.find((p) => p.id === profileId) ?? mockProfiles[0];
  prof.device_name = sanitizeDnsLabel(deviceName);
  return { ...prof };
}

export async function setProfileMdns(
  profileId: string,
  enabled: boolean
): Promise<Profile> {
  if (isTauriEnvironment()) {
    return await invoke<Profile>('set_profile_mdns', { profileId, enabled });
  }
  const prof = mockProfiles.find((p) => p.id === profileId) ?? mockProfiles[0];
  prof.mdns_enabled = enabled;
  if (prof.magic_dns) {
    prof.magic_dns = { ...prof.magic_dns, mdns_enabled: enabled };
  }
  return { ...prof };
}

export async function resolveDnsQuery(
  query: string,
  profileId?: string
): Promise<DnsResolutionResult> {
  if (isTauriEnvironment()) {
    return await invoke<DnsResolutionResult>('resolve_dns_query', { query, profileId });
  }

  const clean = query.trim().replace(/\.$/, '').toLowerCase();

  if (mockDnsConfig.enabled) {
    for (const rec of mockDnsConfig.records) {
      if (clean === rec.name.replace(/\.$/, '').toLowerCase()) {
        return {
          query,
          resolved_ips: [rec.value],
          resolver_type: 'MagicDNS Static Record',
          latency_ms: null,
          dnssec_authenticated: false,
          authority: `local-authority:${mockDnsConfig.magic_domain}`,
        };
      }
    }

    // Mesh peers, as yip-core matches them: yipd's resolved name first,
    // then the alias, the controller's name and the shown name.
    const label = clean.endsWith('.yip') ? clean.slice(0, -4).split('.')[0] : clean;
    const is = (n?: string | null) => !!n && n.toLowerCase() === label;
    const answering = previewPeers().filter(
      (p) => is(p.resolved_name) || is(p.alias) || is(p.controller_name) || is(p.name)
    );
    // Which name matched decides the shown name and its marker.
    const VOUCHED = ['local_alias', 'ca_pinned', 'controller_cert'];
    type Hit = { peer: PeerInfo; name: string; source: string | null; unverified: boolean };
    const byResolved = previewPeers().find((p) => is(p.resolved_name));
    const byAlias = answering.find((p) => is(p.alias));
    const byController = answering.find((p) => is(p.controller_name));
    const byName = answering.find((p) => is(p.name));
    const hit: Hit | undefined = byResolved
      ? {
          peer: byResolved,
          name: byResolved.resolved_name!,
          source: byResolved.name_source ?? null,
          unverified: !VOUCHED.includes(byResolved.name_source ?? ''),
        }
      : byAlias
        ? { peer: byAlias, name: byAlias.alias!, source: 'local_alias', unverified: false }
        : byController
          ? { peer: byController, name: byController.controller_name!, source: 'controller_name', unverified: true }
          : byName
            ? { peer: byName, name: byName.name, source: null, unverified: false }
            : undefined;
    if (hit && (clean === label || clean.endsWith('.yip'))) {
      return {
        query,
        resolved_ips: [hit.peer.ip],
        resolver_type: 'MagicDNS Peer Direct',
        latency_ms: hit.peer.rtt_ms,
        dnssec_authenticated: false,
        authority: `mesh-node:${hit.name}`,
        name_source: hit.source,
        name_unverified: hit.unverified,
        name_conflict: answering.length > 1,
      };
    }
  }

  // Not a mesh name: the system's DNS answers it (as in yip-core).
  return {
    query,
    resolved_ips: [],
    resolver_type: "Not in the mesh: answered by the system's DNS",
    latency_ms: null,
    dnssec_authenticated: false,
    authority: 'system-dns',
  };
}

const DEFAULT_MOCK_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';

let mockBackupStatus: Record<string, MnemonicBackupStatus> = {
  'femboy-core': {
    profile_id: 'femboy-core',
    backed_up: false,
    verified_at: null,
    fingerprint: '3a8f...9e21',
  },
};

export async function generateNodeMnemonic(
  passphrase?: string
): Promise<MnemonicGenerationResult> {
  if (isTauriEnvironment()) {
    return await invoke<MnemonicGenerationResult>('generate_node_mnemonic', {
      passphrase: passphrase || null,
    });
  }

  const words = DEFAULT_MOCK_MNEMONIC.split(' ');
  return {
    phrase: DEFAULT_MOCK_MNEMONIC,
    words,
    word_count: 24,
    entropy_hex: '0000000000000000000000000000000000000000000000000000000000000000',
    node_ed25519_pubkey: 'ed25519_a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    node_mlkem768_pubkey_fingerprint: 'f6b28190c4de1705',
    overlay_ipv6: 'fd00:yip:4f9a:2a11:7969:7001:abcd:0024',
    checksum_valid: true,
  };
}

export async function validateNodeMnemonic(
  phrase: string
): Promise<MnemonicValidationResult> {
  if (isTauriEnvironment()) {
    return await invoke<MnemonicValidationResult>('validate_node_mnemonic', {
      phrase,
    });
  }

  const words = phrase.trim().split(/\s+/).filter(Boolean);
  const count = words.length;

  if (count !== 12 && count !== 18 && count !== 24) {
    return {
      valid: false,
      word_count: count,
      error: `Invalid word count: ${count}. Expected 12, 18, or 24 words.`,
      checksum_valid: false,
      derived_ipv6: null,
      derived_pubkey: null,
    };
  }

  const clean = words.join(' ').toLowerCase();
  const isValidVector =
    clean === DEFAULT_MOCK_MNEMONIC ||
    clean.startsWith('abandon abandon abandon');

  if (isValidVector) {
    return {
      valid: true,
      word_count: count,
      error: null,
      checksum_valid: true,
      derived_ipv6: 'fd00:yip:4f9a:2a11:7969:7001:abcd:0024',
      derived_pubkey: 'ed25519_a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    };
  }

  return {
    valid: false,
    word_count: count,
    error: 'Checksum invalid or unrecognized word in wordlist',
    checksum_valid: false,
    derived_ipv6: null,
    derived_pubkey: null,
  };
}

export async function createMnemonicQuiz(
  phrase: string,
  questionsCount: number = 3
): Promise<BackupQuiz> {
  if (isTauriEnvironment()) {
    return await invoke<BackupQuiz>('create_mnemonic_quiz', {
      phrase,
      questionsCount,
    });
  }

  const words = phrase.trim().split(/\s+/).filter(Boolean);
  const slots = [3, 11, 19];
  const distractors = ['bullet', 'quantum', 'cipher', 'matrix', 'orbital', 'fox', 'neon', 'shield'];

  const questions: QuizQuestion[] = slots.map((slot, idx) => {
    const correct_word = words[slot - 1] || 'abandon';
    const opts = [
      correct_word,
      distractors[(idx * 2) % distractors.length],
      distractors[(idx * 2 + 1) % distractors.length],
      distractors[(idx * 2 + 2) % distractors.length],
    ].sort();

    return {
      slot,
      correct_word,
      options: opts,
    };
  });

  return { questions };
}

export async function verifyMnemonicQuiz(
  phrase: string,
  userAnswers: [number, string][]
): Promise<boolean> {
  if (isTauriEnvironment()) {
    return await invoke<boolean>('verify_mnemonic_quiz', {
      phrase,
      userAnswers,
    });
  }

  const words = phrase.trim().split(/\s+/).filter(Boolean);
  for (const [slot, ans] of userAnswers) {
    if (slot < 1 || slot > words.length) return false;
    if (words[slot - 1].toLowerCase() !== ans.trim().toLowerCase()) {
      return false;
    }
  }
  return true;
}

/** Preview only: the demo "backup file" seals nothing. */
const PREVIEW_FINGERPRINT = '00000000preview0000000000000000';

/**
 * Seal the profile's real keys under the phrase and return the backup file.
 * The backend checks the quiz answers itself; nothing is marked backed up
 * until {@link verifyKeyBackup} reopens the saved file.
 */
export async function createKeyBackup(
  profileId: string,
  phrase: string,
  quizAnswers: [number, string][],
  passphrase?: string
): Promise<KeyBackupFile> {
  if (isTauriEnvironment()) {
    return await invoke<KeyBackupFile>('create_key_backup', {
      profileId,
      phrase,
      passphrase: passphrase || null,
      quizAnswers,
    });
  }
  if (!(await verifyMnemonicQuiz(phrase, quizAnswers))) {
    throw new Error('The quiz answers do not match the recovery phrase');
  }
  const prof = mockProfiles.find((p) => p.id === profileId);
  return {
    file_name: `${prof?.name ?? 'profile'}.yipkeys`,
    contents: JSON.stringify({
      format: 'yip-key-backup',
      preview: true,
      profile_id: profileId,
      seal: previewSealTag(phrase, passphrase ?? ''),
    }),
    fingerprint: PREVIEW_FINGERPRINT,
    network_id: prof?.network_id ?? '',
  };
}

/** Reopen a saved backup file with the phrase; marks the profile backed up. */
export async function verifyKeyBackup(
  profileId: string,
  contents: string,
  phrase: string,
  passphrase?: string
): Promise<MnemonicBackupStatus> {
  if (isTauriEnvironment()) {
    return await invoke<MnemonicBackupStatus>('verify_key_backup', {
      profileId,
      contents,
      phrase,
      passphrase: passphrase || null,
    });
  }
  const parsed = parsePreviewBackup(contents);
  if (parsed.seal !== previewSealTag(phrase, passphrase ?? '')) {
    throw new Error('Cannot open the backup: wrong recovery phrase or passphrase, or the file was changed');
  }
  const status: MnemonicBackupStatus = {
    profile_id: profileId,
    backed_up: true,
    verified_at: new Date().toISOString(),
    fingerprint: PREVIEW_FINGERPRINT,
  };
  mockBackupStatus[profileId] = status;
  return status;
}

/** Restore a profile, with its real keys, from a backup file and its phrase. */
/** Browser preview only: a non-secret tag standing in for the real seal. */
function previewSealTag(phrase: string, passphrase: string): string {
  let h = 2166136261;
  for (const ch of `${phrase.trim().split(/\s+/).join(' ')}\u0000${passphrase}`) {
    h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
  }
  return h.toString(16);
}

/**
 * Preview backup files are plain JSON. `overrides` stands in for a backup
 * whose sealed profile differs from the one saved here (E2E suite).
 */
interface PreviewBackupFile {
  format?: string;
  profile_id?: string;
  seal?: string;
  overrides?: Partial<Pick<Profile, 'id' | 'name' | 'network_id' | 'endpoint' | 'relays'>>;
}

function parsePreviewBackup(contents: string): PreviewBackupFile {
  if (contents.length > MAX_BACKUP_BYTES) {
    throw new Error(`Not a yip key backup file: larger than ${MAX_BACKUP_BYTES} bytes`);
  }
  let parsed: PreviewBackupFile;
  try {
    parsed = JSON.parse(contents);
  } catch {
    throw new Error('Not a yip key backup file');
  }
  if (parsed.format !== 'yip-key-backup') {
    throw new Error('Not a yip key backup file');
  }
  return parsed;
}

/** Open a backup and show what it would restore, without changing anything. */
export async function previewKeyBackup(
  phrase: string,
  backupContents: string,
  passphrase?: string
): Promise<KeyBackupPreview> {
  if (isTauriEnvironment()) {
    return await invoke<KeyBackupPreview>('preview_key_backup', {
      phrase,
      passphrase: passphrase || null,
      backupContents,
    });
  }
  const parsed = parsePreviewBackup(backupContents);
  if (parsed.seal !== previewSealTag(phrase, passphrase ?? '')) {
    throw new Error('Cannot open the backup: wrong recovery phrase or passphrase, or the file was changed');
  }
  const { backup, existing } = previewBackupProfile(parsed);
  const differences = existing
    ? PREVIEW_SETTING_FIELDS.filter(
        (f) => JSON.stringify(existing[f] ?? null) !== JSON.stringify(backup[f] ?? null)
      ).map((f) => ({ field: f, current: previewValue(existing[f]), backup: previewValue(backup[f]) }))
    : [];
  const loose = (n: string) => n.toLowerCase().replace(/[^a-z0-9]/g, '');
  return {
    profile_id: backup.id,
    profile_name: backup.name,
    network_id: backup.network_id,
    fingerprint: PREVIEW_FINGERPRINT,
    created_at: new Date().toISOString(),
    settings: PREVIEW_SETTING_FIELDS.map((f) => ({ field: f, value: previewValue(backup[f]) })),
    backup_hash: previewSealTag(backupContents, ''),
    existing: existing
      ? {
          profile_name: existing.name,
          fingerprint: PREVIEW_FINGERPRINT,
          same_keys: true,
          differences,
          profile_hash: previewSealTag(JSON.stringify(existing), ''),
          needs_confirmation: differences.length > 0,
        }
      : null,
    similar_profiles: mockProfiles
      .filter((p) => p.id !== backup.id)
      .map((p) => ({
        profile_name: p.name,
        same_name: p.name === backup.name || (loose(backup.name) !== '' && loose(p.name) === loose(backup.name)),
        same_network: p.network_id.toLowerCase() === backup.network_id.toLowerCase(),
      }))
      .filter((s) => s.same_name || s.same_network),
    reset_settings: [],
    unknown_fields: [],
    extra_secrets: [],
  };
}

const PREVIEW_SETTING_FIELDS = ['name', 'network_id', 'endpoint', 'route_mode', 'relays'] as const;

/** Display form like the Rust side's: lists one entry per line. */
function previewValue(v: unknown): string {
  if (v === null || v === undefined) return 'none';
  if (Array.isArray(v)) return v.length === 0 ? 'none' : v.map(String).join('\n');
  return String(v);
}

function previewBackupProfile(parsed: PreviewBackupFile): { backup: Profile; existing: Profile | undefined } {
  const base = mockProfiles.find((p) => p.id === parsed.profile_id);
  const backup = {
    ...(base ?? { id: parsed.profile_id ?? '', name: 'restored', network_id: '', route_mode: 'MeshOnly' }),
    ...parsed.overrides,
  } as Profile;
  return { backup, existing: mockProfiles.find((p) => p.id === backup.id) };
}

/**
 * Restore a profile and its keys, bound to a preview: `backupHash` and
 * `existingProfileHash` come from `previewKeyBackup`, and the restore is
 * refused if the file or the existing profile changed since. A profile whose
 * keys or settings differ is replaced only with `replaceExisting`.
 */
export async function restoreNodeFromMnemonic(
  phrase: string,
  backupContents: string,
  passphrase: string | undefined,
  backupHash: string,
  existingProfileHash: string | null,
  replaceExisting = false
): Promise<NodeRestoreResult> {
  if (isTauriEnvironment()) {
    return await invoke<NodeRestoreResult>('restore_node_from_mnemonic', {
      phrase,
      passphrase: passphrase || null,
      backupContents,
      backupHash,
      existingProfileHash,
      replaceExisting,
    });
  }
  if (previewSealTag(backupContents, '') !== backupHash) {
    throw new Error('The backup file differs from the one previewed; open it again before restoring');
  }
  const parsed = parsePreviewBackup(backupContents);
  if (parsed.seal !== previewSealTag(phrase, passphrase ?? '')) {
    throw new Error('Cannot open the backup: wrong recovery phrase or passphrase, or the file was changed');
  }
  const { backup, existing } = previewBackupProfile(parsed);
  const preview = await previewKeyBackup(phrase, backupContents, passphrase);
  if ((preview.existing ? preview.existing.profile_hash : null) !== existingProfileHash) {
    throw new Error('The existing profile changed since the preview; open the backup again before restoring');
  }
  if (existing && preview.existing?.needs_confirmation && !replaceExisting) {
    throw new Error(
      `A profile with this id ("${existing.name}") already exists with different keys or settings; confirm replacing it to restore`
    );
  }
  mockProfiles = [...mockProfiles.filter((p) => p.id !== backup.id), { ...backup }];
  return {
    success: true,
    profile_id: backup.id,
    profile_name: backup.name,
    network_id: backup.network_id,
    overlay_ipv6: backup.assigned_ip ?? '',
    fingerprint: PREVIEW_FINGERPRINT,
    reset_settings: [],
  };
}

export async function getMnemonicBackupStatus(
  profileId: string
): Promise<MnemonicBackupStatus> {
  if (isTauriEnvironment()) {
    return await invoke<MnemonicBackupStatus>('get_mnemonic_backup_status', {
      profileId,
    });
  }

  // Preview profiles stand in for profiles that hold their own keys.
  return (
    mockBackupStatus[profileId] ?? {
      profile_id: profileId,
      backed_up: false,
      verified_at: null,
      fingerprint: PREVIEW_FINGERPRINT,
    }
  );
}

export async function getAuditLogs(
  level?: string | null,
  query?: string | null
): Promise<AuditLogEntry[]> {
  if (isTauriEnvironment()) {
    return await invoke<AuditLogEntry[]>('get_audit_logs', {
      level: level ?? null,
      query: query ?? null,
    });
  }

  let filtered = [...mockAuditLogs];
  if (level && level !== 'ALL') {
    filtered = filtered.filter((e) => e.level === level);
  }
  if (query && query.trim().length > 0) {
    const q = query.trim().toLowerCase();
    filtered = filtered.filter(
      (e) =>
        e.id.toLowerCase().includes(q) ||
        e.peer_id.toLowerCase().includes(q) ||
        (e.peer_name && e.peer_name.toLowerCase().includes(q)) ||
        e.summary.toLowerCase().includes(q) ||
        e.kem_algo.toLowerCase().includes(q) ||
        e.event_type.toLowerCase().includes(q)
    );
  }
  return filtered;
}

export async function recordAuditEvent(entry: AuditLogEntry): Promise<void> {
  if (isTauriEnvironment()) {
    await invoke<void>('record_audit_event', { entry });
    return;
  }
  mockAuditLogs.unshift(entry);
}

export async function exportAuditLogs(
  format: 'json' | 'csv' | string,
  level?: string | null,
  query?: string | null
): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('export_audit_logs', {
      format,
      level: level ?? null,
      query: query ?? null,
    });
  }

  const logs = await getAuditLogs(level, query);
  if (format.toLowerCase() === 'json') {
    return JSON.stringify(logs, null, 2);
  }

  // CSV
  const header = 'id,timestamp_ms,level,event_type,peer_id,peer_name,epoch,kem_algo,summary,details\r\n';
  const rows = logs.map((e) => {
    const details = typeof e.details === 'string' ? e.details : JSON.stringify(e.details);
    return `"${e.id}",${e.timestamp_ms},"${e.level}","${e.event_type}","${e.peer_id}","${e.peer_name ?? ''}",${e.epoch},"${e.kem_algo}","${e.summary.replace(/"/g, '""')}","${details.replace(/"/g, '""')}"\r\n`;
  });
  return header + rows.join('');
}

export async function exportWiresharkDissector(ports?: number[]): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('export_wireshark_dissector', { ports: ports ?? null });
  }

  const activePorts = ports && ports.length > 0 ? ports : [443, 8443];
  const portRegistrations = activePorts.map((p) => `udp_table:add(${p}, proto_yip)`).join('\n');

  return `-- Wireshark Packet Dissector for YIP Post-Quantum Overlay Tunnel Protocol
-- Automatically generated by YIP Cryptographic Audit Engine
local proto_yip = Proto("yip", "YIP Post-Quantum Overlay Protocol")

local packet_types = {
    [0] = "Handshake Init",
    [1] = "Handshake Response",
    [2] = "Data Packet",
    [3] = "Control Message",
    [4] = "Gossip Sync",
    [5] = "Decoy Traffic"
}

local f_type        = ProtoField.uint8("yip.type", "Packet Type", base.DEC, packet_types)
local f_flags       = ProtoField.uint8("yip.flags", "Flags", base.HEX)
local f_epoch       = ProtoField.uint64("yip.epoch", "Forward-Secrecy Epoch", base.DEC)
local f_nonce       = ProtoField.uint64("yip.nonce", "Anti-Replay Counter", base.DEC)
local f_sender_id   = ProtoField.bytes("yip.sender_id", "Sender Index / Peer Hash", base.SPACE)
local f_payload_len = ProtoField.uint16("yip.payload_len", "Encrypted Payload Length", base.DEC)
local f_payload     = ProtoField.bytes("yip.payload", "Encrypted Payload", base.SPACE)
local f_auth_tag    = ProtoField.bytes("yip.auth_tag", "Authentication Tag (BLAKE3/Poly1305)", base.SPACE)

proto_yip.fields = { f_type, f_flags, f_epoch, f_nonce, f_sender_id, f_payload_len, f_payload, f_auth_tag }

function proto_yip.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    if length < 28 then return end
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
    subtree:add(f_payload_len, buffer(26, 2))
    if length >= 44 then
        subtree:add(f_payload, buffer(28, length - 44))
        subtree:add(f_auth_tag, buffer(length - 16, 16))
    end
end

local udp_table = DissectorTable.get("udp.port")
if udp_table then
${portRegistrations}
end
`;
}

export async function getCryptoSessions(): Promise<PeerCryptoStatus[]> {
  if (isTauriEnvironment()) {
    return await invoke<PeerCryptoStatus[]>('get_crypto_sessions');
  }
  return [...mockCryptoSessions];
}

export async function triggerPeerRekey(peerId: string): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('trigger_peer_rekey', { peerId });
  }

  const peer = mockCryptoSessions.find((p) => p.peer === peerId);
  if (peer) {
    peer.current_epoch = (peer.current_epoch ?? 1) + 1;
    peer.current_epoch_age_secs = 0;
    peer.rekey_in_flight = false;
  }

  const logEntry: AuditLogEntry = {
    id: `audit-${Date.now()}-mock-rekey`,
    timestamp_ms: Date.now(),
    level: 'INFO',
    event_type: 'EPOCH_ROTATION',
    peer_id: peerId,
    peer_name: peerId === '7a8b9c0d1e2f3a4b' ? 'core-relay-us-east' : null,
    // Like the app: yipd's reply names no epoch or algorithm.
    epoch: null,
    kem_algo: 'unknown',
    summary: `Initiated manual rekey for peer ${peerId}`,
    details: { result: 'Handshake completed' },
  };
  mockAuditLogs.unshift(logEntry);

  return `Forward-secrecy rekey initiated for peer ${peerId}`;
}

export interface TelemetryStreamFrame {
  seq: number;
  /** null when not measured (the first frame has nothing to compare with): NO DATA. */
  down_mbps: number | null;
  up_mbps: number | null;
  /** null until yipd has recovered or lost something (shown as NO DATA). */
  fec_recovery_rate: number | null;
  /** null until a peer is measured; 0 is below 1 ms. */
  avg_rtt_ms: number | null;
  peers?: PeerInfo[] | null;
}

/** The app's tunnel state (yip-core `TunnelState`, #52). */
export type TunnelStateName = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'error';

export interface TunnelState {
  state: TunnelStateName;
  /** For `error`: what went wrong and what to do (e.g. join the `yip` group). */
  detail?: string;
}

export async function getTunnelState(): Promise<TunnelState> {
  if (isTauriEnvironment()) {
    return await invoke<TunnelState>('get_tunnel_state');
  }
  return { state: mockConnected ? 'connected' : 'disconnected' };
}

/** Follow tunnel state changes (`tunnel-state` events). No-op outside Tauri. */
export async function subscribeTunnelState(
  onState: (state: TunnelState) => void
): Promise<() => void> {
  if (!isTauriEnvironment()) {
    return () => {};
  }
  return await listen<TunnelState>('tunnel-state', (event) => {
    onState(event.payload);
  });
}

/**
 * Why the desktop link to yipd is still trying (`yip-link-retry` events),
 * e.g. "yipd is not running ...". No-op outside Tauri.
 */
export async function subscribeLinkRetry(onRetry: (reason: string) => void): Promise<() => void> {
  if (!isTauriEnvironment()) {
    return () => {};
  }
  return await listen<string>('yip-link-retry', (event) => {
    onRetry(event.payload);
  });
}

/** Whether the app is attached to yipd (or trying to be). */
export function isAttached(t: TunnelState): boolean {
  return t.state === 'connected' || t.state === 'connecting' || t.state === 'reconnecting';
}

/** What the desktop link to yipd is doing, for people. */
export function describeTunnelState(
  t: TunnelState,
  lastRetry: string | null = null
): { title: string; body: string } | null {
  const retry = lastRetry ? ` Last attempt: ${lastRetry}` : '';
  switch (t.state) {
    case 'connecting':
      return { title: 'CONNECTING TO YIPD', body: `Opening the local yipd control socket.${retry}` };
    case 'reconnecting':
      return {
        title: 'RECONNECTING TO YIPD',
        body: `The link to yipd dropped (restart or upgrade?). Retrying.${retry}`,
      };
    case 'error':
      return { title: 'CANNOT REACH YIPD', body: t.detail ?? 'Unknown error.' };
    case 'disconnected':
      return {
        title: 'DETACHED FROM YIPD',
        body: 'The app is not watching yipd. The tunnel itself keeps running under the yipd service; Connect re-attaches.',
      };
    default:
      return null;
  }
}

/**
 * Subscribe to live `yipd` telemetry frames pushed over the desktop IPC `subscribe` stream (#88).
 * Returns an unlisten function (no-op when running outside Tauri).
 */
/** The active profile's id (the one the tray and yipd use), if any. */
export async function getActiveProfileId(): Promise<string | null> {
  if (isTauriEnvironment()) {
    return await invoke<string | null>('get_active_profile_id');
  }
  const noneSaved =
    !mockSwitchedSinceLoad &&
    (window as unknown as { __YIP_PREVIEW_NO_ACTIVE_PROFILE__?: boolean }).__YIP_PREVIEW_NO_ACTIVE_PROFILE__ === true;
  if (noneSaved) return null;
  return mockProfiles.some((p) => p.id === mockActiveProfileId) ? mockActiveProfileId : null;
}

/** Calls `onChange` with the new id whenever the tray switches profile. */
export async function subscribeProfileChanged(onChange: (profileId: string) => void): Promise<() => void> {
  if (!isTauriEnvironment()) {
    return () => {};
  }
  return await listen<string>('profile-changed', (event) => {
    onChange(event.payload);
  });
}

export async function subscribeTelemetry(
  onFrame: (frame: TelemetryStreamFrame) => void
): Promise<() => void> {
  if (!isTauriEnvironment()) {
    // Browser tests only: a page that sets `__yipTestTelemetry` before it
    // loads gets `__yipFeedTelemetry`, which hands a frame to the app the
    // way yipd's stream does. Without it the preview has no stream.
    const w = window as unknown as Record<string, unknown>;
    if (w.__yipTestTelemetry === true) {
      w.__yipFeedTelemetry = onFrame;
      return () => {
        delete w.__yipFeedTelemetry;
      };
    }
    return () => {};
  }
  return await listen<TelemetryStreamFrame>('yip-telemetry', (event) => {
    onFrame(event.payload);
  });
}
