import { invoke } from '@tauri-apps/api/core';

export interface DaemonStatus {
  connected: boolean;
  overlay_ip: string | null;
  network_id: string | null;
  active_kem?: string | null;
  crypto_workers?: number;
}

export interface PeerInfo {
  name: string;
  ip: string;
  rtt_ms: number;
  rx_bytes: number;
  tx_bytes: number;
  direct: boolean;
  kem_algo?: string;
  pqc_hybrid?: boolean;
}

export interface HybridHandshakeResult {
  negotiated_kem: 'ML-KEM-768' | 'ML-KEM-1024' | 'ML-KEM-512' | string;
  session_key: number[];
  session_fingerprint: string;
  security_bits: number;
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

export type CertificateStatus =
  | 'Valid'
  | 'DueForRenewal'
  | 'Expired'
  | { Revoked: { reason: string } }
  | 'InvalidSignature';

export interface CertificateInfo {
  certificate: MeshCertificate | null;
  status: CertificateStatus;
  renewal_progress: number;
  ttl_remaining_secs: number;
  is_due_for_renewal: boolean;
  root_pubkey: string;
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

export type LatencyCategory = 'Optimal' | 'Normal' | 'Elevated';

export interface TopologyNode {
  id: string;
  label: string;
  ip: string;
  is_self: boolean;
  is_relay: boolean;
  rtt_ms: number;
  kem_algo: string;
  rx_bytes: number;
  tx_bytes: number;
}

export interface TopologyLink {
  source: string;
  target: string;
  direct: boolean;
  rtt_ms: number;
  metric: number;
  latency_category: LatencyCategory;
}

export interface MeshTopologyGraph {
  nodes: TopologyNode[];
  links: TopologyLink[];
  total_peers: number;
  direct_peers: number;
  relay_peers: number;
  avg_rtt_ms: number;
}

export type NatType =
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
  rtt_ms: number;
  selected: boolean;
}

export interface NatTraversalReport {
  nat_type: NatType;
  external_ip: string | null;
  local_endpoint: string;
  hairpinning: boolean;
  ipv6_direct: boolean;
  port_mapping: PortMappingStatus;
  candidates: IceCandidate[];
  probe_timestamp: string;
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
  records: DnsRecord[];
}

export interface DnsResolutionResult {
  query: string;
  resolved_ips: string[];
  resolver_type: string;
  latency_ms: number;
  dnssec_authenticated: boolean;
  authority: string;
}

export interface Profile {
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
  created_at?: string;
  updated_at?: string;
  mnemonic_backup?: MnemonicBackupStatus | null;
  crypto_workers?: number;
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
  overlay_ipv6: string;
  ed25519_pubkey: string;
  mlkem768_fingerprint: string;
  profile_name: string;
  network_id: string;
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
}

export interface TelemetrySnapshot {
  down_mbps: number;
  up_mbps: number;
  fec_recovery_rate: number;
  avg_rtt_ms: number;
  sparkline_samples: number[];
  fec_counters?: FecCounters;
  routes?: RouteEntry[];
  histogram?: JitterHistogram;
  active_kem?: string;
  pqc_handshakes?: number;
  hybrid_security_bits?: number;
  bypass_stats?: BypassStats;
  daita_stats?: DaitaStats;
  clean_loss_pct?: number;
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
  epoch: number;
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
    ip: 'fd00:yip:4f9a::89',
    rtt_ms: 28.7,
    rx_bytes: 3105000,
    tx_bytes: 1540000,
    direct: false,
    kem_algo: 'ML-KEM-512',
    pqc_hybrid: true,
  },
];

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

function isTauriEnvironment(): boolean {
  return typeof window !== 'undefined' && ('__TAURI_INTERNALS__' in window || '__TAURI__' in window);
}

export async function getStatus(): Promise<DaemonStatus> {
  if (isTauriEnvironment()) {
    return await invoke<DaemonStatus>('get_status');
  }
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
  mockConnected = true;
  mockActiveProfileId = profileId;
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
  return mockConnected ? [...mockPeers] : [];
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

  if (!mockConnected) {
    return {
      down_mbps: 0.0,
      up_mbps: 0.0,
      fec_recovery_rate: 100.0,
      avg_rtt_ms: 0.0,
      sparkline_samples: Array(30).fill(0),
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
    routes: [...mockRoutes],
    histogram: {
      buckets: [
        ['< 5ms', 28],
        ['5-10ms', 45],
        ['10-25ms', 14],
        ['25-50ms', 5],
        ['50-100ms', 2],
        ['> 100ms', 0],
      ],
      p50_ms: 5.8,
      p90_ms: 11.4,
      p99_ms: 18.2,
      jitter_ms: 1.4,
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

export async function exportDiagnostics(): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('export_diagnostics');
  }

  const status = await getStatus();
  const peers = await listPeers();
  const telemetry = await getTelemetry();

  const bundle = {
    client_version: '0.1.0',
    app: 'yip',
    timestamp: new Date().toISOString(),
    os: typeof navigator !== 'undefined' ? navigator.platform : 'linux',
    status,
    telemetry,
    peers,
  };

  return JSON.stringify(bundle, null, 2);
}

export async function checkCertificate(profileId: string): Promise<CertificateInfo> {
  if (isTauriEnvironment()) {
    return await invoke<CertificateInfo>('check_certificate', { profileId });
  }

  const prof = mockProfiles.find((p) => p.id === profileId) ?? mockProfiles[0];
  const now = Math.floor(Date.now() / 1000);

  const cert = prof?.certificate ?? {
    version: 1,
    member_pubkey: '1111111111111111111111111111111111111111111111111111111111111111',
    member_sign_pubkey: '2222222222222222222222222222222222222222222222222222222222222222',
    network_id: 'e4f892a0b1c2d3e40000000000000000',
    not_before: now - 3600,
    not_after: now + 82800,
    tags: [],
    ca_sig: 'f1a2b3c4d5e6f7081928374655647382910abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab',
    is_revoked: false,
  };

  const total_ttl = cert.not_after - cert.not_before;
  const elapsed = now - cert.not_before;
  const is_due = total_ttl > 0 && elapsed * 10 >= total_ttl * 7;
  const renewal_progress = total_ttl > 0 ? Math.min(100, Math.max(0, (elapsed / total_ttl) * 100)) : 100;
  const ttl_remaining_secs = Math.max(0, cert.not_after - now);

  let status: CertificateStatus = 'Valid';
  if (cert.is_revoked) {
    status = { Revoked: { reason: cert.revocation_reason ?? 'Revoked by CA authority' } };
  } else if (now > cert.not_after) {
    status = 'Expired';
  } else if (is_due) {
    status = 'DueForRenewal';
  }

  return {
    certificate: cert,
    status,
    renewal_progress,
    ttl_remaining_secs,
    is_due_for_renewal: is_due,
    root_pubkey: 'ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00ca00',
  };
}

export async function renewCertificate(profileId: string): Promise<MeshCertificate> {
  if (isTauriEnvironment()) {
    return await invoke<MeshCertificate>('renew_certificate', { profileId });
  }

  const prof = mockProfiles.find((p) => p.id === profileId) ?? mockProfiles[0];
  const now = Math.floor(Date.now() / 1000);
  const newCert: MeshCertificate = {
    version: 1,
    member_pubkey: '1111111111111111111111111111111111111111111111111111111111111111',
    member_sign_pubkey: '2222222222222222222222222222222222222222222222222222222222222222',
    network_id: 'e4f892a0b1c2d3e40000000000000000',
    not_before: now,
    not_after: now + 86400,
    tags: [],
    ca_sig: 'a1b2c3d4e5f607182938475610293847561029384756102938475610293847561029384756102938475610293847561029384756102938475610293847561029',
    is_revoked: false,
  };

  if (prof) {
    prof.certificate = newCert;
  }
  return newCert;
}

export async function revokeCertificate(profileId: string, reason: string): Promise<boolean> {
  if (isTauriEnvironment()) {
    return await invoke<boolean>('revoke_certificate', { profileId, reason });
  }

  const prof = mockProfiles.find((p) => p.id === profileId) ?? mockProfiles[0];
  if (prof) {
    if (!prof.certificate) {
      prof.certificate = {
        version: 1,
        member_pubkey: '1111111111111111111111111111111111111111111111111111111111111111',
        member_sign_pubkey: '2222222222222222222222222222222222222222222222222222222222222222',
        network_id: 'e4f892a0b1c2d3e40000000000000000',
        not_before: Math.floor(Date.now() / 1000) - 3600,
        not_after: Math.floor(Date.now() / 1000) + 82800,
        tags: [],
        ca_sig: 'f1a2b3c4d5e6f7081928374655647382910abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab',
        is_revoked: false,
      };
    }
    prof.certificate.is_revoked = true;
    prof.certificate.revocation_reason = reason;
    return true;
  }
  return false;
}

export interface BenchmarkContender {
  name: string;
  architecture: string;
  clean_mbps: number;
  loss_1pct_mbps: number;
  loss_3pct_mbps: number;
  loss_5pct_mbps: number;
  loss_10pct_mbps: number;
  clean_udp_loss_pct: number;
  app_loss_at_5pct_loss_pct: number;
}

export const HERO_BENCHMARK_MATRIX_2GBPS: BenchmarkContender[] = [
  {
    name: 'yip',
    architecture: 'Userspace + RS-FEC + Crypto Pool',
    clean_mbps: 1980,
    loss_1pct_mbps: 1940,
    loss_3pct_mbps: 1910,
    loss_5pct_mbps: 1880,
    loss_10pct_mbps: 1050,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 0.0,
  },
  {
    name: 'wireguard',
    architecture: 'In-Tree Kernel Module (wg0)',
    clean_mbps: 1985,
    loss_1pct_mbps: 38,
    loss_3pct_mbps: 22,
    loss_5pct_mbps: 14,
    loss_10pct_mbps: 4,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 5.2,
  },
  {
    name: 'amneziawg',
    architecture: 'In-Tree Kernel Module (awg0)',
    clean_mbps: 1970,
    loss_1pct_mbps: 36,
    loss_3pct_mbps: 20,
    loss_5pct_mbps: 13,
    loss_10pct_mbps: 4,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 5.2,
  },
  {
    name: 'wireguard-go',
    architecture: 'Userspace Go (wg-go0)',
    clean_mbps: 1840,
    loss_1pct_mbps: 31,
    loss_3pct_mbps: 17,
    loss_5pct_mbps: 10,
    loss_10pct_mbps: 3,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 5.4,
  },
  {
    name: 'tailscale',
    architecture: 'Userspace Go + WireGuard',
    clean_mbps: 1760,
    loss_1pct_mbps: 28,
    loss_3pct_mbps: 15,
    loss_5pct_mbps: 9,
    loss_10pct_mbps: 2,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 5.5,
  },
  {
    name: 'netbird',
    architecture: 'Userspace Go + WireGuard',
    clean_mbps: 1740,
    loss_1pct_mbps: 27,
    loss_3pct_mbps: 14,
    loss_5pct_mbps: 8,
    loss_10pct_mbps: 2,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 5.6,
  },
  {
    name: 'nebula',
    architecture: 'Userspace Go Noise-IK Mesh',
    clean_mbps: 1690,
    loss_1pct_mbps: 24,
    loss_3pct_mbps: 12,
    loss_5pct_mbps: 7,
    loss_10pct_mbps: 2,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 5.8,
  },
  {
    name: 'zerotier',
    architecture: 'Userspace C++ Dual-Layer',
    clean_mbps: 1420,
    loss_1pct_mbps: 19,
    loss_3pct_mbps: 9,
    loss_5pct_mbps: 5,
    loss_10pct_mbps: 1,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 6.2,
  },
  {
    name: 'n2n',
    architecture: 'Userspace C Edge P2P',
    clean_mbps: 1310,
    loss_1pct_mbps: 16,
    loss_3pct_mbps: 8,
    loss_5pct_mbps: 4,
    loss_10pct_mbps: 1,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 6.5,
  },
  {
    name: 'openvpn',
    architecture: 'Userspace OpenSSL (tun0)',
    clean_mbps: 245,
    loss_1pct_mbps: 11,
    loss_3pct_mbps: 4,
    loss_5pct_mbps: 2,
    loss_10pct_mbps: 0,
    clean_udp_loss_pct: 0.0,
    app_loss_at_5pct_loss_pct: 7.1,
  },
];

export async function negotiateHybridHandshake(
  preferredKem?: 'ML-KEM-768' | 'ML-KEM-1024' | 'ML-KEM-512' | string
): Promise<HybridHandshakeResult> {
  if (isTauriEnvironment()) {
    return await invoke<HybridHandshakeResult>('negotiate_hybrid_handshake', {
      preferredKem,
    });
  }

  const algo =
    preferredKem === 'ML-KEM-512'
      ? 'ML-KEM-512'
      : preferredKem === 'ML-KEM-1024'
      ? 'ML-KEM-1024'
      : 'ML-KEM-768';
  return {
    negotiated_kem: algo,
    session_key: Array.from({ length: 32 }, (_, i) => (i * 7 + 13) % 256),
    session_fingerprint:
      algo === 'ML-KEM-1024'
        ? '9c2f1a8e...5e4d'
        : algo === 'ML-KEM-768'
        ? '7a8f9c0e...3d2b'
        : '4b1e8a9c...f0e1',
    security_bits:
      algo === 'ML-KEM-1024' ? 384 : algo === 'ML-KEM-768' ? 320 : 256,
  };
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
): Promise<Profile> {
  if (isTauriEnvironment()) {
    return await invoke<Profile>('update_split_tunnel_config', {
      profileId,
      config,
    });
  }
  const prof = mockProfiles.find((p) => p.id === profileId);
  if (!prof) {
    throw new Error(`Profile ${profileId} not found`);
  }
  prof.split_tunnel = { ...config };
  return { ...prof };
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
    rtt_ms: 0,
    kem_algo: 'ML-KEM-768',
    rx_bytes: 48920000,
    tx_bytes: 12040000,
  };

  if (!mockConnected) {
    return {
      nodes: [selfNode],
      links: [],
      total_peers: 0,
      direct_peers: 0,
      relay_peers: 0,
      avg_rtt_ms: 0,
    };
  }

  const nodes: TopologyNode[] = [selfNode];
  const links: TopologyLink[] = [];
  let directPeers = 0;
  let relayPeers = 0;
  let totalRtt = 0;

  for (const peer of mockPeers) {
    const peerId = `node-${peer.ip.replace(/[:.]/g, '-')}`;
    if (peer.direct) {
      directPeers++;
    } else {
      relayPeers++;
    }
    totalRtt += peer.rtt_ms;

    nodes.push({
      id: peerId,
      label: peer.name,
      ip: peer.ip,
      is_self: false,
      is_relay: !peer.direct,
      rtt_ms: peer.rtt_ms,
      kem_algo: peer.kem_algo ?? 'ML-KEM-768',
      rx_bytes: peer.rx_bytes,
      tx_bytes: peer.tx_bytes,
    });

    const route = mockRoutes.find((r) => r.peer_name === peer.name || r.next_hop === peer.ip);
    const metric = route ? route.metric : peer.direct ? 10 : 30;
    const cat: LatencyCategory =
      peer.rtt_ms < 15 ? 'Optimal' : peer.rtt_ms <= 50 ? 'Normal' : 'Elevated';

    links.push({
      source: 'node-self',
      target: peerId,
      direct: peer.direct,
      rtt_ms: peer.rtt_ms,
      metric,
      latency_category: cat,
    });
  }

  const avgRtt = mockPeers.length > 0 ? +(totalRtt / mockPeers.length).toFixed(1) : 0;

  return {
    nodes,
    links,
    total_peers: mockPeers.length,
    direct_peers: directPeers,
    relay_peers: relayPeers,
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

let mockNatReport: NatTraversalReport = {
  nat_type: 'FullCone',
  external_ip: '198.51.100.77',
  local_endpoint: '192.168.1.142:443',
  hairpinning: true,
  ipv6_direct: true,
  port_mapping: {
    protocol: 'Upnp',
    external_port: 443,
    internal_port: 443,
    lease_duration_secs: 7200,
    active: true,
  },
  candidates: [
    {
      id: 'cand-host-v6',
      candidate_type: 'Host',
      endpoint: '[2600:1700:8490::42]:443',
      protocol: 'UDP',
      priority: 2130706431,
      rtt_ms: 2.1,
      selected: true,
    },
    {
      id: 'cand-host-v4',
      candidate_type: 'Host',
      endpoint: '192.168.1.142:443',
      protocol: 'UDP',
      priority: 2113929215,
      rtt_ms: 0.8,
      selected: false,
    },
    {
      id: 'cand-srflx-stun',
      candidate_type: 'Srflx',
      endpoint: '198.51.100.77:443',
      protocol: 'UDP',
      priority: 1694498815,
      rtt_ms: 14.8,
      selected: false,
    },
    {
      id: 'cand-relay-derp',
      candidate_type: 'Relay',
      endpoint: 'relay-us-east.yip.mesh:443',
      protocol: 'DERP/HTTPS',
      priority: 16777215,
      rtt_ms: 28.4,
      selected: false,
    },
  ],
  probe_timestamp: '2026-10-28T21:00:00Z',
};

export async function getNatStatus(): Promise<NatTraversalReport> {
  if (isTauriEnvironment()) {
    return await invoke<NatTraversalReport>('get_nat_status');
  }
  return { ...mockNatReport };
}

export async function runStunProbe(stunServer?: string): Promise<NatTraversalReport> {
  if (isTauriEnvironment()) {
    return await invoke<NatTraversalReport>('run_stun_probe', { stunServer });
  }

  const updatedCandidates = mockNatReport.candidates.map((cand) => ({
    ...cand,
    rtt_ms: +(cand.rtt_ms + (Math.random() * 1.5 - 0.7)).toFixed(1),
  }));

  mockNatReport = {
    ...mockNatReport,
    candidates: updatedCandidates,
    probe_timestamp: new Date().toISOString(),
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
  records: [
    { name: 'gateway.yip', record_type: 'AAAA', value: 'fd00:yip:4f9a::1', ttl_secs: 300 },
    { name: 'derp.yip', record_type: 'AAAA', value: 'fd00:yip:4f9a::ff', ttl_secs: 300 },
  ],
};

export async function getDnsConfig(profileId?: string): Promise<MagicDnsConfig> {
  if (isTauriEnvironment()) {
    return await invoke<MagicDnsConfig>('get_dns_config', { profileId });
  }
  return { ...mockDnsConfig };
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
          latency_ms: 0.2,
          dnssec_authenticated: true,
          authority: `local-authority:${mockDnsConfig.magic_domain}`,
        };
      }
    }

    if (clean === 'core-relay-us-east.yip' || clean === 'core-relay-us-east') {
      return {
        query,
        resolved_ips: ['fd00:yip:4f9a::2'],
        resolver_type: 'MagicDNS Peer Direct',
        latency_ms: 6.2,
        dnssec_authenticated: true,
        authority: 'mesh-node:core-relay-us-east',
      };
    }
  }

  const providerName =
    typeof mockDnsConfig.doh_provider === 'string'
      ? mockDnsConfig.doh_provider
      : 'Custom';

  const providerMap: Record<string, { label: string; ip: string; rtt: number }> = {
    Cloudflare: { label: 'Cloudflare 1.1.1.1 (DoH)', ip: '104.21.48.91', rtt: 12.4 },
    Quad9: { label: 'Quad9 9.9.9.9 (DoH / DNSSEC)', ip: '216.21.3.9', rtt: 15.1 },
    Mullvad: { label: 'Mullvad AdBlock (DoH)', ip: '194.242.2.3', rtt: 18.2 },
    Custom: { label: 'Custom DoH Resolver', ip: '198.51.100.1', rtt: 14.0 },
  };

  const choice = providerMap[providerName] ?? providerMap.Cloudflare;

  return {
    query,
    resolved_ips: [choice.ip],
    resolver_type: choice.label,
    latency_ms: choice.rtt,
    dnssec_authenticated: true,
    authority: `encrypted-upstream:${providerName.toLowerCase()}-doh`,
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

export async function restoreNodeFromMnemonic(
  phrase: string,
  passphrase?: string,
  pin?: string,
  profileName?: string,
  networkId?: string
): Promise<NodeRestoreResult> {
  if (isTauriEnvironment()) {
    return await invoke<NodeRestoreResult>('restore_node_from_mnemonic', {
      phrase,
      passphrase: passphrase || null,
      pin: pin || null,
      profileName: profileName || null,
      networkId: networkId || null,
    });
  }

  const name = profileName || 'restored-node';
  const net = networkId || 'femboy-mesh-primary';

  const restoredProf: Profile = {
    id: `profile-${Date.now()}`,
    name,
    network_id: net,
    route_mode: 'MeshOnly',
    assigned_ip: 'fd00:yip:4f9a:2a11:7969:7001:abcd:0024',
    mnemonic_backup: {
      profile_id: `profile-${Date.now()}`,
      backed_up: true,
      verified_at: new Date().toISOString(),
      fingerprint: '3a8f...9e21',
    },
  };

  mockProfiles.push(restoredProf);

  return {
    success: true,
    overlay_ipv6: 'fd00:yip:4f9a:2a11:7969:7001:abcd:0024',
    ed25519_pubkey: 'ed25519_a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    mlkem768_fingerprint: 'f6b28190c4de1705',
    profile_name: name,
    network_id: net,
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

  return (
    mockBackupStatus[profileId] ?? {
      profile_id: profileId,
      backed_up: false,
      verified_at: null,
      fingerprint: '3a8f...9e21',
    }
  );
}

export async function setMnemonicBackupStatus(
  profileId: string,
  verified: boolean
): Promise<MnemonicBackupStatus> {
  if (isTauriEnvironment()) {
    return await invoke<MnemonicBackupStatus>('set_mnemonic_backup_status', {
      profileId,
      verified,
    });
  }

  const updated: MnemonicBackupStatus = {
    profile_id: profileId,
    backed_up: verified,
    verified_at: verified ? new Date().toISOString() : null,
    fingerprint: '3a8f...9e21',
  };
  mockBackupStatus[profileId] = updated;

  const prof = mockProfiles.find((p) => p.id === profileId);
  if (prof) {
    prof.mnemonic_backup = updated;
  }

  return updated;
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

export async function exportSessionKeylog(): Promise<string> {
  if (isTauriEnvironment()) {
    return await invoke<string>('export_session_keylog');
  }

  return [
    '# YIP SSLKEYLOGFILE Session Secret Export',
    '# Compatible with Wireshark TLS / Forward-Secrecy Session Decryption',
    'CLIENT_TRAFFIC_SECRET_0 5959595959595959595959595959595959595959595959595959595959595959 7171717171717171717171717171717171717171717171717171717171717171',
    'CLIENT_TRAFFIC_SECRET_0 6262626262626262626262626262626262626262626262626262626262626262 8383838383838383838383838383838383838383838383838383838383838383'
  ].join('\r\n') + '\r\n';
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

export async function exportPcapngCapture(packetCount?: number): Promise<Uint8Array> {
  if (isTauriEnvironment()) {
    const raw = await invoke<number[]>('export_pcapng_capture', {
      packetCount: packetCount ?? null,
    });
    return new Uint8Array(raw);
  }

  // Pure binary mock Section Header Block (0x0A0D0D0A) + IDB + EPB
  const count = packetCount ?? 20;
  const buffer = new Uint8Array(64 + count * 48);
  // SHB magic: 0x0A0D0D0A
  buffer[0] = 0x0a;
  buffer[1] = 0x0d;
  buffer[2] = 0x0d;
  buffer[3] = 0x0a;
  // Length: 28
  buffer[4] = 28;
  // Byte order: 0x1A2E3B4C
  buffer[8] = 0x4c;
  buffer[9] = 0x3b;
  buffer[10] = 0x2e;
  buffer[11] = 0x1a;
  // Versions
  buffer[12] = 1;
  buffer[14] = 0;
  // Section length: -1
  for (let i = 16; i < 24; i++) buffer[i] = 0xff;
  buffer[24] = 28; // trailer length

  return buffer;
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
    epoch: (peer?.current_epoch ?? 1),
    kem_algo: 'ML-KEM-768 (FIPS 203)',
    summary: `Manual forward-secrecy epoch rekey completed for peer ${peerId}`,
    details: { result: 'Handshake completed' },
  };
  mockAuditLogs.unshift(logEntry);

  return `Forward-secrecy rekey initiated for peer ${peerId}`;
}
