import { invoke } from '@tauri-apps/api/core';

export interface DaemonStatus {
  connected: boolean;
  overlay_ip: string | null;
  network_id: string | null;
  active_kem?: string | null;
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
  negotiated_kem: 'ML-KEM-768' | 'ML-KEM-512';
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

export interface Profile {
  id: string;
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  split_tunnel?: SplitTunnelConfig;
  endpoint?: string;
  assigned_ip?: string;
  daita_enabled?: boolean;
  auto_connect?: boolean;
  certificate?: MeshCertificate;
  ca_server?: string;
  ca_root_pubkey?: string;
  created_at?: string;
  updated_at?: string;
}

export interface FecCounters {
  transmitted_symbols: number;
  recovered_packets: number;
  unrecoverable_burst_drops: number;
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
    created_at: '2026-10-27T18:30:00Z',
    updated_at: '2026-10-27T18:30:00Z',
  },
  {
    id: 'exit-relay',
    name: 'us-east-exit',
    network_id: 'us-east-egress',
    route_mode: 'ExitNode',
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

export async function negotiateHybridHandshake(
  preferredKem?: 'ML-KEM-768' | 'ML-KEM-512' | string
): Promise<HybridHandshakeResult> {
  if (isTauriEnvironment()) {
    return await invoke<HybridHandshakeResult>('negotiate_hybrid_handshake', {
      preferredKem,
    });
  }

  const algo = preferredKem === 'ML-KEM-512' ? 'ML-KEM-512' : 'ML-KEM-768';
  return {
    negotiated_kem: algo,
    session_key: Array.from({ length: 32 }, (_, i) => (i * 7 + 13) % 256),
    session_fingerprint:
      algo === 'ML-KEM-768' ? '7a8f9c0e...3d2b' : '4b1e8a9c...f0e1',
    security_bits: algo === 'ML-KEM-768' ? 320 : 256,
  };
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
