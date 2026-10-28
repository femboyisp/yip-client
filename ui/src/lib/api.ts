import { invoke } from '@tauri-apps/api/core';

export interface DaemonStatus {
  connected: boolean;
  overlay_ip: string | null;
  network_id: string | null;
}

export interface PeerInfo {
  name: string;
  ip: string;
  rtt_ms: number;
  rx_bytes: number;
  tx_bytes: number;
  direct: boolean;
}

export interface Profile {
  id: string;
  name: string;
  network_id: string;
  route_mode: 'MeshOnly' | 'ExitNode' | 'SplitTunnel';
  created_at?: string;
  updated_at?: string;
}

export interface TelemetrySnapshot {
  down_mbps: number;
  up_mbps: number;
  fec_recovery_rate: number;
  avg_rtt_ms: number;
  sparkline_samples: number[];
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
    created_at: '2026-10-27T18:00:00Z',
    updated_at: '2026-10-27T18:00:00Z',
  },
  {
    id: 'lab-pqc',
    name: 'lab-quantum-net',
    network_id: 'lab-pqc-net',
    route_mode: 'SplitTunnel',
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
  },
  {
    name: 'node-tokyo-edge',
    ip: 'fd00:yip:4f9a::fe',
    rtt_ms: 84.1,
    rx_bytes: 924000,
    tx_bytes: 412000,
    direct: true,
  },
  {
    name: 'arch-workstation',
    ip: 'fd00:yip:4f9a::3c',
    rtt_ms: 4.2,
    rx_bytes: 48920000,
    tx_bytes: 12040000,
    direct: true,
  },
  {
    name: 'hetzner-backup-gw',
    ip: 'fd00:yip:4f9a::89',
    rtt_ms: 28.7,
    rx_bytes: 3105000,
    tx_bytes: 1540000,
    direct: false,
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
    try {
      return await invoke<DaemonStatus>('get_status');
    } catch (e) {
      console.warn('Tauri get_status error, using mock fallback', e);
    }
  }
  return {
    connected: mockConnected,
    overlay_ip: mockConnected ? 'fd00:yip:4f9a::2a' : null,
    network_id: mockConnected ? (mockProfiles.find(p => p.id === mockActiveProfileId)?.network_id ?? 'femboy-mesh-primary') : null,
  };
}

export async function connectProfile(profileId: string): Promise<void> {
  if (isTauriEnvironment()) {
    try {
      await invoke('connect_profile', { profileId });
      return;
    } catch (e) {
      console.warn('Tauri connect_profile error, using mock fallback', e);
    }
  }
  mockConnected = true;
  mockActiveProfileId = profileId;
}

export async function disconnect(): Promise<void> {
  if (isTauriEnvironment()) {
    try {
      await invoke('disconnect');
      return;
    } catch (e) {
      console.warn('Tauri disconnect error, using mock fallback', e);
    }
  }
  mockConnected = false;
}

export async function listProfiles(): Promise<Profile[]> {
  if (isTauriEnvironment()) {
    try {
      return await invoke<Profile[]>('list_profiles');
    } catch (e) {
      console.warn('Tauri list_profiles error, using mock fallback', e);
    }
  }
  return [...mockProfiles];
}

export async function saveProfile(profile: Profile): Promise<void> {
  if (isTauriEnvironment()) {
    try {
      await invoke('save_profile', { profile });
      return;
    } catch (e) {
      console.warn('Tauri save_profile error, using mock fallback', e);
    }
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
    try {
      return await invoke<boolean>('delete_profile', { profileId });
    } catch (e) {
      console.warn('Tauri delete_profile error, using mock fallback', e);
    }
  }
  const prevLen = mockProfiles.length;
  mockProfiles = mockProfiles.filter(p => p.id !== profileId);
  return mockProfiles.length < prevLen;
}

export async function listPeers(): Promise<PeerInfo[]> {
  if (isTauriEnvironment()) {
    try {
      return await invoke<PeerInfo[]>('list_peers');
    } catch (e) {
      console.warn('Tauri list_peers error, using mock fallback', e);
    }
  }
  return mockConnected ? [...mockPeers] : [];
}

export async function getTelemetry(): Promise<TelemetrySnapshot> {
  if (isTauriEnvironment()) {
    try {
      return await invoke<TelemetrySnapshot>('get_telemetry');
    } catch (e) {
      console.warn('Tauri get_telemetry error, using mock fallback', e);
    }
  }

  if (!mockConnected) {
    return {
      down_mbps: 0.0,
      up_mbps: 0.0,
      fec_recovery_rate: 100.0,
      avg_rtt_ms: 0.0,
      sparkline_samples: Array(30).fill(0),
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
  };
}
