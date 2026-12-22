<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getStatus,
    listProfiles,
    connectProfile,
    disconnect,
    listPeers,
    getTelemetry,
    saveProfile,
    checkCertificate,
    renewCertificate,
    updateSplitTunnelConfig,
    updateDaitaConfig,
    subscribeTelemetry,
    getTunnelState,
    subscribeTunnelState,
    subscribeLinkRetry,
    describeTunnelState,
    isAttached,
    type TunnelState,
    type DaemonStatus,
    type Profile,
    type PeerInfo,
    type TelemetrySnapshot,
    type CertificateInfo,
    type SplitTunnelConfig,
    type DaitaConfig,
  } from '$lib/api';
  import HeroCard from '$lib/components/HeroCard.svelte';
  import CertificateStatusCard from '$lib/components/CertificateStatusCard.svelte';
  import EqualizerSparkline from '$lib/components/EqualizerSparkline.svelte';
  import DiagnosticPanel from '$lib/components/DiagnosticPanel.svelte';
  import CryptographicAuditCard from '$lib/components/CryptographicAuditCard.svelte';
  import SplitTunnelCard from '$lib/components/SplitTunnelCard.svelte';
  import DaitaDefenseCard from '$lib/components/DaitaDefenseCard.svelte';
  import FecDefenseCard from '$lib/components/FecDefenseCard.svelte';
  import PeerTopologyVisualizer from '$lib/components/PeerTopologyVisualizer.svelte';
  import NatTraversalCard from '$lib/components/NatTraversalCard.svelte';
  import MagicDnsCard from '$lib/components/MagicDnsCard.svelte';
  import PeerMatrix from '$lib/components/PeerMatrix.svelte';
  import NetworkSidebar from '$lib/components/NetworkSidebar.svelte';
  import MnemonicWizardCard from '$lib/components/MnemonicWizardCard.svelte';

  let status = $state<DaemonStatus>({
    connected: true,
    overlay_ip: 'fd00:yip:4f9a::2a',
    network_id: 'femboy-mesh-primary',
  });

  let tunnel = $state<TunnelState>({ state: 'connected' });
  let lastRetry = $state<string | null>(null);
  const tunnelNotice = $derived(describeTunnelState(tunnel, lastRetry));

  let profiles = $state<Profile[]>([]);
  let activeProfileId = $state<string | null>(null);
  let certInfo = $state<CertificateInfo | null>(null);
  let peers = $state<PeerInfo[]>([]);

  const activeProfile = $derived(
    profiles.find((p) => p.id === activeProfileId) ?? profiles[0]
  );

  let fecSamples = $state<number[]>(Array(30).fill(0));

  function clampFec(raw: number | undefined): number {
    return typeof raw === 'number' && Number.isFinite(raw) ? Math.max(0, Math.min(100, raw)) : 0;
  }

  let telemetry = $state<TelemetrySnapshot>({
    down_mbps: 24.8,
    up_mbps: 6.2,
    fec_recovery_rate: 100.0,
    avg_rtt_ms: 6.2,
    sparkline_samples: [
      18, 24, 32, 28, 45, 52, 60, 58, 64, 72, 85, 78, 65, 70, 80,
      88, 92, 85, 76, 79, 84, 91, 95, 88, 82, 86, 90, 94, 92, 89,
    ],
  });

  async function refreshData() {
    try {
      tunnel = await getTunnelState();
      if (tunnel.state === 'connected') {
        lastRetry = null;
      }
      const [newStatus, newPeers, newTelemetry, newCert] = await Promise.all([
        getStatus(),
        listPeers(),
        getTelemetry(),
        checkCertificate(),
      ]);
      status = newStatus;
      peers = newPeers;
      telemetry = newTelemetry;
      certInfo = newCert;
      if (newStatus.connected) {
        fecSamples = [...fecSamples.slice(-29), clampFec(newTelemetry.fec_recovery_rate)];
      }
    } catch (e) {
      console.warn('Failed to poll telemetry or status (daemon offline):', e);
      status = {
        connected: false,
        overlay_ip: null,
        network_id: null,
      };
      peers = [];
    }
  }

  async function handleRenewCertificate(): Promise<string> {
    const result = await renewCertificate();
    await refreshData();
    return result.message;
  }

  async function handleUpdateSplitTunnel(config: SplitTunnelConfig) {
    const targetId = activeProfileId ?? profiles[0]?.id ?? 'femboy-core';
    const updated = await updateSplitTunnelConfig(targetId, config);
    profiles = profiles.map((p) => (p.id === updated.id ? updated : p));
    await refreshData();
  }

  async function handleUpdateDaita(config: DaitaConfig) {
    const targetId = activeProfileId ?? profiles[0]?.id ?? 'femboy-core';
    const updated = await updateDaitaConfig(targetId, config);
    profiles = profiles.map((p) => (p.id === updated.id ? updated : p));
    await refreshData();
  }

  function handleUpdateFec(updated: Profile) {
    profiles = profiles.map((p) => (p.id === updated.id ? updated : p));
  }

  function handleUpdateDns(updated: Profile) {
    profiles = profiles.map((p) => (p.id === updated.id ? updated : p));
  }

  async function handleProfileRestored() {
    profiles = await listProfiles();
    if (profiles.length > 0) {
      activeProfileId = profiles[profiles.length - 1].id;
    }
    await refreshData();
  }

  async function toggleConnection() {
    try {
      // The app's link decides, not whether yipd reported a tunnel.
      if (isAttached(tunnel)) {
        await disconnect();
      } else {
        const targetId = activeProfileId ?? profiles[0]?.id ?? 'femboy-core';
        await connectProfile(targetId);
      }
    } catch (e) {
      // The tunnel state carries the reason too; keep this for the mock UI.
      tunnel = { state: 'error', detail: String(e) };
    }
    tunnel = await getTunnelState().catch(() => tunnel);
    await refreshData();
  }

  async function handleSelectProfile(id: string) {
    activeProfileId = id;
    if (status.connected) {
      await connectProfile(id);
    }
    await refreshData();
  }

  async function handleAddProfile(profile: Profile) {
    await saveProfile(profile);
    profiles = await listProfiles();
    activeProfileId = profile.id;
    if (status.connected) {
      await connectProfile(profile.id);
    }
    await refreshData();
  }

  async function handleEditProfile(profile: Profile) {
    await saveProfile(profile);
    profiles = await listProfiles();
    if (status.connected && profile.id === activeProfileId) {
      await connectProfile(profile.id);
    }
    await refreshData();
  }

  onMount(() => {
    let timer: number;
    let destroyed = false;
    let unlistenTelemetry: (() => void) | null = null;
    let unlistenTunnel: (() => void) | null = null;
    let lastStreamMs = 0;
    let lastStatusRefreshMs = 0;

    async function init() {
      try {
        const loadedProfiles = await listProfiles();
        profiles = loadedProfiles;
        if (loadedProfiles.length > 0) {
          activeProfileId = loadedProfiles[0].id;
        }
        // Listen first, then read: a change between the two is not lost.
        const unlistenState = await subscribeTunnelState((t) => {
          tunnel = t;
          if (t.state === 'connected') {
            lastRetry = null;
          }
          void refreshData();
        });
        const unlistenRetry = await subscribeLinkRetry((reason) => {
          lastRetry = reason;
        });
        if (destroyed) {
          unlistenState();
          unlistenRetry();
        } else {
          unlistenTunnel = () => {
            unlistenState();
            unlistenRetry();
          };
        }
        tunnel = await getTunnelState();
        await refreshData();
        lastStatusRefreshMs = Date.now();
        const unlisten = await subscribeTelemetry((frame) => {
          const now = Date.now();
          lastStreamMs = now;
          const totalMbps = Math.round((frame.down_mbps + frame.up_mbps) * 10) / 10;
          telemetry = {
            ...telemetry,
            down_mbps: frame.down_mbps,
            up_mbps: frame.up_mbps,
            avg_rtt_ms: frame.avg_rtt_ms,
            fec_recovery_rate: frame.fec_recovery_rate,
            sparkline_samples: [...telemetry.sparkline_samples.slice(-29), totalMbps],
          };
          fecSamples = [...fecSamples.slice(-29), clampFec(frame.fec_recovery_rate)];
          if (Array.isArray(frame.peers)) {
            peers = frame.peers;
          }
          // If daemon just came online or status/cert is >15s old, refresh status & certInfo.
          if (!status.connected || now - lastStatusRefreshMs >= 15000) {
            lastStatusRefreshMs = now;
            void refreshData();
          }
        });
        if (destroyed) {
          unlisten();
        } else {
          unlistenTelemetry = unlisten;
        }
      } catch (e) {
        console.warn('Init error', e);
      }
    }

    init();
    timer = window.setInterval(() => {
      // Skip 1s poll when yipd `subscribe` frames are arriving live (#88).
      if (Date.now() - lastStreamMs >= 3000) {
        lastStatusRefreshMs = Date.now();
        refreshData();
      }
    }, 1000);

    return () => {
      destroyed = true;
      clearInterval(timer);
      if (unlistenTelemetry) {
        unlistenTelemetry();
      }
      if (unlistenTunnel) {
        unlistenTunnel();
      }
    };
  });
</script>

<div class="h-full w-full max-h-screen bg-oled text-neutral-200 flex flex-col md:flex-row font-sans selection:bg-neonOrange selection:text-black overflow-hidden">
  <!-- Left Column: Foxy Sleek Network Sidebar -->
  <NetworkSidebar
    {profiles}
    {activeProfileId}
    connected={status.connected}
    overlayIp={status.overlay_ip}
    avgRttMs={telemetry.avg_rtt_ms}
    onselect={handleSelectProfile}
    onadd={handleAddProfile}
    onedit={handleEditProfile}
  />

  <!-- Main View Area -->
  <main class="flex-1 h-full min-h-0 flex flex-col min-w-0 bg-oled overflow-y-auto">
    <!-- Top System Header Bar -->
    <header class="border-b border-cardBorder bg-neutral-950/40 px-6 py-3 flex items-center justify-between text-xs font-mono">
      <div class="flex items-center gap-3">
        <span class="text-neutral-500">// CONTROL NODE</span>
        <span class="text-neutral-600">•</span>
        <span class="text-neutral-300">USERSPACE ENGINE</span>
      </div>

      <div class="flex items-center gap-4 text-[11px]">
        <div class="flex items-center gap-1.5">
          <span class="w-2 h-2 rounded-full {status.connected ? 'bg-optimalGreen glow-green' : 'bg-neutral-600'}"></span>
          <span class="{status.connected ? 'text-optimalGreen' : 'text-neutral-500'}">
            {status.connected ? 'MESH SYNCHRONIZED' : 'OFFLINE'}
          </span>
        </div>
      </div>
    </header>

    {#if tunnelNotice}
      <div
        role={tunnel.state === 'error' ? 'alert' : 'status'}
        data-testid="tunnel-notice"
        class="mx-6 mt-4 rounded border px-4 py-3 font-mono text-xs {tunnel.state === 'error'
          ? 'border-red-500/50 bg-red-500/10 text-red-200'
          : 'border-cardBorder bg-neutral-950/60 text-neutral-300'}"
      >
        <div class="font-semibold tracking-wider">{tunnelNotice.title}</div>
        <div class="mt-1 whitespace-pre-wrap break-words">{tunnelNotice.body}</div>
      </div>
    {/if}

    <!-- Main Content Grid -->
    <div class="p-6 space-y-6 max-w-6xl w-full mx-auto">
      <!-- 1. Hero Card -->
      <HeroCard
        connected={status.connected}
        overlayIp={status.overlay_ip}
        networkId={status.network_id}
        ontoggle={toggleConnection}
        activeKem={telemetry.active_kem}
      />

      <!-- 2. Node certificate as reported by yipd -->
      <CertificateStatusCard {certInfo} onrenew={handleRenewCertificate} />

      <!-- 3. Equalizer Sparkline, Live FEC Graph & Quick Toggles (#53) -->
      <EqualizerSparkline
        {telemetry}
        {fecSamples}
        connected={status.connected}
        {activeProfile}
        onupdateprofile={async (updated) => {
          const prev = profiles.find((p) => p.id === updated.id);
          profiles = profiles.map((p) => (p.id === updated.id ? updated : p));
          if (status.connected && prev && prev.route_mode !== updated.route_mode) {
            await connectProfile(updated.id);
            await refreshData();
          }
        }}
      />

      <!-- 4. Mesh Diagnostics & Telemetry Jitter Engine -->
      <DiagnosticPanel
        {telemetry}
        connected={status.connected}
      />

      <!-- 4b. Cryptographic Session Audit Trail & PCAPng / Wireshark Dissector Exporter -->
      <CryptographicAuditCard
        connected={status.connected}
      />

      <!-- 5. Split-Tunnel Application & Route Exclusion Engine -->
      <SplitTunnelCard
        {activeProfile}
        bypassStats={telemetry.bypass_stats}
        onupdate={handleUpdateSplitTunnel}
      />

      <!-- 6. DAITA Traffic Analysis Defense (Bucketing & Decoy Bursts) -->
      <DaitaDefenseCard
        {activeProfile}
        daitaStats={telemetry.daita_stats}
        onupdate={handleUpdateDaita}
      />

      <!-- 7. Reed-Solomon Forward Error Correction (FEC) Redundancy & Loss Simulator -->
      <FecDefenseCard
        {activeProfile}
        fecCounters={telemetry.fec_counters}
        onupdate={handleUpdateFec}
      />

      <!-- 8. Interactive Peer Topology Visualizer & RTT Heatmap Graph -->
      <PeerTopologyVisualizer
        connected={status.connected}
      />

      <!-- 9. Interactive NAT Traversal Debugger & STUN/UPnP/DERP Candidate Matrix -->
      <NatTraversalCard
        connected={status.connected}
      />

      <!-- 10. MagicDNS Overlay Splitter & Encrypted DoH/DoT Resolver -->
      <MagicDnsCard
        {activeProfile}
        onupdate={handleUpdateDns}
      />

      <!-- 11. BIP-39 Seed Phrase Backup & Hardware Key Recovery Wizard -->
      <MnemonicWizardCard
        {activeProfile}
        onrestored={handleProfileRestored}
      />

      <!-- 12. Active Mesh Peers Matrix -->
      <PeerMatrix
        {peers}
        connected={status.connected}
      />
    </div>

    <!-- Minimalist Bottom Status Footer -->
    <footer class="mt-auto border-t border-cardBorder bg-neutral-950/60 px-6 py-2.5 flex flex-col sm:flex-row items-center justify-between text-[11px] font-mono text-neutral-500 gap-2">
      <div class="flex items-center gap-2">
        <span class="text-neonOrange">yip</span>
        <span>—</span>
        <span>ZERO-FRICTION PQC MESH OVERLAY</span>
      </div>
      <div class="flex items-center gap-3">
        <span>KEM: {telemetry.active_kem && telemetry.active_kem !== 'unknown' ? telemetry.active_kem.split(' ')[0] : 'unknown'}</span>
        <span class="text-neutral-700">•</span>
        <span>KEY STORE: OS KEYRING</span>
      </div>
    </footer>
  </main>
</div>
