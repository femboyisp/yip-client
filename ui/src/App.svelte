<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getStatus,
    listProfiles,
    profilesUnreadable,
    connectProfile,
    getSplitPushWarning,
    getActiveProfileId,
    subscribeProfileChanged,
    getYipdNetworkWarning,
    getSplitDrift,
    applyActiveSplitRules,
    takeTrayError,
    subscribeTrayError,
    importTicket,
    addProfile,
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
    PREVIEW_MODE,
    type DaemonStatus,
    type Profile,
    type PeerInfo,
    type TelemetrySnapshot,
    type CertificateInfo,
    type SplitTunnelConfig,
    type DaitaConfig,
    type SplitTunnelUpdate,
    type SplitDrift,
  } from '$lib/api';
  import HeroCard from '$lib/components/HeroCard.svelte';
  import CertificateStatusCard from '$lib/components/CertificateStatusCard.svelte';
  import EqualizerSparkline from '$lib/components/EqualizerSparkline.svelte';
  import DiagnosticPanel from '$lib/components/DiagnosticPanel.svelte';
  import CryptographicAuditCard from '$lib/components/CryptographicAuditCard.svelte';
  import SplitTunnelCard from '$lib/components/SplitTunnelCard.svelte';
  import KillSwitchCard from '$lib/components/KillSwitchCard.svelte';
  import DaitaDefenseCard from '$lib/components/DaitaDefenseCard.svelte';
  import FecDefenseCard from '$lib/components/FecDefenseCard.svelte';
  import PeerTopologyVisualizer from '$lib/components/PeerTopologyVisualizer.svelte';
  import NatTraversalCard from '$lib/components/NatTraversalCard.svelte';
  import MagicDnsCard from '$lib/components/MagicDnsCard.svelte';
  import PeerMatrix from '$lib/components/PeerMatrix.svelte';
  import NetworkSidebar from '$lib/components/NetworkSidebar.svelte';
  import MnemonicWizardCard from '$lib/components/MnemonicWizardCard.svelte';

  let status = $state<DaemonStatus>({
    connected: false,
    overlay_ip: null,
    network_id: null,
  });

  let tunnel = $state<TunnelState>({ state: 'connected' });
  let lastRetry = $state<string | null>(null);
  const tunnelNotice = $derived(describeTunnelState(tunnel, lastRetry));

  let profiles = $state<Profile[]>([]);
  let activeProfileId = $state<string | null>(null);
  // The kill switch card: Linux only (the helper is yip-netguard).
  const isLinuxDesktop =
    typeof navigator !== 'undefined' && /Linux/.test(navigator.userAgent) && !/Android/.test(navigator.userAgent);
  let certInfo = $state<CertificateInfo | null>(null);
  let peers = $state<PeerInfo[]>([]);

  const activeProfile = $derived(
    profiles.find((p) => p.id === activeProfileId) ?? profiles[0]
  );

  let fecSamples = $state<number[]>(Array(30).fill(0));

  function clampFec(raw: number | undefined): number {
    return typeof raw === 'number' && Number.isFinite(raw) ? Math.max(0, Math.min(100, raw)) : 0;
  }

  // No data until yipd reports some: null rates (NO DATA) and no samples,
  // never zeros or a canned sample (#110).
  function emptyTelemetry(): TelemetrySnapshot {
    return {
      down_mbps: null,
      up_mbps: null,
      fec_recovery_rate: 0,
      avg_rtt_ms: null,
      sparkline_samples: [],
    };
  }
  let telemetry = $state<TelemetrySnapshot>(emptyTelemetry());
  // When yipd last pushed a telemetry frame; while frames arrive, the live
  // figures come from them, never from the polled snapshot (no rates).
  let lastStreamMs = 0;
  // The FEC rate shown is a measurement: from a live frame, or from a
  // snapshot that carries counters. Otherwise it is shown as NO DATA.
  let fecRateKnown = $state(false);
  const STREAM_FRESH_MS = 3000;
  // The graph is cleared whenever the label goes back to NO DATA, so it
  // never shows old rates next to it.
  function setFecRateKnown(known: boolean) {
    if (fecRateKnown && !known) {
      fecSamples = Array(30).fill(0);
    }
    fecRateKnown = known;
  }

  // Why yipd is not applying the active profile's split rules, if so, and
  // the last profile-switch error. Kept until a later switch succeeds.
  let splitWarning = $state<string | null>(null);
  // The profile shown is not the one the app has active (yipd was down
  // when it was picked, it was just restored, or none is saved): yipd gets
  // the active profile's rules, not the shown one's.
  let shownIsNotActive = $state(false);
  // yipd runs other split rules than the active profile (a CLI change, or
  // rules it held when the app started): shown, never overwritten silently.
  let splitDrift = $state<SplitDrift | null>(null);
  // The comparison itself failed: not the same as "no difference".
  let splitDriftUnverified = $state(false);
  const NOT_ACTIVE_WARNING =
    'This is not the active network: its split rules are not applied. Select it again to switch.';
  // Set when the selected profile is for another network than yipd runs.
  let networkWarning = $state<string | null>(null);
  let switchError = $state<string | null>(null);
  // Why the saved networks couldn't be read: the list is empty, not lost.
  let unreadableProfiles = $state<string | null>(null);

  // Every profile switch goes through here: a failure (yipd down, or yipd
  // refusing the split rules) is shown, and the caller still refreshes.
  async function switchTo(id: string) {
    try {
      await connectProfile(id);
      switchError = null;
    } catch (e) {
      switchError = `PROFILE SWITCH INCOMPLETE: ${e instanceof Error ? e.message : String(e)}`;
      console.warn('Profile switch incomplete:', e);
    }
  }

  async function refreshSplitWarning() {
    try {
      const [w, active] = await Promise.all([getSplitPushWarning(), getActiveProfileId()]);
      shownIsNotActive = activeProfileId !== null && active !== activeProfileId;
      if (shownIsNotActive) {
        splitWarning = NOT_ACTIVE_WARNING;
      } else {
        // Never shown next to another profile's rules.
        splitWarning = w && w.profile_id === activeProfileId ? w.message : null;
      }
      networkWarning = await getYipdNetworkWarning();
      let drift: SplitDrift | null = null;
      splitDriftUnverified = false;
      if (!shownIsNotActive) {
        try {
          drift = await getSplitDrift();
        } catch (e) {
          console.warn("Could not verify yipd's split rules:", e);
          splitDriftUnverified = true;
        }
      }
      splitDrift = drift && drift.profile_id === activeProfileId ? drift : null;
    } catch (e) {
      console.warn('Failed to read the split-rule status:', e);
    }
  }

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
      if (newStatus.connected && Date.now() - lastStreamMs < STREAM_FRESH_MS) {
        // Frames are arriving: keep their figures and graph, take only
        // what the frames do not carry from the snapshot.
        telemetry = {
          ...newTelemetry,
          down_mbps: telemetry.down_mbps,
          up_mbps: telemetry.up_mbps,
          avg_rtt_ms: telemetry.avg_rtt_ms,
          fec_recovery_rate: telemetry.fec_recovery_rate,
          sparkline_samples: telemetry.sparkline_samples,
        };
      } else {
        telemetry = newTelemetry;
        // The desktop poll has no measured rate (null rates, no counters).
        setFecRateKnown(newStatus.connected && !!newTelemetry.fec_counters);
        if (fecRateKnown) {
          fecSamples = [...fecSamples.slice(-29), clampFec(newTelemetry.fec_recovery_rate)];
        }
      }
      certInfo = newCert;
    } catch (e) {
      console.warn('Failed to poll telemetry or status (daemon offline):', e);
      // Frames still arriving: yipd is up, keep the live figures. The poll
      // clears them once frames have stopped.
      if (Date.now() - lastStreamMs < STREAM_FRESH_MS) {
        return;
      }
      // yipd stopped: drop everything it last reported instead of showing
      // stale figures as if they were current.
      status = {
        connected: false,
        overlay_ip: null,
        network_id: null,
      };
      peers = [];
      telemetry = emptyTelemetry();
      certInfo = null;
      setFecRateKnown(false);
      fecSamples = Array(30).fill(0);
    } finally {
      // After the new status, so the warnings match the state they sit beside.
      void refreshSplitWarning();
    }
  }

  async function handleRenewCertificate(): Promise<string> {
    const result = await renewCertificate();
    await refreshData();
    return result.message;
  }

  async function handleUpdateSplitTunnel(config: SplitTunnelConfig): Promise<SplitTunnelUpdate> {
    const targetId = activeProfileId ?? profiles[0]?.id ?? 'femboy-core';
    const result = await updateSplitTunnelConfig(targetId, config);
    profiles = profiles.map((p) => (p.id === result.profile.id ? result.profile : p));
    await refreshData();
    return result;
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

  async function handleProfileRestored(result: { profile_id: string }) {
    profiles = await listProfiles();
    if (profiles.some((p) => p.id === result.profile_id)) {
      activeProfileId = result.profile_id;
    } else if (profiles.length > 0) {
      activeProfileId = profiles[profiles.length - 1].id;
    }
    await refreshData();
  }

  async function toggleConnection() {
    // The app's link decides, not whether yipd reported a tunnel.
    if (isAttached(tunnel)) {
      try {
        await disconnect();
        switchError = null;
      } catch (e) {
        switchError = `DISCONNECT FAILED: ${e instanceof Error ? e.message : String(e)}`;
      }
    } else {
      const targetId = activeProfileId ?? profiles[0]?.id ?? 'femboy-core';
      // A failure to reach yipd also arrives as the tunnel state's reason.
      await switchTo(targetId);
    }
    tunnel = await getTunnelState().catch(() => tunnel);
    await refreshData();
  }

  async function handleSelectProfile(id: string) {
    activeProfileId = id;
    if (status.connected) {
      await switchTo(id);
    }
    await refreshData();
  }

  async function handleAddProfile(profile: Profile) {
    await addProfile(profile);
    profiles = await listProfiles();
    activeProfileId = profile.id;
    if (status.connected) {
      await switchTo(profile.id);
    }
    await refreshData();
  }

  async function handleImportTicket(ticket: string, ticketHash: string, confirm: boolean) {
    // Added, not switched to: the user picks it from the list.
    await importTicket(ticket, ticketHash, confirm);
    profiles = await listProfiles();
    await refreshData();
  }

  async function handleEditProfile(profile: Profile) {
    await saveProfile(profile);
    profiles = await listProfiles();
    if (status.connected && profile.id === activeProfileId) {
      await switchTo(profile.id);
    }
    await refreshData();
  }

  onMount(() => {
    let timer: number;
    let destroyed = false;
    let unlistenTelemetry: (() => void) | null = null;
    let unlistenTunnel: (() => void) | null = null;
    let unlistenProfileChanged: (() => void) | null = null;
    let unlistenTrayError: (() => void) | null = null;
    let lastStatusRefreshMs = 0;

    async function init() {
      try {
        unreadableProfiles = await profilesUnreadable();
        const loadedProfiles = await listProfiles();
        profiles = loadedProfiles;
        // Start on the profile the tray and yipd use, not the first listed.
        const active = await getActiveProfileId().catch(() => null);
        if (active && loadedProfiles.some((p) => p.id === active)) {
          activeProfileId = active;
        } else if (loadedProfiles.length > 0) {
          activeProfileId = loadedProfiles[0].id;
        }
        // Follow switches made from the tray: the active profile is read
        // back from the app, not taken from the event. Each subscription
        // has its own try, so one failing does not stop the other.
        try {
          const unlistenProfile = await subscribeProfileChanged(() => {
            void (async () => {
              const id = await getActiveProfileId().catch(() => null);
              if (id) activeProfileId = id;
              await refreshData();
            })();
          });
          if (destroyed) {
            unlistenProfile();
          } else {
            unlistenProfileChanged = unlistenProfile;
          }
        } catch (e) {
          console.warn('Cannot follow profile switches from the tray:', e);
        }
        // A failed tray action is shown here, not only on stderr.
        const showTrayError = (message: string) => {
          switchError = `TRAY: ${message}`;
        };
        try {
          const pending = await takeTrayError();
          if (pending) showTrayError(pending);
          const unlistenTray = await subscribeTrayError(() => {
            void takeTrayError().then((m) => {
              if (m) showTrayError(m);
            });
          });
          if (destroyed) {
            unlistenTray();
          } else {
            unlistenTrayError = unlistenTray;
          }
        } catch (e) {
          console.warn('Cannot show tray errors:', e);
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
        try {
          const unlisten = await subscribeTelemetry((frame) => {
            const now = Date.now();
            lastStreamMs = now;
            // null: yipd has recovered and lost nothing yet (NO DATA).
            const fecRate = frame.fec_recovery_rate;
            setFecRateKnown(typeof fecRate === 'number' && Number.isFinite(fecRate));
            // An unmeasured frame (the first one) is a gap in the graph,
            // not a 0 point: null + null would be 0 in JS.
            const down = frame.down_mbps;
            const up = frame.up_mbps;
            const totalMbps =
              typeof down === 'number' && typeof up === 'number'
                ? Math.round((down + up) * 10) / 10
                : null;
            telemetry = {
              ...telemetry,
              down_mbps: down ?? null,
              up_mbps: up ?? null,
              avg_rtt_ms: frame.avg_rtt_ms,
              fec_recovery_rate: fecRate ?? 0,
              sparkline_samples: [...telemetry.sparkline_samples.slice(-29), totalMbps],
            };
            if (fecRateKnown) {
              fecSamples = [...fecSamples.slice(-29), clampFec(fecRate ?? 0)];
            }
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
          console.warn('Cannot subscribe to live telemetry:', e);
        }
      } catch (e) {
        console.warn('Init error', e);
      }
    }

    init();
    timer = window.setInterval(() => {
      // Skip 1s poll when yipd `subscribe` frames are arriving live (#88).
      if (Date.now() - lastStreamMs >= STREAM_FRESH_MS) {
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
      unlistenProfileChanged?.();
      unlistenTrayError?.();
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
    onimport={handleImportTicket}
    onedit={handleEditProfile}
  />

  <!-- Main View Area -->
  <main class="flex-1 h-full min-h-0 flex flex-col min-w-0 bg-oled overflow-y-auto">
    {#if PREVIEW_MODE}
      <div
        role="status"
        data-testid="preview-banner"
        class="px-6 py-2 bg-neonOrange/15 border-b border-neonOrange/50 text-[11px] font-mono font-bold text-neonOrange tracking-wider"
      >
        BROWSER PREVIEW — DEMO DATA, NO TUNNEL. RUN THE DESKTOP APP TO SEE YIPD'S REAL STATE.
      </div>
    {/if}

    {#if unreadableProfiles}
      <div
        role="alert"
        data-testid="profiles-unreadable"
        class="px-6 py-2 bg-red-950/40 border-b border-red-700 text-[11px] font-mono font-bold text-red-300"
      >
        {unreadableProfiles}
      </div>
    {/if}

    {#if networkWarning}
      <div
        role="status"
        data-testid="yipd-network-warning"
        class="px-6 py-2 bg-amber-950/40 border-b border-amber-600 text-[11px] font-mono font-bold text-amber-300"
      >
        NOT THE NETWORK YIPD RUNS: {networkWarning}
      </div>
    {/if}

    {#if switchError}
      <div
        role="alert"
        data-testid="switch-error"
        class="px-6 py-2 bg-red-950/40 border-b border-red-700 text-[11px] font-mono font-bold text-red-300 flex items-center justify-between gap-3"
      >
        <span>{switchError}</span>
        <button type="button" class="px-2 py-0.5 border border-red-700 text-[10px]" onclick={() => (switchError = null)}>DISMISS</button>
      </div>
    {/if}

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
            {status.connected ? 'YIPD CONNECTED' : 'OFFLINE'}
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
        {fecRateKnown}
        connected={status.connected}
        {activeProfile}
        onupdateprofile={async (updated) => {
          const prev = profiles.find((p) => p.id === updated.id);
          profiles = profiles.map((p) => (p.id === updated.id ? updated : p));
          if (status.connected && prev && prev.route_mode !== updated.route_mode) {
            await switchTo(updated.id);
            await refreshData();
          }
        }}
      />

      <!-- 4. Mesh Diagnostics & Telemetry Jitter Engine -->
      <DiagnosticPanel
        {telemetry}
        {fecRateKnown}
        connected={status.connected}
      />

      <!-- 4b. Cryptographic Session Audit Trail & PCAPng / Wireshark Dissector Exporter -->
      <CryptographicAuditCard
        connected={status.connected}
      />

      <!-- 4c. Linux kill switch (yip-netguard) -->
      {#if isLinuxDesktop}
        <KillSwitchCard exitNode={activeProfile?.route_mode === 'ExitNode'} />
      {/if}

      <!-- 5. Split-Tunnel Application & Route Exclusion Engine -->
      <SplitTunnelCard
        {activeProfile}
        {splitWarning}
        notApplied={shownIsNotActive}
        {splitDrift}
        {splitDriftUnverified}
        onapplyprofilerules={async () => {
          try {
            await applyActiveSplitRules();
          } catch (e) {
            switchError = `SPLIT RULES NOT APPLIED: ${e instanceof Error ? e.message : String(e)}`;
          }
          await refreshData();
        }}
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
      <!-- A new card per network: its settings never carry over. -->
      {#key activeProfile?.id}
        <FecDefenseCard
          {activeProfile}
          fecCounters={telemetry.fec_counters}
          onupdate={handleUpdateFec}
        />
      {/key}

      <!-- 8. Interactive Peer Topology Visualizer & RTT Heatmap Graph -->
      <PeerTopologyVisualizer
        connected={status.connected}
      />

      <!-- 9. Real STUN binding probe (RFC 5389) -->
      <NatTraversalCard />

      <!-- 10. MagicDNS Overlay Splitter & Encrypted DoH/DoT Resolver -->
      <!-- A new card per network: its settings never carry over. -->
      {#key activeProfile?.id}
        <MagicDnsCard
          {activeProfile}
          onupdate={handleUpdateDns}
        />
      {/key}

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
        <span title="Private keys are stored in profiles.json, not in the OS keyring">PROFILE KEYS: PROFILES.JSON (OWNER-ONLY ON UNIX), NOT THE OS KEYRING</span>
      </div>
    </footer>
  </main>
</div>
