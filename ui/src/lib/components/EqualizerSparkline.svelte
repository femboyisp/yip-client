<script lang="ts">
  import {
    formatRtt,
    updateDaitaConfig,
    updateDnsConfig,
    saveProfile,
    type Profile,
    type TelemetrySnapshot,
    type DaitaMode,
  } from '$lib/api';

  interface Props {
    telemetry: TelemetrySnapshot;
    fecSamples?: number[];
    /** The FEC rate is a measurement (live frame or reported counters). */
    fecRateKnown?: boolean;
    connected: boolean;
    activeProfile?: Profile;
    onupdateprofile?: (updated: Profile) => void | Promise<void>;
  }

  let {
    telemetry,
    fecSamples = Array(30).fill(0),
    fecRateKnown = false,
    connected,
    activeProfile,
    onupdateprofile,
  }: Props = $props();

  let savingControl = $state(false);
  let controlError = $state<string | null>(null);

  const fecKnown = $derived(connected && fecRateKnown);
  const safeFecRate = $derived(
    Number.isFinite(telemetry.fec_recovery_rate)
      ? Math.max(0, Math.min(100, telemetry.fec_recovery_rate))
      : 0
  );

  // Only measured samples: a null (unmeasured) sample is a gap, not 0.
  const measuredSamples = $derived(
    telemetry.sparkline_samples.filter((v): v is number => typeof v === 'number' && Number.isFinite(v))
  );
  const actualPeak = $derived(measuredSamples.length > 0 ? Math.max(0, ...measuredSamples) : null);
  const maxThroughput = $derived(Math.max(10, actualPeak ?? 0));

  // A rate yipd measured, else NO DATA (never a made-up 0.0).
  function formatMbps(v: number | null | undefined): string {
    return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(1)} Mbps` : 'NO DATA';
  }
  const downKnown = $derived(typeof telemetry.down_mbps === 'number' && Number.isFinite(telemetry.down_mbps));
  const upKnown = $derived(typeof telemetry.up_mbps === 'number' && Number.isFinite(telemetry.up_mbps));

  function normalizeDaitaMode(mode: DaitaMode | undefined, enabled?: boolean): 'Off' | 'Conservative' | 'Aggressive' {
    switch (mode) {
      case 'Off':
      case 'Disabled':
        return 'Off';
      case 'Aggressive':
      case 'MaxResilience':
        return 'Aggressive';
      case 'Conservative':
      case 'LowOverhead':
      case 'Balanced':
        return 'Conservative';
      default:
        return enabled ? 'Conservative' : 'Off';
    }
  }

  const currentDaitaMode = $derived<'Off' | 'Conservative' | 'Aggressive'>(
    normalizeDaitaMode(activeProfile?.daita_config?.mode, activeProfile?.daita_enabled)
  );
  const currentRouteMode = $derived<Profile['route_mode']>(activeProfile?.route_mode ?? 'MeshOnly');
  const dnsShieldOn = $derived<boolean>(activeProfile?.magic_dns?.route_all_dns ?? true);

  async function setRouteMode(mode: Profile['route_mode']) {
    if (!activeProfile || savingControl || mode === currentRouteMode) return;
    savingControl = true;
    controlError = null;
    try {
      const updated: Profile = { ...activeProfile, route_mode: mode };
      await saveProfile(updated);
      await onupdateprofile?.(updated);
    } catch (e) {
      controlError = e instanceof Error ? e.message : String(e);
    } finally {
      savingControl = false;
    }
  }

  async function setDaitaMode(mode: 'Off' | 'Conservative' | 'Aggressive') {
    if (!activeProfile || savingControl || mode === currentDaitaMode) return;
    savingControl = true;
    controlError = null;
    try {
      const preset = {
        mode,
        padding_enabled: mode !== 'Off',
        cover_traffic_enabled: mode !== 'Off',
        cover_interval_ms: mode === 'Aggressive' ? 150 : mode === 'Conservative' ? 500 : null,
        max_burst_packets: mode === 'Aggressive' ? 4 : mode === 'Conservative' ? 2 : 0,
        max_jitter_ms: mode === 'Aggressive' ? 4 : mode === 'Conservative' ? 2 : 0,
      };
      const updated = await updateDaitaConfig(activeProfile.id, {
        custom_buckets: activeProfile.daita_config?.custom_buckets ?? [],
        ...preset,
      });
      await onupdateprofile?.(updated);
    } catch (e) {
      controlError = e instanceof Error ? e.message : String(e);
    } finally {
      savingControl = false;
    }
  }

  async function toggleDnsShield() {
    if (!activeProfile || savingControl) return;
    savingControl = true;
    controlError = null;
    try {
      const base = activeProfile.magic_dns ?? {
        enabled: true,
        magic_domain: 'yip',
        search_domains: ['yip'],
        upstreams: [{ server: '1.1.1.1', protocol: 'DoH' as const, port: 443 }],
        doh_provider: 'Cloudflare' as const,
        route_all_dns: true,
        records: [],
      };
      const updated = await updateDnsConfig(activeProfile.id, {
        ...base,
        route_all_dns: !dnsShieldOn,
      });
      await onupdateprofile?.(updated);
    } catch (e) {
      controlError = e instanceof Error ? e.message : String(e);
    } finally {
      savingControl = false;
    }
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-4">
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 bg-neonOrange rounded-sm"></span>
      <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
        THROUGHPUT, LOSS & FEC TELEMETRY
      </h2>
    </div>

    <!-- Live metrics summary pills -->
    <div class="flex items-center gap-3 text-[11px] font-mono text-neutral-400 flex-wrap">
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">DOWN:</span>
        <span class="font-semibold {connected && downKnown ? 'text-neonOrange' : 'text-neutral-500'}" data-testid="throughput-down">
          {formatMbps(telemetry.down_mbps)}
        </span>
      </div>
      <span class="text-neutral-700">|</span>
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">UP:</span>
        <span class="font-semibold {connected && upKnown ? 'text-neutral-200' : 'text-neutral-500'}" data-testid="throughput-up">
          {formatMbps(telemetry.up_mbps)}
        </span>
      </div>
      <span class="text-neutral-700">|</span>
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">RTT:</span>
        <span class="font-semibold {telemetry.avg_rtt_ms !== null && telemetry.avg_rtt_ms !== undefined ? 'text-optimalGreen' : 'text-neutral-500'}">
          {formatRtt(telemetry.avg_rtt_ms) ?? 'NO DATA'}
        </span>
      </div>
      <span class="text-neutral-700">|</span>
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">FEC RECOVERED:</span>
        <span class="font-semibold {connected ? 'text-optimalGreen' : 'text-neutral-500'}">
          {fecKnown ? `${safeFecRate.toFixed(1)}%` : 'NO DATA'}
        </span>
      </div>
    </div>
  </div>

  <!-- Dual 1 Hz Graphs: Throughput + Live Loss/FEC Recovery (#53) -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
    <!-- Throughput Sparkline -->
    <div class="relative bg-black border border-cardBorder rounded p-3 overflow-hidden">
      <div class="text-[10px] font-mono text-neutral-500 uppercase mb-2 flex justify-between">
        <span>THROUGHPUT (MBPS)</span>
        <span class="text-neutral-400">PEAK {actualPeak !== null ? `${actualPeak.toFixed(1)} Mbps` : 'NO DATA'}</span>
      </div>
      <div class="relative flex items-end justify-between gap-1 h-20">
        {#each telemetry.sparkline_samples as sample, idx (idx)}
          <div class="flex-1 flex flex-col items-center h-full justify-end" data-testid="throughput-sample" data-measured={typeof sample === 'number'}>
            <!-- An unmeasured sample is a gap: no bar, not a 0 point. -->
            {#if typeof sample === 'number' && Number.isFinite(sample)}
              <div
                class="w-full rounded-t-[1px] transition-all duration-300 {connected
                  ? 'bg-gradient-to-t from-neonOrange/70 to-neonOrange'
                  : 'bg-neutral-800'}"
                style="height: {connected ? Math.max(4, Math.min(100, (sample / maxThroughput) * 100)) : 4}%;"
              ></div>
            {/if}
          </div>
        {/each}
      </div>
    </div>

    <!-- Live FEC Recovery / Loss Graph -->
    <div class="relative bg-black border border-cardBorder rounded p-3 overflow-hidden">
      <div class="text-[10px] font-mono text-neutral-500 uppercase mb-2 flex justify-between">
        <span>FEC RECOVERY RATE (1 HZ)</span>
        <span class="text-optimalGreen">{fecKnown ? `${safeFecRate.toFixed(1)}%` : 'NO DATA'}</span>
      </div>
      <div class="relative flex items-end justify-between gap-1 h-20">
        {#each fecSamples as sample, idx (idx)}
          <div class="flex-1 flex flex-col items-center h-full justify-end">
            <div
              class="w-full rounded-t-[1px] transition-all duration-300 {connected
                ? 'bg-gradient-to-t from-optimalGreen/60 to-optimalGreen'
                : 'bg-neutral-800'}"
              style="height: {connected ? Math.max(4, sample) : 4}%;"
            ></div>
          </div>
        {/each}
      </div>
    </div>
  </div>

  <!-- Quick route, anti-DPI and DNS settings (saved to the profile) -->
  {#if activeProfile}
    <div class="pt-3 border-t border-cardBorder/60 flex flex-wrap items-center justify-between gap-3 font-mono text-[10px]">
      <div class="flex items-center gap-1.5 flex-wrap">
        <span class="text-neutral-500 uppercase mr-1">ROUTE:</span>
        {#each (['MeshOnly', 'SplitTunnel', 'ExitNode'] as const) as mode}
          <button
            type="button"
            disabled={savingControl}
            onclick={() => setRouteMode(mode)}
            class="px-2 py-1 rounded border uppercase transition-colors cursor-pointer {currentRouteMode === mode
              ? 'border-neonOrange bg-neonOrange/15 text-neonOrange font-bold'
              : 'border-cardBorder bg-black text-neutral-400 hover:border-neutral-600'}"
          >
            {mode === 'MeshOnly' ? 'Mesh' : mode === 'SplitTunnel' ? 'Split' : 'Exit'}
          </button>
        {/each}
      </div>

      <div class="flex items-center gap-1.5 flex-wrap">
        <span class="text-neutral-500 uppercase mr-1">ANTI-DPI:</span>
        {#each (['Off', 'Conservative', 'Aggressive'] as const) as mode}
          <button
            type="button"
            disabled={savingControl}
            onclick={() => setDaitaMode(mode)}
            class="px-2 py-1 rounded border uppercase transition-colors cursor-pointer {currentDaitaMode === mode
              ? 'border-optimalGreen bg-optimalGreen/15 text-optimalGreen font-bold'
              : 'border-cardBorder bg-black text-neutral-400 hover:border-neutral-600'}"
          >
            {mode}
          </button>
        {/each}
      </div>

      <button
        type="button"
        disabled={savingControl}
        onclick={toggleDnsShield}
        title="Saved to the profile; yipd does not apply DNS settings yet"
        class="px-2.5 py-1 rounded border uppercase transition-colors cursor-pointer {dnsShieldOn
          ? 'border-neonOrange bg-neonOrange/15 text-neonOrange font-bold'
          : 'border-cardBorder bg-black text-neutral-400 hover:border-neutral-600'}"
      >
        DNS VIA TUNNEL: {dnsShieldOn ? 'ON' : 'OFF'}
      </button>
    </div>
    <div class="text-[10px] font-mono text-neutral-500 pt-1" data-testid="quick-controls-apply-status">
      ROUTE, ANTI-DPI AND DNS ARE SAVED TO THE PROFILE, NOT APPLIED BY YIPD
    </div>
    {#if controlError}
      <div class="text-[10px] font-mono text-red-400 pt-1">
        Failed to save setting: {controlError}
      </div>
    {/if}
  {/if}
</div>
