<script lang="ts">
  import {
    simulateDaitaShaping,
    type DaitaConfig,
    type DaitaMode,
    type DaitaShapingResult,
    type DaitaStats,
    type Profile,
  } from '$lib/api';

  interface Props {
    activeProfile: Profile | undefined;
    daitaStats?: DaitaStats;
    onupdate: (config: DaitaConfig) => Promise<void>;
  }

  let { activeProfile, daitaStats, onupdate }: Props = $props();

  let config = $state<DaitaConfig>({
    mode: 'Balanced',
    padding_enabled: true,
    cover_traffic_enabled: true,
    custom_buckets: [],
    cover_interval_ms: 500,
    max_burst_packets: 2,
    max_jitter_ms: 2,
  });

  let saving = $state(false);
  let saveSuccess = $state(false);

  // Live Shaping Simulator State
  let testPacketSize = $state(480);
  let shapingResult = $state<DaitaShapingResult>({
    raw_len: 480,
    padded_len: 512,
    padding_bytes: 32,
    bucket: 512,
    overhead_pct: 6.7,
  });
  let simulating = $state(false);

  $effect(() => {
    if (activeProfile?.daita_config) {
      config = {
        mode: activeProfile.daita_config.mode ?? 'Balanced',
        padding_enabled: activeProfile.daita_config.padding_enabled ?? true,
        cover_traffic_enabled: activeProfile.daita_config.cover_traffic_enabled ?? true,
        custom_buckets: [...(activeProfile.daita_config.custom_buckets ?? [])],
        cover_interval_ms: activeProfile.daita_config.cover_interval_ms ?? 500,
        max_burst_packets: activeProfile.daita_config.max_burst_packets ?? 2,
        max_jitter_ms: activeProfile.daita_config.max_jitter_ms ?? 2,
      };
    } else {
      config = {
        mode: 'Balanced',
        padding_enabled: true,
        cover_traffic_enabled: true,
        custom_buckets: [],
        cover_interval_ms: 500,
        max_burst_packets: 2,
        max_jitter_ms: 2,
      };
    }
  });

  function formatBytes(bytes: number): string {
    if (bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
  }

  async function persistConfig(updated: DaitaConfig) {
    saving = true;
    try {
      await onupdate(updated);
      saveSuccess = true;
      setTimeout(() => (saveSuccess = false), 2000);
      await runSimulation(testPacketSize);
    } catch (e) {
      console.warn('Failed to update DAITA config:', e);
    } finally {
      saving = false;
    }
  }

  async function setMode(mode: DaitaMode) {
    config.mode = mode;
    if (mode === 'Disabled') {
      config.padding_enabled = false;
      config.cover_traffic_enabled = false;
      config.cover_interval_ms = null;
      config.max_burst_packets = 0;
    } else if (mode === 'LowOverhead') {
      config.padding_enabled = true;
      config.cover_traffic_enabled = true;
      config.cover_interval_ms = 800;
      config.max_burst_packets = 1;
      config.custom_buckets = [];
    } else if (mode === 'Balanced') {
      config.padding_enabled = true;
      config.cover_traffic_enabled = true;
      config.cover_interval_ms = 500;
      config.max_burst_packets = 2;
      config.custom_buckets = [];
    } else if (mode === 'MaxResilience') {
      config.padding_enabled = true;
      config.cover_traffic_enabled = true;
      config.cover_interval_ms = 150;
      config.max_burst_packets = 4;
      config.custom_buckets = [];
    }
    await persistConfig(config);
  }

  async function togglePadding() {
    config.padding_enabled = !config.padding_enabled;
    await persistConfig(config);
  }

  async function toggleCoverTraffic() {
    config.cover_traffic_enabled = !config.cover_traffic_enabled;
    await persistConfig(config);
  }

  async function setIntervalMs(interval: number) {
    config.cover_interval_ms = interval;
    await persistConfig(config);
  }

  async function setBurstMax(burst: number) {
    config.max_burst_packets = burst;
    await persistConfig(config);
  }

  async function runSimulation(size: number) {
    testPacketSize = size;
    if (!activeProfile?.id) return;
    simulating = true;
    try {
      const res = await simulateDaitaShaping(activeProfile.id, size);
      shapingResult = res;
    } catch (e) {
      console.warn('Simulation error:', e);
    } finally {
      simulating = false;
    }
  }

  // Active buckets string representation
  const activeBucketsDisplay = $derived.by(() => {
    if (config.mode === 'Disabled' || !config.padding_enabled) return 'NONE (RAW LENGTHS)';
    if (config.custom_buckets.length > 0) return config.custom_buckets.join(', ') + ' B';
    if (config.mode === 'LowOverhead') return '256, 1024, 1420 B';
    if (config.mode === 'MaxResilience') return '512, 1420 B';
    return '256, 512, 1024, 1420 B';
  });

  // Telemetry bandwidth calculations
  // Only counters yipd actually reported: no invented traffic (#110).
  const authenticBytes = $derived(daitaStats?.authentic_bytes ?? 0);
  const paddingBytes = $derived(daitaStats?.padding_bytes ?? 0);
  const coverBytes = $derived(daitaStats?.cover_bytes ?? 0);
  const totalBytes = $derived(authenticBytes + paddingBytes + coverBytes);
  const hasCounters = $derived(totalBytes > 0);
  const authenticPct = $derived(hasCounters ? (authenticBytes / totalBytes) * 100 : 0);
  const paddingPct = $derived(hasCounters ? (paddingBytes / totalBytes) * 100 : 0);
  const coverPct = $derived(hasCounters ? (coverBytes / totalBytes) * 100 : 0);
  const overheadPct = $derived(hasCounters ? (daitaStats?.overhead_percent ?? null) : null);
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-5 font-mono">
  <!-- Top Header Bar -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-cardBorder pb-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 {config.mode !== 'Disabled' && config.mode !== 'Off' ? 'bg-optimalGreen glow-green' : 'bg-neutral-600'} rounded-xs"></span>
      <div>
        <h2 class="text-xs font-bold tracking-widest text-neutral-200 uppercase">
          DAITA TRAFFIC ANALYSIS DEFENSE
        </h2>
        <div class="text-[10px] text-neutral-500">
          ALGORITHM: <span class="text-neutral-300">DISCRETE BUCKETING + COVER BURSTS</span> • STATUS: <span class="text-neonOrange">SAVED TO PROFILE, NOT APPLIED BY YIPD YET</span>
        </div>
      </div>
    </div>

    <div class="flex items-center gap-2">
      {#if saveSuccess}
        <span class="text-[10px] text-optimalGreen px-2 py-0.5 border border-optimalGreen/30 bg-optimalGreen/10 rounded">
          SAVED
        </span>
      {/if}
      <button
        onclick={() => setMode(config.mode === 'Disabled' || config.mode === 'Off' ? 'Balanced' : 'Disabled')}
        disabled={saving}
        class="text-xs font-bold px-3 py-1.5 rounded border transition-colors cursor-pointer {config.mode !== 'Disabled' && config.mode !== 'Off'
          ? 'border-optimalGreen bg-optimalGreen/10 text-optimalGreen hover:bg-optimalGreen/20 glow-green'
          : 'border-cardBorder bg-neutral-900 text-neutral-400 hover:text-neutral-200 hover:border-neutral-600'}"
      >
        {config.mode !== 'Disabled' && config.mode !== 'Off' ? 'DAITA ON (SAVED, NOT APPLIED)' : 'TURN ON DAITA (SAVED ONLY)'}
      </button>
    </div>
  </div>

  <!-- Mode Presets Selector Grid -->
  <div class="grid grid-cols-2 lg:grid-cols-4 gap-3">
    <!-- Preset 1: Disabled / Off -->
    <button
      onclick={() => setMode('Disabled')}
      class="text-left p-3 rounded border transition-all cursor-pointer {config.mode === 'Disabled' || config.mode === 'Off'
        ? 'border-neutral-500 bg-neutral-900/60'
        : 'border-cardBorder bg-neutral-950/40 hover:border-neutral-700'}"
    >
      <div class="flex items-center justify-between mb-1.5">
        <span class="text-xs font-bold {config.mode === 'Disabled' || config.mode === 'Off' ? 'text-neutral-200' : 'text-neutral-400'}">DISABLED</span>
        <span class="text-[9px] px-1.5 py-0.5 rounded border border-cardBorder text-neutral-500">0% OVR</span>
      </div>
      <p class="text-[10px] text-neutral-500 leading-tight">
        Raw payload sizes on wire. Zero padding or decoy overhead. High vulnerability to DPI packet size profiling.
      </p>
    </button>

    <!-- Preset 2: Low Overhead -->
    <button
      onclick={() => setMode('LowOverhead')}
      class="text-left p-3 rounded border transition-all cursor-pointer {config.mode === 'LowOverhead'
        ? 'border-optimalGreen bg-optimalGreen/10 glow-green'
        : 'border-cardBorder bg-neutral-950/40 hover:border-neutral-700'}"
    >
      <div class="flex items-center justify-between mb-1.5">
        <span class="text-xs font-bold {config.mode === 'LowOverhead' ? 'text-optimalGreen' : 'text-neutral-300'}">LOW OVERHEAD</span>
        <span class="text-[9px] px-1.5 py-0.5 rounded border border-optimalGreen/30 text-optimalGreen">5-10% OVR</span>
      </div>
      <p class="text-[10px] text-neutral-500 leading-tight">
        3-stage bucketing [256, 1024, 1420B], infrequent cover bursts (~800ms). Minimal bandwidth penalty for cellular networks.
      </p>
    </button>

    <!-- Preset 3: Balanced / Conservative -->
    <button
      onclick={() => setMode('Balanced')}
      class="text-left p-3 rounded border transition-all cursor-pointer {config.mode === 'Balanced' || config.mode === 'Conservative'
        ? 'border-neonOrange bg-neonOrange/10 glow-orange'
        : 'border-cardBorder bg-neutral-950/40 hover:border-neutral-700'}"
    >
      <div class="flex items-center justify-between mb-1.5">
        <span class="text-xs font-bold {config.mode === 'Balanced' || config.mode === 'Conservative' ? 'text-neonOrange' : 'text-neutral-300'}">BALANCED</span>
        <span class="text-[9px] px-1.5 py-0.5 rounded border border-neonOrange/30 text-neonOrange">15-25% OVR</span>
      </div>
      <p class="text-[10px] text-neutral-500 leading-tight">
        Standard DAITA defense. 4 discrete bucket boundaries with 500ms multi-packet decoy bursts during idle periods.
      </p>
    </button>

    <!-- Preset 4: Max Resilience / Aggressive -->
    <button
      onclick={() => setMode('MaxResilience')}
      class="text-left p-3 rounded border transition-all cursor-pointer {config.mode === 'MaxResilience' || config.mode === 'Aggressive'
        ? 'border-neonOrange bg-neonOrange/15 glow-orange'
        : 'border-cardBorder bg-neutral-950/40 hover:border-neutral-700'}"
    >
      <div class="flex items-center justify-between mb-1.5">
        <span class="text-xs font-bold {config.mode === 'MaxResilience' || config.mode === 'Aggressive' ? 'text-neonOrange' : 'text-neutral-300'}">MAX RESILIENCE</span>
        <span class="text-[9px] px-1.5 py-0.5 rounded border border-neonOrange/40 text-neonOrange">CBR STREAM</span>
      </div>
      <p class="text-[10px] text-neutral-500 leading-tight">
        Strict 2-bucket quantization [512, 1420B] with aggressive 150ms cover stream. Defeats advanced deep-learning flow classifiers.
      </p>
    </button>
  </div>

  <!-- Interactive Shaping Parameters & Telemetry -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    <!-- Fine-Tuning Controls -->
    <div class="bg-neutral-950/60 border border-cardBorder p-4 rounded space-y-3.5">
      <div class="text-[10px] text-neutral-500 uppercase tracking-wider">
        // SHAPING & COVER TRAFFIC PARAMETERS
      </div>

      <div class="space-y-2.5 text-xs">
        <label class="flex items-center justify-between cursor-pointer">
          <span class="text-neutral-300">Discrete Packet Bucketing</span>
          <input
            type="checkbox"
            checked={config.padding_enabled}
            onchange={togglePadding}
            class="accent-neonOrange cursor-pointer"
          />
        </label>

        <label class="flex items-center justify-between cursor-pointer">
          <span class="text-neutral-300">Stochastic Decoy Cover Bursts</span>
          <input
            type="checkbox"
            checked={config.cover_traffic_enabled}
            onchange={toggleCoverTraffic}
            class="accent-neonOrange cursor-pointer"
          />
        </label>

        <div class="flex items-center justify-between pt-1">
          <span class="text-neutral-400 text-[11px]">ACTIVE QUANTIZATION BUCKETS:</span>
          <span class="text-neonOrange font-bold text-[11px]">{activeBucketsDisplay}</span>
        </div>

        <!-- Cover Interval Selector -->
        <div class="pt-1 space-y-1">
          <div class="flex justify-between text-[10px] text-neutral-500">
            <span>IDLE COVER INTERVAL</span>
            <span class="text-neutral-300">{config.cover_interval_ms ? `${config.cover_interval_ms} ms` : 'OFF'}</span>
          </div>
          <div class="grid grid-cols-4 gap-1.5">
            {#each [150, 500, 800, 1200] as ms}
              <button
                onclick={() => setIntervalMs(ms)}
                class="py-1 text-[10px] rounded border transition-colors cursor-pointer {config.cover_interval_ms === ms
                  ? 'border-neonOrange bg-neonOrange/20 text-neonOrange font-bold'
                  : 'border-cardBorder bg-neutral-900/60 text-neutral-400 hover:text-neutral-200'}"
              >
                {ms}ms
              </button>
            {/each}
          </div>
        </div>

        <!-- Max Burst Selector -->
        <div class="pt-1 space-y-1">
          <div class="flex justify-between text-[10px] text-neutral-500">
            <span>MAX BURST PACKETS</span>
            <span class="text-neutral-300">{config.max_burst_packets} pkts</span>
          </div>
          <div class="grid grid-cols-4 gap-1.5">
            {#each [1, 2, 4, 8] as count}
              <button
                onclick={() => setBurstMax(count)}
                class="py-1 text-[10px] rounded border transition-colors cursor-pointer {config.max_burst_packets === count
                  ? 'border-optimalGreen bg-optimalGreen/20 text-optimalGreen font-bold'
                  : 'border-cardBorder bg-neutral-900/60 text-neutral-400 hover:text-neutral-200'}"
              >
                {count} pkts
              </button>
            {/each}
          </div>
        </div>
      </div>
    </div>

    <!-- Real-time DAITA Telemetry & Distribution Bar -->
    <div class="bg-neutral-950/60 border border-cardBorder p-4 rounded space-y-3.5">
      <div class="flex items-center justify-between">
        <span class="text-[10px] text-neutral-500 uppercase tracking-wider">// OVERHEAD TELEMETRY</span>
        <span class="text-xs font-bold px-2 py-0.5 rounded border border-neonOrange/40 bg-neonOrange/10 text-neonOrange glow-orange">
          {overheadPct != null ? `${overheadPct.toFixed(1)}% OVERHEAD` : 'NO DATA'}
        </span>
      </div>

      <div class="space-y-2 text-xs">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-optimalGreen"></span>
            <span class="text-neutral-400">Authentic Payloads:</span>
          </div>
          <span class="text-neutral-200 font-bold">{hasCounters ? `${formatBytes(authenticBytes)} (${authenticPct.toFixed(1)}%)` : 'NO DATA'}</span>
        </div>

        <div class="flex items-center justify-between">
          <div class="flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-neonOrange"></span>
            <span class="text-neutral-400">Length Padding:</span>
          </div>
          <span class="text-neonOrange font-bold">{hasCounters ? `${formatBytes(paddingBytes)} (${paddingPct.toFixed(1)}%)` : 'NO DATA'}</span>
        </div>

        <div class="flex items-center justify-between">
          <div class="flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full bg-neutral-400"></span>
            <span class="text-neutral-400">Decoy Cover Bursts:</span>
          </div>
          <span class="text-neutral-400 font-bold">{hasCounters ? `${formatBytes(coverBytes)} (${coverPct.toFixed(1)}%)` : 'NO DATA'}</span>
        </div>

        <!-- Stacked Distribution Bar -->
        <div class="w-full bg-neutral-900 rounded h-2 overflow-hidden flex border border-cardBorder mt-2">
          <div class="bg-optimalGreen h-full transition-all duration-300" style="width: {authenticPct}%" title="Authentic"></div>
          <div class="bg-neonOrange h-full transition-all duration-300" style="width: {paddingPct}%" title="Padding"></div>
          <div class="bg-neutral-500 h-full transition-all duration-300" style="width: {coverPct}%" title="Cover"></div>
        </div>

        <div class="flex items-center justify-between text-[10px] text-neutral-500 pt-1">
          <span>BURST MICRO-JITTER: <strong class="text-neutral-300">{hasCounters && daitaStats?.current_burst_jitter_ms != null ? `${daitaStats.current_burst_jitter_ms} ms` : 'NO DATA'}</strong></span>
          <span>{hasCounters ? '' : 'yipd does not report DAITA counters to the app yet'}</span>
        </div>
      </div>
    </div>
  </div>

  <!-- Interactive Live Packet Length Shaping Simulator -->
  <div class="bg-neutral-950/60 border border-cardBorder p-4 rounded space-y-3">
    <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-cardBorder/60 pb-2">
      <div class="flex items-center gap-2">
        <span class="text-xs font-bold text-neutral-200">// PACKET SHAPING SIMULATOR (SIMULATED, NOT LIVE TRAFFIC)</span>
        <span class="text-[10px] text-neutral-500">• TEST WIRE BUCKETING</span>
      </div>
      <div class="text-xs font-mono text-neutral-400">
        INPUT: <span class="text-neutral-200 font-bold">{testPacketSize} B</span> → WIRE: <span class="text-optimalGreen font-bold">{shapingResult.bucket} B</span> (<span class="text-neonOrange">+{shapingResult.padding_bytes} B</span>)
      </div>
    </div>

    <!-- Preset Payload Buttons -->
    <div class="flex flex-wrap gap-2 text-xs">
      <span class="text-[11px] text-neutral-500 self-center">TEST PAYLOADS:</span>
      <button
        onclick={() => runSimulation(64)}
        class="px-2 py-1 bg-neutral-900 hover:bg-neutral-800 text-neutral-300 text-[10px] font-bold rounded border border-cardBorder cursor-pointer transition-colors"
      >
        DNS (64B)
      </button>
      <button
        onclick={() => runSimulation(480)}
        class="px-2 py-1 bg-neutral-900 hover:bg-neutral-800 text-neutral-300 text-[10px] font-bold rounded border border-cardBorder cursor-pointer transition-colors"
      >
        TLS CLIENTHELLO (480B)
      </button>
      <button
        onclick={() => runSimulation(892)}
        class="px-2 py-1 bg-neutral-900 hover:bg-neutral-800 text-neutral-300 text-[10px] font-bold rounded border border-cardBorder cursor-pointer transition-colors"
      >
        HTTP GET (892B)
      </button>
      <button
        onclick={() => runSimulation(1340)}
        class="px-2 py-1 bg-neutral-900 hover:bg-neutral-800 text-neutral-300 text-[10px] font-bold rounded border border-cardBorder cursor-pointer transition-colors"
      >
        MEDIA CHUNK (1340B)
      </button>
    </div>

    <!-- Packet Sizing Slider -->
    <div class="space-y-1">
      <div class="flex justify-between text-[10px] text-neutral-500 font-mono">
        <span>RAW DATAGRAM: {testPacketSize} BYTES</span>
        <span>MAX OVERLAY MTU: 1420 BYTES</span>
      </div>
      <input
        type="range"
        min="20"
        max="1420"
        step="10"
        value={testPacketSize}
        oninput={(e) => runSimulation(parseInt((e.target as HTMLInputElement).value, 10))}
        class="w-full accent-neonOrange cursor-pointer"
      />
    </div>

    <!-- Visualized Wire Quantization Frame -->
    <div class="bg-card border border-cardBorder p-3 rounded space-y-2">
      <div class="flex justify-between text-[11px] font-mono">
        <span class="text-neutral-400">QUANTIZED WIRE FRAME (BUCKET {shapingResult.bucket} BYTES):</span>
        <span class="text-neonOrange">+{shapingResult.overhead_pct.toFixed(1)}% OVERHEAD</span>
      </div>

      <div class="w-full bg-neutral-900 rounded h-6 flex overflow-hidden border border-cardBorder relative">
        <div
          class="bg-optimalGreen/80 h-full flex items-center justify-center text-[10px] font-bold text-black transition-all duration-300 truncate px-1"
          style="width: {shapingResult.bucket > 0 ? (shapingResult.raw_len / shapingResult.bucket) * 100 : 100}%"
        >
          AUTHENTIC: {shapingResult.raw_len}B
        </div>
        {#if shapingResult.padding_bytes > 0}
          <div
            class="bg-neonOrange/80 h-full flex items-center justify-center text-[10px] font-bold text-black transition-all duration-300 truncate px-1"
            style="width: {(shapingResult.padding_bytes / shapingResult.bucket) * 100}%"
          >
            PADDING: {shapingResult.padding_bytes}B
          </div>
        {/if}
      </div>
    </div>
  </div>
</div>
