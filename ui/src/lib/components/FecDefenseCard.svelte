<script lang="ts">
  import {
    getFecConfig,
    updateFecConfig,
    simulateFecLoss,
    type Profile,
    type FecConfig,
    type FecMode,
    type FecCounters,
    type FecSimulationResult,
  } from '$lib/api';

  interface Props {
    activeProfile: Profile | undefined;
    fecCounters: FecCounters | undefined;
    onupdate?: (updatedProfile: Profile) => void;
  }

  let { activeProfile, fecCounters, onupdate }: Props = $props();

  const defaultConfig: FecConfig = {
    mode: 'Adaptive',
    redundancy_pct: 12,
    data_shards: 10,
    parity_shards: 2,
    adaptive_scaling: true,
    max_burst_recovery: 2,
  };
  let config = $state<FecConfig>({ ...defaultConfig });

  let simulation = $state<FecSimulationResult | null>(null);
  let selectedDropPattern = $state<'none' | 'light' | 'dual' | 'burst'>('dual');
  let saving = $state(false);

  $effect(() => {
    config = { ...(activeProfile?.fec_config ?? defaultConfig) };
  });

  async function applyPreset(mode: FecMode) {
    let newCfg: FecConfig;
    switch (mode) {
      case 'Off':
        newCfg = {
          mode: 'Off',
          redundancy_pct: 0,
          data_shards: 10,
          parity_shards: 0,
          adaptive_scaling: false,
          max_burst_recovery: 0,
        };
        break;
      case 'Low':
        newCfg = {
          mode: 'Low',
          redundancy_pct: 5,
          data_shards: 20,
          parity_shards: 1,
          adaptive_scaling: false,
          max_burst_recovery: 1,
        };
        break;
      case 'Adaptive':
        newCfg = {
          mode: 'Adaptive',
          redundancy_pct: 12,
          data_shards: 10,
          parity_shards: 2,
          adaptive_scaling: true,
          max_burst_recovery: 2,
        };
        break;
      case 'Hostile':
      case 'HostileWan':
        newCfg = {
          mode: mode,
          redundancy_pct: 30,
          data_shards: 7,
          parity_shards: 3,
          adaptive_scaling: false,
          max_burst_recovery: 3,
        };
        break;
      default:
        newCfg = {
          mode: 'Adaptive',
          redundancy_pct: 12,
          data_shards: 10,
          parity_shards: 2,
          adaptive_scaling: true,
          max_burst_recovery: 2,
        };
        break;
    }

    config = newCfg;
    await saveConfig(newCfg);
    runSimulation();
  }

  async function saveConfig(cfgToSave: FecConfig) {
    if (!activeProfile) return;
    saving = true;
    try {
      const updated = await updateFecConfig(activeProfile.id, cfgToSave);
      onupdate?.(updated);
    } catch (e) {
      console.error('Failed to update FEC config:', e);
    } finally {
      saving = false;
    }
  }

  async function runSimulation(pattern = selectedDropPattern) {
    selectedDropPattern = pattern;
    let drops: number[] = [];
    switch (pattern) {
      case 'none':
        drops = [];
        break;
      case 'light':
        drops = [2];
        break;
      case 'dual':
        drops = [1, 4];
        break;
      case 'burst':
        drops = [0, 1, 2, 3];
        break;
    }

    try {
      simulation = await simulateFecLoss(config.data_shards, config.parity_shards, drops);
    } catch (e) {
      console.warn('Simulation failed:', e);
    }
  }

  $effect(() => {
    // Run simulation whenever shards change
    runSimulation(selectedDropPattern);
  });
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5">
  <!-- Header Bar -->
  <div class="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-cardBorder gap-4">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
        <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
          REED-SOLOMON FEC WIRE RESILIENCE
        </h2>
        <span class="text-[10px] font-mono px-2 py-0.5 rounded border bg-neutral-900 border-neutral-800 text-neutral-500" title="FEC settings are saved to the profile but not applied by yipd yet">
          {config.mode === 'Off' ? 'FEC DISABLED' : `${config.mode.toUpperCase()} (SAVED, NOT APPLIED)`}
        </span>
      </div>
      <p class="text-[11px] font-mono text-neutral-500">
        KERNEL-BYPASS ERASURE CODING & ZERO-RETRANSMIT BURST LOSS REPAIR
      </p>
    </div>

    <!-- Active Redundancy Pill -->
    <div class="flex items-center gap-3 font-mono text-xs">
      <div class="flex items-center gap-2 px-3 py-1.5 rounded bg-black border border-cardBorder">
        <span class="text-neutral-500 text-[10px]">BLOCK SCHEME:</span>
        <span class="text-neutral-200 font-bold">{config.data_shards}K + {config.parity_shards}M</span>
      </div>
      <div class="flex items-center gap-2 px-3 py-1.5 rounded bg-black border border-cardBorder">
        <span class="text-neutral-500 text-[10px]">OVERHEAD:</span>
        <span class="text-neonOrange font-bold">+{config.redundancy_pct}%</span>
      </div>
    </div>
  </div>

  <!-- Presets Grid -->
  <div class="mt-4 space-y-3">
    <div class="text-[11px] font-mono text-neutral-400 font-semibold tracking-wider uppercase">
      REDUNDANCY PRESETS
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
      <!-- Off -->
      <button
        type="button"
        onclick={() => applyPreset('Off')}
        class="text-left p-3 rounded border transition-all {config.mode === 'Off'
          ? 'bg-neutral-900 border-neutral-700 shadow-sm'
          : 'bg-black border-cardBorder hover:border-neutral-800'}"
      >
        <div class="flex items-center justify-between">
          <span class="text-xs font-bold text-neutral-300">DISABLED</span>
          <span class="text-[10px] text-neutral-500">0% OVR</span>
        </div>
        <p class="text-[11px] text-neutral-500 mt-1.5 leading-relaxed">
          Zero parity shards. Pure wire-speed. Drops require L4 TCP retransmission.
        </p>
      </button>

      <!-- Low -->
      <button
        type="button"
        onclick={() => applyPreset('Low')}
        class="text-left p-3 rounded border transition-all {config.mode === 'Low'
          ? 'bg-optimalGreen/10 border-optimalGreen/60 text-optimalGreen shadow-glow-green'
          : 'bg-black border-cardBorder hover:border-neutral-800'}"
      >
        <div class="flex items-center justify-between">
          <span class="text-xs font-bold text-neutral-200">LOW OVERHEAD</span>
          <span class="text-[10px] text-optimalGreen font-bold">+5% OVR</span>
        </div>
        <p class="text-[11px] text-neutral-500 mt-1.5 leading-relaxed">
          20 data + 1 parity. Recovers isolated single packet loss with minimal tax.
        </p>
      </button>

      <!-- Adaptive / Balanced -->
      <button
        type="button"
        onclick={() => applyPreset('Adaptive')}
        class="text-left p-3 rounded border transition-all {config.mode === 'Adaptive'
          ? 'bg-neonOrange/10 border-neonOrange/60 text-neonOrange shadow-glow-orange'
          : 'bg-black border-cardBorder hover:border-neutral-800'}"
      >
        <div class="flex items-center justify-between">
          <span class="text-xs font-bold text-neutral-100">ADAPTIVE (AUTO)</span>
          <span class="text-[10px] text-neonOrange font-bold">+12% OVR</span>
        </div>
        <p class="text-[11px] text-neutral-500 mt-1.5 leading-relaxed">
          10 data + 2 parity. Dynamically adjusts parity ratio to match wire jitter.
        </p>
      </button>

      <!-- Hostile WAN -->
      <button
        type="button"
        onclick={() => applyPreset('HostileWan')}
        class="text-left p-3 rounded border transition-all {config.mode === 'HostileWan' || config.mode === 'Hostile'
          ? 'bg-amber-500/10 border-amber-400 text-amber-400 shadow-sm'
          : 'bg-black border-cardBorder hover:border-neutral-800'}"
      >
        <div class="flex items-center justify-between">
          <span class="text-xs font-bold text-neutral-200">HOSTILE WAN</span>
          <span class="text-[10px] text-amber-400 font-bold">+30% OVR</span>
        </div>
        <p class="text-[11px] text-neutral-500 mt-1.5 leading-relaxed">
          7 data + 3 parity. Recovers deep burst loss on hostile cellular/satellite paths.
        </p>
      </button>
    </div>
  </div>

  <!-- Interactive Burst Loss Simulator Probe -->
  <div class="mt-5 p-4 rounded bg-black border border-cardBorder space-y-4">
    <div class="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-cardBorder/60 gap-3">
      <div>
        <div class="text-xs font-mono font-bold text-neutral-300">
          // BURST LOSS RECOVERY SIMULATOR (SIMULATED, NOT LIVE TRAFFIC)
        </div>
        <div class="text-[11px] font-mono text-neutral-500">
          Inject synthetic packet erasures to verify Reed-Solomon algebraic reconstruction
        </div>
      </div>

      <!-- Injection Pattern Buttons -->
      <div class="flex items-center gap-1.5 font-mono text-[11px]">
        <span class="text-neutral-500 text-[10px] mr-1 uppercase">INJECT LOSS:</span>
        <button
          type="button"
          onclick={() => runSimulation('none')}
          class="px-2.5 py-1 rounded border text-xs transition-all {selectedDropPattern === 'none'
            ? 'bg-neutral-800 border-neutral-600 text-neutral-200 font-semibold'
            : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
        >
          0.00% LOSS (CLEAN)
        </button>
        <button
          type="button"
          onclick={() => runSimulation('light')}
          class="px-2.5 py-1 rounded border text-xs transition-all {selectedDropPattern === 'light'
            ? 'bg-optimalGreen/10 border-optimalGreen text-optimalGreen font-semibold'
            : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
        >
          1 DROP (LIGHT)
        </button>
        <button
          type="button"
          onclick={() => runSimulation('dual')}
          class="px-2.5 py-1 rounded border text-xs transition-all {selectedDropPattern === 'dual'
            ? 'bg-neonOrange/10 border-neonOrange text-neonOrange font-semibold shadow-glow-orange'
            : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
        >
          2 DROPS (DUAL)
        </button>
        <button
          type="button"
          onclick={() => runSimulation('burst')}
          class="px-2.5 py-1 rounded border text-xs transition-all {selectedDropPattern === 'burst'
            ? 'bg-amber-500/10 border-amber-400 text-amber-400 font-semibold'
            : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
        >
          4 DROPS (BURST)
        </button>
      </div>
    </div>

    <!-- Packet Slots Visual Track -->
    {#if simulation}
      <div class="space-y-2">
        <div class="flex items-center justify-between text-[10px] font-mono text-neutral-400">
          <span>PACKET SHARD SLOTS ({simulation.data_shards} DATA + {simulation.parity_shards} PARITY)</span>
          <span>ERASURE BUDGET: {simulation.parity_shards} DROPS MAX</span>
        </div>

        <!-- Shard Slots Array -->
        <div class="flex flex-wrap gap-1.5 p-3 rounded bg-neutral-950 border border-cardBorder">
          {#each simulation.packet_slots as slot, idx}
            {@const isData = idx < simulation.data_shards}
            <div
              class="flex flex-col items-center justify-center w-11 h-12 rounded border font-mono text-center transition-all {slot === 'DataIntact'
                ? 'bg-optimalGreen/5 border-optimalGreen/40 text-optimalGreen'
                : slot === 'DataRecovered'
                ? 'bg-optimalGreen/20 border-optimalGreen text-optimalGreen shadow-glow-green font-bold animate-pulse'
                : slot === 'DataUnrecoverable'
                ? 'bg-neonOrange/20 border-neonOrange text-neonOrange font-bold'
                : slot === 'ParityIntact'
                ? 'bg-indigo-950/40 border-indigo-500/40 text-indigo-300'
                : 'bg-neutral-900 border-neutral-800 text-neutral-600 line-through'}"
            >
              <span class="text-[9px] text-neutral-400 font-semibold">
                {isData ? `D${idx}` : `P${idx - simulation.data_shards}`}
              </span>
              <span class="text-[8px] font-bold mt-0.5">
                {#if slot === 'DataIntact'}
                  OK
                {:else if slot === 'DataRecovered'}
                  FIXED
                {:else if slot === 'DataUnrecoverable'}
                  LOST
                {:else if slot === 'ParityIntact'}
                  PARITY
                {:else}
                  DROP
                {/if}
              </span>
            </div>
          {/each}
        </div>
      </div>

      <!-- Simulation Outcome Status Banner -->
      <div class="p-3 rounded border font-mono text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3 {simulation.recovery_successful
        ? 'bg-optimalGreen/10 border-optimalGreen/40 text-optimalGreen'
        : 'bg-neonOrange/10 border-neonOrange/40 text-neonOrange'}">
        <div class="flex items-center gap-2">
          <span class="w-2 h-2 rounded-full {simulation.recovery_successful ? 'bg-optimalGreen glow-green' : 'bg-neonOrange glow-orange'}"></span>
          <span class="font-bold">
            {#if simulation.recovery_successful}
              100% RECOVERED — ZERO LATENCY RETRANSMISSION
            {:else}
              UNRECOVERABLE — ERASURE EXCEEDED PARITY QUORUM
            {/if}
          </span>
        </div>

        <div class="flex items-center gap-3 text-[11px]">
          <span>DROPPED: {simulation.dropped_count} / {simulation.total_shards}</span>
          <span class="text-neutral-700">|</span>
          <span>RECONSTRUCTED: {simulation.recovered_count}</span>
          <span class="text-neutral-700">|</span>
          <span>GOODPUT: {simulation.effective_goodput_pct.toFixed(1)}%</span>
        </div>
      </div>
    {/if}
  </div>

  <!-- Live Symbol Telemetry Diagnostics -->
  <div class="mt-4 pt-4 border-t border-cardBorder/60">
    <div class="text-[11px] font-mono text-neutral-400 font-semibold tracking-wider uppercase mb-3">
      LIVE SYMBOL RECOVERY DIAGNOSTICS
    </div>

    <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
      <!-- Transmitted Symbols -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">TRANSMITTED SYMBOLS</div>
        <div class="text-neutral-200 font-semibold mt-1">
          {fecCounters ? fecCounters.transmitted_symbols.toLocaleString() : 'NO DATA'}
        </div>
      </div>

      <!-- Recovered Packets -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">RECOVERED PACKETS</div>
        <div class="text-optimalGreen font-semibold mt-1">
          {fecCounters ? fecCounters.recovered_packets.toLocaleString() : 'NO DATA'}
        </div>
      </div>

      <!-- Unrecoverable Drops -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">UNRECOVERABLE DROPS</div>
        <div class="text-neutral-300 font-semibold mt-1">
          {fecCounters ? fecCounters.unrecoverable_burst_drops.toLocaleString() : 'NO DATA'}
        </div>
      </div>

      <!-- Redundancy Ratio -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">SAVED PARITY (NOT APPLIED)</div>
        <div class="text-neonOrange font-semibold mt-1">
          +{config.redundancy_pct}% OVERHEAD
        </div>
      </div>
    </div>
  </div>
</div>
