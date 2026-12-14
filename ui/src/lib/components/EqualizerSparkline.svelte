<script lang="ts">
  import type { TelemetrySnapshot } from '$lib/api';

  interface Props {
    telemetry: TelemetrySnapshot;
    connected: boolean;
  }

  let { telemetry, connected }: Props = $props();
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5">
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 bg-neonOrange rounded-sm"></span>
      <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
        THROUGHPUT & TELEMETRY
      </h2>
    </div>

    <!-- Live metrics summary pills -->
    <div class="flex items-center gap-3 text-[11px] font-mono text-neutral-400 flex-wrap">
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">DOWN:</span>
        <span class="font-semibold {connected ? 'text-neonOrange' : 'text-neutral-500'}">
          {telemetry.down_mbps.toFixed(1)} Mbps
        </span>
      </div>
      <span class="text-neutral-700">|</span>
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">UP:</span>
        <span class="font-semibold {connected ? 'text-neutral-200' : 'text-neutral-500'}">
          {telemetry.up_mbps.toFixed(1)} Mbps
        </span>
      </div>
      <span class="text-neutral-700">|</span>
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">RTT:</span>
        <span class="font-semibold text-optimalGreen">
          {telemetry.avg_rtt_ms.toFixed(1)} ms
        </span>
      </div>
      <span class="text-neutral-700">|</span>
      <div class="flex items-center gap-1.5">
        <span class="text-neutral-600">FEC:</span>
        <span class="text-neutral-500" title="The desktop app does not receive FEC counters from yipd yet">
          not reported
        </span>
      </div>
    </div>
  </div>

  <!-- Equalizer Sparkline Container -->
  <div class="relative bg-black border border-cardBorder rounded p-3 overflow-hidden">
    <!-- Subtle horizontal grid lines -->
    <div class="absolute inset-0 flex flex-col justify-between pointer-events-none opacity-20 px-3 py-2">
      <div class="border-b border-dashed border-neutral-700 w-full"></div>
      <div class="border-b border-dashed border-neutral-700 w-full"></div>
      <div class="border-b border-dashed border-neutral-700 w-full"></div>
    </div>

    <!-- Vertical Bar Visualizer -->
    <div class="relative flex items-end justify-between gap-1 h-20 sm:h-24">
      {#each telemetry.sparkline_samples as sample, idx (idx)}
        <div class="flex-1 flex flex-col items-center h-full justify-end group">
          <div
            class="w-full rounded-t-[1px] transition-all duration-300 {connected
              ? 'bg-gradient-to-t from-neonOrange/70 to-neonOrange hover:from-neonOrangeGlow hover:to-white'
              : 'bg-neutral-800'}"
            style="height: {connected ? Math.max(4, sample) : 4}%;"
          ></div>
        </div>
      {/each}
    </div>

    <!-- Footer metadata in sparkline box -->
    <div class="mt-2.5 pt-2 border-t border-cardBorder/60 flex items-center justify-between text-[10px] font-mono text-neutral-500">
      <div class="flex items-center gap-2">
        <span>WINDOW: 30 SAMPLES (1 Hz)</span>
        <span class="text-neutral-700">•</span>
        <span>REED-SOLOMON 10/4</span>
      </div>
      <div class="flex items-center gap-1.5">
        <span class="w-1.5 h-1.5 rounded-full bg-neutral-600"></span>
        <span class="text-neutral-400" title="DAITA settings are saved to the profile but not applied by yipd yet">DAITA: NOT APPLIED</span>
      </div>
    </div>
  </div>
</div>
