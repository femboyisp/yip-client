<script lang="ts">
  import {
    evaluateSplitRoute,
    type Profile,
    type SplitMode,
    type SplitTunnelConfig,
    type BypassStats,
    type SplitTunnelUpdate,
    type SplitDrift,
  } from '$lib/api';

  interface Props {
    activeProfile: Profile | undefined;
    bypassStats?: BypassStats;
    onupdate: (config: SplitTunnelConfig) => Promise<SplitTunnelUpdate>;
    /** Why yipd is not applying the active profile's split rules, if so. */
    splitWarning?: string | null;
    /** The profile shown is not the active one: yipd does not get its rules. */
    notApplied?: boolean;
    /** yipd runs other rules than this profile (set with the CLI, say). */
    splitDrift?: SplitDrift | null;
    /** Comparing yipd's rules with this profile's failed. */
    splitDriftUnverified?: boolean;
    /** The user chose to replace yipd's rules with this profile's. */
    onapplyprofilerules?: () => void | Promise<void>;
  }

  let {
    activeProfile,
    onupdate,
    splitWarning = null,
    notApplied = false,
    splitDrift = null,
    splitDriftUnverified = false,
    onapplyprofilerules,
  }: Props = $props();
  let applyingProfileRules = $state(false);
  function describeRules(enabled: boolean, mode: string, cidrs: string[]): string {
    if (!enabled) return 'off';
    return `${mode} ${cidrs.length > 0 ? cidrs.join(', ') : '(no CIDRs)'}`;
  }

  let config = $state<SplitTunnelConfig>({
    enabled: false,
    mode: 'Exclude',
    cidrs: [],
    domains: [],
    apps: [],
  });

  let newCidr = $state('');
  let newDomain = $state('');
  let newApp = $state('');
  let validationError = $state<string | null>(null);
  let saveSuccess = $state(false);
  // What yipd did with the last save: applied, or saved to the profile only.
  let applyResult = $state<SplitTunnelUpdate | null>(null);
  // An apply result belongs to one profile: drop it when the profile changes.
  let applyResultFor: string | undefined = undefined;
  $effect(() => {
    const id = activeProfile?.id;
    if (id !== applyResultFor) {
      applyResultFor = id;
      applyResult = null;
    }
  });
  let saving = $state(false);

  // Probe state
  let probeIp = $state('192.168.1.100');
  let probeDomain = $state('video.netflix.com');
  let probeApp = $state('steam');
  let probeResult = $state<'OVERLAY' | 'BYPASS' | null>(null);
  let probing = $state(false);

  $effect(() => {
    if (activeProfile?.split_tunnel) {
      config = {
        enabled: activeProfile.split_tunnel.enabled ?? false,
        mode: activeProfile.split_tunnel.mode ?? 'Exclude',
        cidrs: [...(activeProfile.split_tunnel.cidrs ?? [])],
        domains: [...(activeProfile.split_tunnel.domains ?? [])],
        apps: [...(activeProfile.split_tunnel.apps ?? [])],
      };
    } else {
      config = {
        enabled: false,
        mode: 'Exclude',
        cidrs: [],
        domains: [],
        apps: [],
      };
    }
  });

  async function persistConfig(updated: SplitTunnelConfig) {
    saving = true;
    validationError = null;
    try {
      applyResult = await onupdate(updated);
      saveSuccess = true;
      setTimeout(() => (saveSuccess = false), 2000);
    } catch (e: any) {
      validationError = e?.message || String(e);
    } finally {
      saving = false;
    }
  }

  async function toggleEnabled() {
    config.enabled = !config.enabled;
    await persistConfig(config);
  }

  async function setMode(mode: SplitMode) {
    config.mode = mode;
    await persistConfig(config);
  }

  async function handleAddCidr() {
    const val = newCidr.trim();
    if (!val) return;
    if (config.cidrs.includes(val)) {
      validationError = `CIDR rule '${val}' already exists`;
      return;
    }
    config.cidrs.push(val);
    newCidr = '';
    await persistConfig(config);
  }

  async function handleRemoveCidr(index: number) {
    config.cidrs.splice(index, 1);
    await persistConfig(config);
  }

  async function handleAddDomain() {
    const val = newDomain.trim();
    if (!val) return;
    if (config.domains.includes(val)) {
      validationError = `Domain rule '${val}' already exists`;
      return;
    }
    config.domains.push(val);
    newDomain = '';
    await persistConfig(config);
  }

  async function handleRemoveDomain(index: number) {
    config.domains.splice(index, 1);
    await persistConfig(config);
  }

  async function handleAddApp() {
    const val = newApp.trim();
    if (!val) return;
    if (config.apps.includes(val)) {
      validationError = `Application rule '${val}' already exists`;
      return;
    }
    config.apps.push(val);
    newApp = '';
    await persistConfig(config);
  }

  async function handleRemoveApp(index: number) {
    config.apps.splice(index, 1);
    await persistConfig(config);
  }

  async function handleRunProbe() {
    if (!activeProfile?.id) return;
    probing = true;
    try {
      const res = await evaluateSplitRoute(
        activeProfile.id,
        probeIp.trim() || undefined,
        probeDomain.trim() || undefined,
        probeApp.trim() || undefined
      );
      probeResult = res ? 'OVERLAY' : 'BYPASS';
    } catch (e: any) {
      console.warn('Probe evaluation error:', e);
      probeResult = null;
    } finally {
      probing = false;
    }
  }

</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-5 font-mono">
  <!-- Top Header Bar -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-cardBorder pb-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 {config.enabled ? 'bg-optimalGreen glow-green' : 'bg-neutral-600'} rounded-xs"></span>
      <div>
        <h2 class="text-xs font-bold tracking-widest text-neutral-200 uppercase">
          SPLIT-TUNNEL FILTERING & EXCLUSION ENGINE
        </h2>
        <div class="text-[10px] text-neutral-500">
          PROFILE: <span class="text-neutral-300">{activeProfile?.name ?? 'DEFAULT'}</span> • POLICY: <span class="text-neonOrange">{notApplied || splitWarning || splitDrift || splitDriftUnverified ? (config.mode === 'Exclude' ? 'EXCLUDE' : 'INCLUDE') : config.mode === 'Exclude' ? 'EXCLUDE / BLOCKS LISTED CIDRS' : 'INCLUDE / BLOCKS ALL OTHER TRAFFIC'}</span>
        </div>
      </div>
    </div>

    <div class="flex items-center gap-2">
      {#if saveSuccess}
        <span class="text-[10px] text-optimalGreen px-2 py-0.5 border border-optimalGreen/30 bg-optimalGreen/10 rounded">
          SAVED
        </span>
      {/if}
      {#if applyResult}
        <span
          data-testid="split-apply-status"
          class="text-[10px] px-2 py-0.5 border rounded {applyResult.applied
            ? 'text-amber-400 border-amber-500/40 bg-amber-500/10'
            : 'text-neutral-400 border-neutral-700 bg-neutral-900'}"
        >
          {applyResult.applied ? 'APPLIED BY YIPD' : 'SAVED TO PROFILE, NOT APPLIED'}
        </span>
      {/if}
      <button
        onclick={toggleEnabled}
        disabled={saving}
        class="text-xs font-bold px-3 py-1.5 rounded border transition-colors cursor-pointer {config.enabled
          ? 'border-optimalGreen bg-optimalGreen/10 text-optimalGreen hover:bg-optimalGreen/20 glow-green'
          : 'border-cardBorder bg-neutral-900 text-neutral-400 hover:text-neutral-200 hover:border-neutral-600'}"
      >
        {config.enabled ? 'SPLIT TUNNEL ON' : 'ENABLE SPLIT TUNNEL'}
      </button>
    </div>
  </div>

  {#if splitWarning}
    <div class="p-2.5 rounded bg-red-950/40 border border-red-700 text-red-300 text-[11px] font-bold leading-snug" data-testid="split-push-warning">
      SPLIT RULES NOT APPLIED: {splitWarning}
    </div>
  {/if}

  {#if splitDriftUnverified && !splitDrift}
    <div class="p-2.5 rounded bg-red-950/40 border border-red-700 text-red-300 text-[11px] font-bold leading-snug" data-testid="split-drift-unverified">
      Could not verify yipd's split rules
    </div>
  {/if}

  {#if splitDrift}
    <div class="p-2.5 rounded bg-red-950/40 border border-red-700 text-red-300 text-[11px] leading-snug space-y-1" data-testid="split-drift">
      {#if splitDrift.unreadable}
        <div class="font-bold">{splitDrift.unreadable}</div>
      {:else if splitDrift.after_disconnect}
        <div class="font-bold" data-testid="split-rules-after-disconnect">DISCONNECTED, BUT YIPD KEEPS RUNNING AND STILL APPLIES SPLIT RULES</div>
        <div>yipd: {describeRules(splitDrift.yipd_enabled, splitDrift.yipd_mode, splitDrift.yipd_cidrs)}</div>
      {:else}
        <div class="font-bold">YIPD RUNS OTHER SPLIT RULES THAN THIS PROFILE (SET WITH THE CLI, OR BEFORE THE APP STARTED)</div>
        <div>yipd: {describeRules(splitDrift.yipd_enabled, splitDrift.yipd_mode, splitDrift.yipd_cidrs)}</div>
      {/if}
      <div>this profile: {describeRules(splitDrift.profile_enabled, splitDrift.profile_mode, splitDrift.profile_cidrs)}</div>
      <div>yipd's rules are left as they are unless you replace them.</div>
      <button
        type="button"
        data-testid="apply-profile-split-rules"
        disabled={applyingProfileRules}
        class="mt-1 px-2 py-0.5 border border-red-700 text-[10px] cursor-pointer"
        onclick={async () => {
          applyingProfileRules = true;
          try {
            await onapplyprofilerules?.();
          } finally {
            applyingProfileRules = false;
          }
        }}
      >
        REPLACE YIPD'S RULES WITH THIS PROFILE'S
      </button>
    </div>
  {/if}

  <!-- What yipd really does with these rules today (femboyisp/yip#559). -->
  <div class="p-2.5 rounded bg-amber-950/30 border border-amber-500/40 text-amber-300 text-[11px] leading-snug">
    {#if notApplied}
      These rules are saved to this profile only: this is not the active network.
    {:else if splitWarning}
      These rules are saved to this profile; yipd is not running them (see the warning above).
    {:else if splitDriftUnverified}
      These rules are saved to this profile; whether yipd runs them could not be checked.
    {:else if splitDrift}
      {splitDrift.unreadable
        ? 'yipd could not say which split rules it runs.'
        : 'These rules are saved to this profile only: yipd runs the rules shown above.'}
    {:else if !activeProfile?.split_tunnel}
      This profile has no split rules on.
    {:else if !config.enabled}
      Split tunnel is off: no split rules are enforced.
    {:else if config.mode === 'Exclude'}
      yipd currently BLOCKS traffic to the listed CIDRs instead of bypassing the tunnel
      (femboyisp/yip#559).
    {:else}
      yipd currently BLOCKS all traffic outside the listed CIDRs instead of sending it
      outside the tunnel (femboyisp/yip#559).
    {/if} Domain and app rules are saved to the profile only: yipd does not
    enforce them. Rules reach yipd only for the active network.
    {#if applyResult}
      <div class="mt-1 text-neutral-300">{applyResult.message}</div>
    {/if}
  </div>

  {#if validationError}
    <div class="p-2.5 rounded bg-red-950/40 border border-red-500/40 text-red-400 text-xs flex items-center justify-between">
      <span>ERROR: {validationError}</span>
      <button onclick={() => (validationError = null)} class="text-neutral-400 hover:text-neutral-200 text-xs cursor-pointer">[X]</button>
    </div>
  {/if}

  <!-- Split Mode Controls & Summary -->
  <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
    <!-- Policy Mode Selector -->
    <div class="bg-neutral-950/60 border border-cardBorder p-3 rounded space-y-2">
      <div class="text-[10px] text-neutral-500 uppercase tracking-wider">
        // ROUTING FILTER MODE
      </div>
      <div class="flex gap-2 text-xs">
        <button
          onclick={() => setMode('Exclude')}
          class="flex-1 py-1.5 px-2 rounded border text-center transition-colors cursor-pointer {config.mode === 'Exclude'
            ? 'border-neonOrange bg-neonOrange/15 text-neonOrange font-bold glow-orange'
            : 'border-cardBorder bg-neutral-900/50 text-neutral-400 hover:text-neutral-200'}"
        >
          EXCLUDE
        </button>
        <button
          onclick={() => setMode('Include')}
          class="flex-1 py-1.5 px-2 rounded border text-center transition-colors cursor-pointer {config.mode === 'Include'
            ? 'border-optimalGreen bg-optimalGreen/15 text-optimalGreen font-bold glow-green'
            : 'border-cardBorder bg-neutral-900/50 text-neutral-400 hover:text-neutral-200'}"
        >
          INCLUDE
        </button>
      </div>
      <p class="text-[10px] text-neutral-500 leading-tight">
        {config.mode === 'Exclude'
          ? 'Intended: matched CIDRs skip the mesh. Today yipd blocks traffic to them (yip#559).'
          : 'Intended: only matched CIDRs route into the mesh. Today yipd blocks all traffic to other addresses (yip#559).'}
      </p>
    </div>

    <!-- Active Filter Counter Matrix -->
    <div class="bg-neutral-950/60 border border-cardBorder p-3 rounded space-y-2">
      <div class="text-[10px] text-neutral-500 uppercase tracking-wider">
        // SAVED RULES
      </div>
      <div class="grid grid-cols-3 gap-2 text-center">
        <div class="bg-card p-1.5 rounded border border-cardBorder">
          <div class="text-xs font-bold text-neutral-200">{config.cidrs.length}</div>
          <div class="text-[9px] text-neutral-500">CIDRS</div>
        </div>
        <div class="bg-card p-1.5 rounded border border-cardBorder">
          <div class="text-xs font-bold text-neutral-200">{config.domains.length}</div>
          <div class="text-[9px] text-neutral-500">DOMAINS</div>
        </div>
        <div class="bg-card p-1.5 rounded border border-cardBorder">
          <div class="text-xs font-bold text-neutral-200">{config.apps.length}</div>
          <div class="text-[9px] text-neutral-500">APPS</div>
        </div>
      </div>
      <div class="text-[10px] text-neutral-400 flex items-center justify-between">
        <span>TOTAL RULES:</span>
        <span class="text-neonOrange font-bold">{config.cidrs.length + config.domains.length + config.apps.length}</span>
      </div>
    </div>

    <!-- Live Bypass Telemetry -->
    <div class="bg-neutral-950/60 border border-cardBorder p-3 rounded space-y-2">
      <div class="text-[10px] text-neutral-500 uppercase tracking-wider">
        // SPLIT RULE COUNTERS
      </div>
      <div class="space-y-1.5 text-[11px]">
        <div class="flex items-center justify-between" data-testid="split-counters">
          <span class="text-neutral-400">DROPPED BY SPLIT RULES:</span>
          <span class="text-neutral-500 font-bold">NO DATA</span>
        </div>
        <div class="text-[10px] text-neutral-500">
          The app does not read yipd's split counters yet.
        </div>
      </div>
    </div>
  </div>

  <!-- Interactive Filter Lists (CIDRs, Domains, Applications) -->
  <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
    <!-- 1. Destination CIDRs -->
    <div class="bg-neutral-950/40 border border-cardBorder p-3.5 rounded space-y-3">
      <div class="flex items-center justify-between">
        <span class="text-xs font-bold text-neutral-300">// IP CIDRS</span>
        <span class="text-[10px] text-neutral-500">{config.cidrs.length} SAVED</span>
      </div>

      <div class="flex gap-1.5">
        <input
          type="text"
          placeholder="e.g. 192.168.1.0/24"
          bind:value={newCidr}
          onkeydown={(e) => e.key === 'Enter' && handleAddCidr()}
          class="flex-1 bg-black border border-cardBorder text-neutral-200 text-xs px-2.5 py-1.5 rounded focus:outline-none focus:border-neonOrange transition-colors placeholder:text-neutral-600"
        />
        <button
          onclick={handleAddCidr}
          class="px-2.5 py-1.5 bg-neutral-900 hover:bg-neutral-800 text-neutral-200 text-xs font-bold rounded border border-cardBorder cursor-pointer transition-colors"
        >
          [+]
        </button>
      </div>

      <div class="space-y-1.5 max-h-44 overflow-y-auto pr-1">
        {#if config.cidrs.length === 0}
          <div class="text-[11px] text-neutral-600 italic py-2 text-center">No CIDR rules configured</div>
        {:else}
          {#each config.cidrs as cidr, i}
            <div class="flex items-center justify-between bg-card border border-cardBorder px-2.5 py-1 rounded text-xs">
              <span class="text-neutral-300 font-mono text-[11px] truncate">{cidr}</span>
              <button
                onclick={() => handleRemoveCidr(i)}
                class="text-neutral-500 hover:text-red-400 text-xs px-1 cursor-pointer transition-colors"
                title="Remove CIDR rule"
              >
                [x]
              </button>
            </div>
          {/each}
        {/if}
      </div>
    </div>

    <!-- 2. Destination Domains -->
    <div class="bg-neutral-950/40 border border-cardBorder p-3.5 rounded space-y-3">
      <div class="flex items-center justify-between">
        <span class="text-xs font-bold text-neutral-300">// DOMAINS & WILDCARDS</span>
        <span class="text-[10px] text-neutral-500">{config.domains.length} SAVED · NOT ENFORCED</span>
      </div>

      <div class="flex gap-1.5">
        <input
          type="text"
          placeholder="e.g. *.netflix.com"
          bind:value={newDomain}
          onkeydown={(e) => e.key === 'Enter' && handleAddDomain()}
          class="flex-1 bg-black border border-cardBorder text-neutral-200 text-xs px-2.5 py-1.5 rounded focus:outline-none focus:border-neonOrange transition-colors placeholder:text-neutral-600"
        />
        <button
          onclick={handleAddDomain}
          class="px-2.5 py-1.5 bg-neutral-900 hover:bg-neutral-800 text-neutral-200 text-xs font-bold rounded border border-cardBorder cursor-pointer transition-colors"
        >
          [+]
        </button>
      </div>

      <div class="space-y-1.5 max-h-44 overflow-y-auto pr-1">
        {#if config.domains.length === 0}
          <div class="text-[11px] text-neutral-600 italic py-2 text-center">No domain rules configured</div>
        {:else}
          {#each config.domains as domain, i}
            <div class="flex items-center justify-between bg-card border border-cardBorder px-2.5 py-1 rounded text-xs">
              <span class="text-neutral-300 font-mono text-[11px] truncate">{domain}</span>
              <button
                onclick={() => handleRemoveDomain(i)}
                class="text-neutral-500 hover:text-red-400 text-xs px-1 cursor-pointer transition-colors"
                title="Remove domain rule"
              >
                [x]
              </button>
            </div>
          {/each}
        {/if}
      </div>
    </div>

    <!-- 3. Applications / Binaries -->
    <div class="bg-neutral-950/40 border border-cardBorder p-3.5 rounded space-y-3">
      <div class="flex items-center justify-between">
        <span class="text-xs font-bold text-neutral-300">// APPLICATIONS & BINARIES</span>
        <span class="text-[10px] text-neutral-500">{config.apps.length} SAVED · NOT ENFORCED</span>
      </div>

      <div class="flex gap-1.5">
        <input
          type="text"
          placeholder="e.g. steam, discord"
          bind:value={newApp}
          onkeydown={(e) => e.key === 'Enter' && handleAddApp()}
          class="flex-1 bg-black border border-cardBorder text-neutral-200 text-xs px-2.5 py-1.5 rounded focus:outline-none focus:border-neonOrange transition-colors placeholder:text-neutral-600"
        />
        <button
          onclick={handleAddApp}
          class="px-2.5 py-1.5 bg-neutral-900 hover:bg-neutral-800 text-neutral-200 text-xs font-bold rounded border border-cardBorder cursor-pointer transition-colors"
        >
          [+]
        </button>
      </div>

      <div class="space-y-1.5 max-h-44 overflow-y-auto pr-1">
        {#if config.apps.length === 0}
          <div class="text-[11px] text-neutral-600 italic py-2 text-center">No app rules configured</div>
        {:else}
          {#each config.apps as app, i}
            <div class="flex items-center justify-between bg-card border border-cardBorder px-2.5 py-1 rounded text-xs">
              <span class="text-neutral-300 font-mono text-[11px] truncate">{app}</span>
              <button
                onclick={() => handleRemoveApp(i)}
                class="text-neutral-500 hover:text-red-400 text-xs px-1 cursor-pointer transition-colors"
                title="Remove app rule"
              >
                [x]
              </button>
            </div>
          {/each}
        {/if}
      </div>
    </div>
  </div>

  <!-- Interactive Live Route Evaluation Probe -->
  <div class="bg-neutral-950/60 border border-cardBorder p-4 rounded space-y-3">
    <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-cardBorder/60 pb-2">
      <div class="flex items-center gap-2">
        <span class="text-xs font-bold text-neutral-200">// RULE MATCH CHECK</span>
        <span class="text-[10px] text-neutral-500">• EVALUATES THE SAVED RULES LOCALLY, NOT YIPD</span>
      </div>
      {#if probeResult}
        <div class="text-xs font-bold px-2 py-0.5 rounded border {probeResult === 'OVERLAY'
          ? 'border-optimalGreen bg-optimalGreen/15 text-optimalGreen glow-green'
          : 'border-neonOrange bg-neonOrange/15 text-neonOrange glow-orange'}">
          {probeResult === 'OVERLAY' ? '● SENT THROUGH THE TUNNEL' : '○ OUTSIDE THE TUNNEL: YIPD DROPS IT (YIP#559)'}
        </div>
      {/if}
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
      <div>
        <label for="probe-ip-input" class="block text-[10px] text-neutral-500 mb-1">PROBE IP ADDR</label>
        <input
          id="probe-ip-input"
          type="text"
          placeholder="192.168.1.100"
          bind:value={probeIp}
          class="w-full bg-black border border-cardBorder text-neutral-200 text-xs px-2.5 py-1.5 rounded focus:outline-none focus:border-neonOrange transition-colors font-mono"
        />
      </div>
      <div>
        <label for="probe-domain-input" class="block text-[10px] text-neutral-500 mb-1">PROBE DOMAIN</label>
        <input
          id="probe-domain-input"
          type="text"
          placeholder="video.netflix.com"
          bind:value={probeDomain}
          class="w-full bg-black border border-cardBorder text-neutral-200 text-xs px-2.5 py-1.5 rounded focus:outline-none focus:border-neonOrange transition-colors font-mono"
        />
      </div>
      <div>
        <label for="probe-app-input" class="block text-[10px] text-neutral-500 mb-1">PROBE APP PROCESS</label>
        <input
          id="probe-app-input"
          type="text"
          placeholder="steam"
          bind:value={probeApp}
          class="w-full bg-black border border-cardBorder text-neutral-200 text-xs px-2.5 py-1.5 rounded focus:outline-none focus:border-neonOrange transition-colors font-mono"
        />
      </div>
    </div>

    <div class="flex justify-end pt-1">
      <button
        onclick={handleRunProbe}
        disabled={probing}
        class="px-4 py-1.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange hover:text-white border border-neonOrange/40 hover:border-neonOrange text-xs font-bold rounded transition-colors cursor-pointer glow-orange"
      >
        {probing ? 'EVALUATING...' : 'TEST ROUTE DECISION'}
      </button>
    </div>
  </div>
</div>
