<script lang="ts">
  import {
    formatRtt,
    getDnsConfig,
    updateDnsConfig,
    resolveDnsQuery,
    renameProfileDevice,
    setProfileMdns,
    sanitizeDnsLabel,
    type MagicDnsConfig,
    type DohProvider,
    type DnsResolutionResult,
    type Profile,
  } from '$lib/api';

  interface Props {
    activeProfile?: Profile;
    onupdate?: (updated: Profile) => void;
  }

  let { activeProfile, onupdate }: Props = $props();

  let config = $state<MagicDnsConfig>({
    enabled: true,
    magic_domain: 'yip',
    search_domains: ['yip', 'femboy.mesh'],
    upstreams: [
      { server: '1.1.1.1', protocol: 'DoH', port: 443 },
      { server: '9.9.9.9', protocol: 'DoH', port: 443 },
    ],
    doh_provider: 'Cloudflare',
    route_all_dns: true,
    mdns_enabled: false,
    records: [],
  });

  let testDomain = $state('');
  let resolving = $state(false);
  let queryResult = $state<DnsResolutionResult | null>(null);
  let errorMessage = $state<string | null>(null);
  let deviceNameInput = $state('device');
  let lastSyncedDeviceKey = $state('');
  let mdnsEnabled = $state(false);
  let savingDeviceName = $state(false);

  $effect(() => {
    const syncKey = `${activeProfile?.id ?? ''}:${activeProfile?.device_name ?? ''}`;
    if (syncKey !== lastSyncedDeviceKey) {
      lastSyncedDeviceKey = syncKey;
      deviceNameInput = activeProfile?.device_name ?? 'device';
    }
    mdnsEnabled = activeProfile?.mdns_enabled ?? activeProfile?.magic_dns?.mdns_enabled ?? false;
  });

  async function handleSaveDeviceName() {
    if (!activeProfile?.id) return;
    savingDeviceName = true;
    errorMessage = null;
    try {
      const updated = await renameProfileDevice(activeProfile.id, deviceNameInput);
      const nextName = updated.device_name ?? sanitizeDnsLabel(deviceNameInput);
      deviceNameInput = nextName;
      lastSyncedDeviceKey = `${updated.id}:${nextName}`;
      onupdate?.(updated);
    } catch (e) {
      errorMessage = `Failed to rename device: ${e}`;
    } finally {
      savingDeviceName = false;
    }
  }

  async function toggleMdns() {
    const next = !mdnsEnabled;
    mdnsEnabled = next;
    config = { ...config, mdns_enabled: next };
    if (activeProfile?.id) {
      try {
        const updated = await setProfileMdns(activeProfile.id, next);
        onupdate?.(updated);
      } catch (e) {
        mdnsEnabled = !next;
        config = { ...config, mdns_enabled: !next };
        errorMessage = `Failed to toggle mDNS: ${e}`;
      }
    }
  }

  // A profile without saved DNS settings (one just restored, say) shows the
  // defaults, not what the card showed before.
  $effect(() => {
    const profile = activeProfile;
    if (profile?.magic_dns) {
      config = { ...profile.magic_dns };
      return;
    }
    let stale = false;
    getDnsConfig(profile?.id)
      .then((loaded) => {
        // mDNS is saved on the profile itself too: keep it.
        if (!stale) config = { ...loaded, mdns_enabled: profile?.mdns_enabled ?? loaded.mdns_enabled };
      })
      .catch((e) => console.warn('Failed to load DNS config:', e));
    return () => {
      stale = true;
    };
  });

  async function persistConfig(updated: MagicDnsConfig) {
    config = updated;
    if (activeProfile?.id) {
      try {
        const prof = await updateDnsConfig(activeProfile.id, updated);
        onupdate?.(prof);
      } catch (e) {
        errorMessage = `Failed to persist DNS settings: ${e}`;
        setTimeout(() => {
          errorMessage = null;
        }, 4000);
      }
    }
  }

  function toggleMagicDns() {
    persistConfig({
      ...config,
      enabled: !config.enabled,
    });
  }

  function toggleRouteAllDns() {
    persistConfig({
      ...config,
      route_all_dns: !config.route_all_dns,
    });
  }

  function selectDohProvider(provider: DohProvider) {
    persistConfig({
      ...config,
      doh_provider: provider,
    });
  }

  async function handleResolveQuery(overrideDomain?: string) {
    const target = overrideDomain ?? testDomain;
    if (!target.trim()) return;

    resolving = true;
    errorMessage = null;
    try {
      queryResult = await resolveDnsQuery(target.trim(), activeProfile?.id);
    } catch (e) {
      errorMessage = `DNS resolution failed: ${e}`;
    } finally {
      resolving = false;
    }
  }

  const dohProviders: { id: DohProvider; label: string; desc: string }[] = [
    { id: 'Cloudflare', label: 'CLOUDFLARE', desc: '1.1.1.1 / 1.0.0.1' },
    { id: 'Quad9', label: 'QUAD9', desc: '9.9.9.9 (Malware Block + DNSSEC)' },
    { id: 'Mullvad', label: 'MULLVAD', desc: '194.242.2.3 (Ad & Tracker Block)' },
    { id: { Custom: 'https://custom.dns/query' }, label: 'CUSTOM', desc: 'Custom HTTPS Endpoint' },
  ];

  function isProviderSelected(p: DohProvider): boolean {
    if (typeof config.doh_provider === 'string' && typeof p === 'string') {
      return config.doh_provider === p;
    }
    if (typeof config.doh_provider === 'object' && typeof p === 'object') {
      return true;
    }
    return false;
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5">
  <!-- Header Bar -->
  <div class="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-cardBorder gap-4">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
        <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
          MAGICDNS OVERLAY SPLITTER & RESOLVER
        </h2>
        <span
          class="text-[10px] font-mono px-2 py-0.5 rounded border {config.enabled
            ? 'border-optimalGreen/50 bg-optimalGreen/10 text-optimalGreen'
            : 'border-neutral-800 bg-neutral-900 text-neutral-500'}"
        >
          {config.enabled ? 'MAGICDNS ON' : 'MAGICDNS DISABLED'}
        </span>
      </div>
      <p class="text-[11px] font-mono text-neutral-500">
        YIP MESH NAME RESOLUTION (.YIP) AND DOH/DOT UPSTREAMS (SAVED SETTINGS)
      </p>
      <p class="text-[11px] font-mono text-neutral-500">
        STATUS: <span class="text-neonOrange" data-testid="dns-apply-status">SAVED TO PROFILE, NOT APPLIED BY YIPD YET</span>
      </p>
    </div>

    <!-- Master Action Toggles -->
    <div class="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onclick={toggleMagicDns}
        class="px-3 py-1.5 rounded font-mono text-xs font-semibold uppercase tracking-wider transition-all border {config.enabled
          ? 'bg-optimalGreen/10 border-optimalGreen text-optimalGreen'
          : 'bg-black border-neutral-700 text-neutral-400 hover:border-neutral-500'}"
      >
        {config.enabled ? 'MAGICDNS ON' : 'ENABLE MAGICDNS'}
      </button>

      <button
        type="button"
        onclick={toggleRouteAllDns}
        class="px-3 py-1.5 rounded font-mono text-xs font-semibold uppercase tracking-wider transition-all border {config.route_all_dns
          ? 'bg-neonOrange/10 border-neonOrange text-neonOrange shadow-glow-orange'
          : 'bg-black border-neutral-700 text-neutral-400 hover:border-neutral-500'}"
      >
        {config.route_all_dns ? 'ROUTE ALL DNS: ON' : 'ROUTE ALL DNS'}
      </button>

      <button
        type="button"
        onclick={toggleMdns}
        class="px-3 py-1.5 rounded font-mono text-xs font-semibold uppercase tracking-wider transition-all border {mdnsEnabled
          ? 'bg-optimalGreen/10 border-optimalGreen text-optimalGreen'
          : 'bg-black border-neutral-700 text-neutral-400 hover:border-neutral-500'}"
      >
        {mdnsEnabled ? 'MDNS ON' : 'MDNS OFF'}
      </button>
    </div>
  </div>

  <!-- Device Name & Mesh FQDN Identity (#64) -->
  <div class="mt-4 p-3 bg-black border border-cardBorder rounded font-mono flex flex-col sm:flex-row sm:items-center justify-between gap-3">
    <div class="space-y-0.5">
      <div class="text-[11px] text-neutral-400 uppercase tracking-wider">DEVICE MESH NAME</div>
      <div class="text-xs text-optimalGreen">
        {sanitizeDnsLabel(deviceNameInput)}.{sanitizeDnsLabel(activeProfile?.name ?? activeProfile?.network_id ?? 'mesh')}.{config.magic_domain || 'yip'}
      </div>
    </div>
    <form
      class="flex items-center gap-2"
      onsubmit={(e) => {
        e.preventDefault();
        handleSaveDeviceName();
      }}
    >
      <input
        type="text"
        bind:value={deviceNameInput}
        maxlength="63"
        placeholder="my-laptop"
        class="bg-neutral-950 border border-cardBorder rounded px-2.5 py-1.5 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
      />
      <button
        type="submit"
        disabled={savingDeviceName || !activeProfile?.id}
        class="px-3 py-1.5 rounded font-mono text-xs font-semibold uppercase tracking-wider border border-neonOrange/60 bg-neonOrange/10 text-neonOrange hover:bg-neonOrange/20 disabled:opacity-40"
      >
        {savingDeviceName ? 'SAVING...' : 'RENAME'}
      </button>
    </form>
  </div>

  {#if errorMessage}
    <div class="mt-4 p-3 bg-red-950/40 border border-red-500/50 rounded text-red-400 text-xs font-mono">
      // ERROR: {errorMessage}
    </div>
  {/if}

  <!-- Main Grid: Upstream DoH Providers & Search Domains -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
    <!-- Left: DoH provider preference. The app does no encrypted DNS yet:
         no TLS version, HTTP version or port is claimed. -->
    <div class="p-3 bg-black border border-cardBorder rounded font-mono space-y-3">
      <div class="flex items-center justify-between text-xs text-neutral-400 font-semibold border-b border-cardBorder pb-2">
        <span>DOH PROVIDER</span>
      </div>
      <div class="text-[10px] text-neutral-500" data-testid="dns-doh-not-used">
        SAVED WITH THE PROFILE. THIS APP DOES NOT SEND DNS OVER HTTPS OR TLS YET.
      </div>

      <div class="grid grid-cols-2 gap-2">
        {#each dohProviders as provider}
          <button
            type="button"
            onclick={() => selectDohProvider(provider.id)}
            class="p-2.5 rounded border text-left transition-all {isProviderSelected(provider.id)
              ? 'border-neonOrange bg-neonOrange/10 text-white'
              : 'border-cardBorder bg-neutral-950/60 text-neutral-400 hover:border-neutral-700'}"
          >
            <div class="text-xs font-bold {isProviderSelected(provider.id) ? 'text-neonOrange' : 'text-neutral-300'}">
              {provider.label}
            </div>
            <div class="text-[10px] text-neutral-500 mt-0.5 truncate">
              {provider.desc}
            </div>
          </button>
        {/each}
      </div>

    </div>

    <!-- Right: Search Domains & Static Mesh Records -->
    <div class="p-3 bg-black border border-cardBorder rounded font-mono space-y-3">
      <div class="flex items-center justify-between text-xs text-neutral-400 font-semibold border-b border-cardBorder pb-2">
        <span>SEARCH DOMAINS & MESH OVERLAY ZONE</span>
        <span class="text-[10px] text-neonOrange">ROOT: .{config.magic_domain}</span>
      </div>

      <!-- Search Domain Tags -->
      <div>
        <div class="text-[10px] text-neutral-500 uppercase mb-1.5">SEARCH DOMAINS</div>
        <div class="flex flex-wrap gap-1.5">
          {#each config.search_domains as domain}
            <span class="px-2 py-0.5 bg-neutral-900 border border-cardBorder rounded text-[11px] text-neutral-300">
              .{domain}
            </span>
          {/each}
        </div>
      </div>

      <!-- Static Records List -->
      <div class="pt-2 border-t border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase mb-1.5">LOCAL MESH RECORDS</div>
        <div class="space-y-1">
          {#each config.records as rec}
            <div class="flex items-center justify-between text-[11px] p-1.5 rounded bg-neutral-950 border border-cardBorder">
              <span class="text-neutral-300 font-semibold">{rec.name}</span>
              <span class="text-optimalGreen font-mono text-[10px]">{rec.value}</span>
            </div>
          {:else}
            <div class="text-[11px] text-neutral-500" data-testid="dns-no-records">NO LOCAL RECORDS</div>
          {/each}
        </div>
      </div>
    </div>
  </div>

  <!-- Interactive Domain Query Inspector -->
  <div class="mt-4 p-3 bg-black border border-cardBorder rounded font-mono space-y-3">
    <div class="flex items-center justify-between text-xs text-neutral-400 font-semibold border-b border-cardBorder pb-2">
      <span>INTERACTIVE DOMAIN RESOLUTION INSPECTOR</span>
      <span class="text-[10px] text-neutral-500">// FROM THE SAVED CONFIG AND PEER LIST</span>
    </div>

    <!-- Input Form & Quick Pick Buttons -->
    <div class="flex flex-col sm:flex-row gap-2">
      <div class="relative flex-1">
        <input
          type="text"
          bind:value={testDomain}
          placeholder="a peer name, e.g. laptop.yip"
          class="w-full bg-neutral-950 border border-cardBorder rounded px-3 py-1.5 text-xs text-neutral-200 focus:outline-hidden focus:border-neonOrange font-mono"
        />
      </div>

      <button
        type="button"
        onclick={() => handleResolveQuery()}
        disabled={resolving}
        class="px-4 py-1.5 rounded text-xs font-semibold uppercase tracking-wider transition-all border {resolving
          ? 'bg-neutral-800 border-neutral-700 text-neutral-500 cursor-not-allowed'
          : 'bg-neonOrange/10 border-neonOrange text-neonOrange hover:bg-neonOrange/20 shadow-glow-orange cursor-pointer'}"
      >
        {resolving ? 'RESOLVING...' : 'RESOLVE DOMAIN'}
      </button>
    </div>

    <!-- Quick preset chips -->
    <div class="flex flex-wrap items-center gap-2 text-[10px] text-neutral-500">
      <span>PRESETS:</span>
      {#each config.records as rec}
        <button
          type="button"
          onclick={() => {
            testDomain = rec.name;
            handleResolveQuery(rec.name);
          }}
          class="px-2 py-0.5 rounded bg-neutral-900 border border-cardBorder hover:border-neutral-600 text-neutral-300"
        >
          {rec.name}
        </button>
      {/each}
      <button
        type="button"
        onclick={() => {
          testDomain = 'example.com';
          handleResolveQuery('example.com');
        }}
        class="px-2 py-0.5 rounded bg-neutral-900 border border-cardBorder hover:border-neutral-600 text-neutral-300"
      >
        example.com
      </button>
    </div>

    <!-- Query Result Box -->
    {#if queryResult}
      <div class="p-3 mt-3 bg-neutral-950 border border-cardBorder rounded space-y-2 text-xs">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-1 pb-2 border-b border-cardBorder text-[11px]">
          <div class="flex items-center gap-2">
            <span class="text-neutral-500">QUERY:</span>
            <span class="text-neutral-200 font-semibold">{queryResult.query}</span>
          </div>
          <div class="flex items-center gap-2">
            <span class="px-2 py-0.5 rounded border border-optimalGreen/50 bg-optimalGreen/10 text-optimalGreen text-[10px]">
              {queryResult.resolver_type.toUpperCase()}
            </span>
            {#if queryResult.latency_ms !== null}
              <span class="text-neutral-400 font-mono text-[10px]" data-testid="dns-peer-rtt">
                PEER RTT {formatRtt(queryResult.latency_ms)}
              </span>
            {/if}
          </div>
        </div>

        {#if queryResult.resolved_ips.length === 0}
          <div class="text-[11px] text-neutral-300" data-testid="dns-not-in-mesh">
            NOT A MESH NAME: THE SYSTEM'S DNS ANSWERS IT. THE APP LOOKED NOTHING UP, SO THERE IS NO ADDRESS TO SHOW.
          </div>
        {:else}
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
          <div>
            <span class="text-neutral-500">RESOLVED IP(S):</span>
            <div class="mt-0.5 font-semibold text-optimalGreen truncate">
              {queryResult.resolved_ips.join(', ')}
            </div>
          </div>
          <div>
            <span class="text-neutral-500">AUTHORITY:</span>
            <!-- A long name truncates; the marker beside it never shrinks. -->
            <div
              class="mt-0.5 flex items-center gap-1 min-w-0"
              title={queryResult.name_unverified ? `${queryResult.authority} (unverified name)` : queryResult.authority}
            >
              <span class="text-neutral-300 truncate min-w-0" data-testid="dns-authority">{queryResult.authority}</span>
              {#if queryResult.name_unverified}
                <span class="text-neonOrange text-[10px] shrink-0 whitespace-nowrap" data-testid="dns-name-unverified">(unverified name)</span>
              {/if}
            </div>
          </div>
        </div>
        {#if queryResult.name_conflict}
          <div class="text-[11px] text-neonOrange" data-testid="dns-name-conflict">
            NAME CONFLICT: OTHER PEERS ALSO ANSWER TO THIS NAME. THIS IS THE PEER YIPD USES FOR IT.
          </div>
        {/if}
        {/if}

        <div class="pt-1 flex items-center gap-2 text-[10px] text-neutral-500">
          <span class="w-1.5 h-1.5 rounded-full bg-neutral-600"></span>
          <span>ANSWERED FROM THE SAVED RECORDS AND PEER LIST — NO DNS QUERY WAS SENT</span>
        </div>
      </div>
    {/if}
  </div>
</div>
