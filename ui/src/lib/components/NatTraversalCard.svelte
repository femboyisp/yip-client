<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getNatStatus,
    runStunProbe,
    type NatTraversalReport,
    type NatType,
  } from '$lib/api';

  // A real RFC 5389 binding probe from the app's own socket (#110). There is
  // no default server: the app does not contact a third party unasked.
  let report = $state<NatTraversalReport | null>(null);
  let stunServer = $state('');
  let probing = $state(false);
  let probeError = $state<string | null>(null);

  async function loadNatStatus() {
    try {
      report = await getNatStatus();
      if (report && !stunServer) {
        stunServer = report.stun_server;
      }
    } catch (e) {
      console.warn('Failed to fetch NAT status:', e);
    }
  }

  async function triggerStunProbe() {
    probeError = null;
    if (!stunServer.trim()) {
      probeError = 'ENTER A STUN SERVER (HOST:PORT) FIRST';
      return;
    }
    probing = true;
    try {
      report = await runStunProbe(stunServer.trim());
    } catch (e) {
      probeError = `PROBE FAILED: ${e}`;
    } finally {
      probing = false;
    }
  }

  onMount(() => {
    loadNatStatus();
  });

  function formatNatType(type: NatType): string {
    switch (type) {
      case 'Unknown':
        return 'NOT DETERMINED';
      case 'DirectPublic':
        return 'NO NAT (PUBLIC)';
      case 'FullCone':
        return 'FULL CONE';
      case 'RestrictedCone':
        return 'RESTRICTED CONE';
      case 'PortRestricted':
        return 'PORT RESTRICTED';
      case 'Symmetric':
        return 'SYMMETRIC';
    }
  }

  function triState(v: boolean | null, yes: string, no: string): string {
    return v === null ? 'NOT TESTED' : v ? yes : no;
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5">
  <div class="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-cardBorder gap-4">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
        <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
          NAT TRAVERSAL & CANDIDATE MATRIX
        </h2>
        <span class="text-[10px] font-mono px-2 py-0.5 rounded border border-neutral-800 text-neutral-400">
          {report ? formatNatType(report.nat_type) : 'NOT PROBED'}
        </span>
      </div>
      <p class="text-[11px] font-mono text-neutral-500">
        RFC 5389 STUN BINDING FROM THIS APP'S OWN UDP SOCKET (NOT YIPD'S)
      </p>
    </div>

    <div class="flex items-center gap-2">
      <input
        type="text"
        bind:value={stunServer}
        aria-label="STUN server"
        placeholder="stun.example.net:3478"
        class="w-56 bg-black border border-neutral-800 rounded px-2 py-1.5 text-xs font-mono text-neutral-200 focus:outline-hidden focus:border-neonOrange"
      />
      <button
        type="button"
        onclick={triggerStunProbe}
        disabled={probing}
        class="px-3 py-1.5 rounded font-mono text-xs font-semibold uppercase tracking-wider transition-all border {probing
          ? 'bg-neutral-800 border-neutral-700 text-neutral-500 cursor-not-allowed'
          : 'bg-black border-neonOrange text-neonOrange hover:bg-neonOrange/10 cursor-pointer'}"
      >
        {probing ? 'PROBING...' : 'RUN STUN PROBE'}
      </button>
    </div>
  </div>

  {#if probeError}
    <div class="mt-3 p-2.5 rounded bg-red-950/40 border border-red-500/40 text-red-400 text-xs font-mono">
      {probeError}
    </div>
  {/if}

  {#if !report}
    <div class="mt-4 p-4 rounded bg-black border border-cardBorder text-xs font-mono text-neutral-500">
      NO PROBE RUN YET. ENTER A STUN SERVER YOU TRUST AND RUN THE PROBE: THE APP SENDS STUN BINDING
      REQUESTS (UP TO 3 TRIES PER ADDRESS, IPV4 AND IPV6, PLUS ONE TO A SECOND SERVER ADDRESS IF THE NAME HAS
      ONE) AND SHOWS ONLY WHAT THE SERVER ANSWERS. THIS IS NOT YIPD'S NAT TRAVERSAL.
    </div>
  {:else}
    <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 mt-4 text-xs font-mono">
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">REFLEXIVE IP (SEEN BY SERVER)</div>
        <div class="text-neutral-200 font-semibold mt-1 truncate" title={report.external_ip ?? ''}>
          {report.external_ip ?? 'NO ANSWER'}
        </div>
      </div>
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">LOCAL ENDPOINT</div>
        <div class="text-neutral-300 font-semibold mt-1 truncate" title={report.local_endpoint}>
          {report.local_endpoint || 'UNKNOWN'}
        </div>
      </div>
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">IPV6 WITHOUT NAT</div>
        <div class="mt-1 font-semibold text-neutral-300">
          {triState(report.ipv6_direct, 'YES', 'NO (TRANSLATED)')}
        </div>
      </div>
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">HAIRPINNING</div>
        <div class="mt-1 font-semibold text-neutral-500">
          {triState(report.hairpinning, 'SUPPORTED', 'UNSUPPORTED')}
        </div>
      </div>
    </div>

    <div class="mt-4 border border-cardBorder rounded overflow-x-auto bg-black font-mono">
      <table class="w-full text-left text-xs">
        <thead>
          <tr class="border-b border-cardBorder text-neutral-500 text-[10px] tracking-wider uppercase bg-neutral-950/80">
            <th class="py-2.5 px-3 font-medium">CANDIDATE TYPE</th>
            <th class="py-2.5 px-3 font-medium">NETWORK ENDPOINT</th>
            <th class="py-2.5 px-3 font-medium">PROTOCOL</th>
            <th class="py-2.5 px-3 font-medium text-right">RFC 8445 PRIORITY</th>
            <th class="py-2.5 px-3 font-medium text-right">STUN RTT</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-cardBorder/60">
          {#each report.candidates as cand (cand.id)}
            <tr>
              <td class="py-2.5 px-3 whitespace-nowrap">
                <span class="text-[10px] uppercase px-1.5 py-0.5 rounded border {cand.candidate_type === 'Host'
                  ? 'border-optimalGreen/30 bg-optimalGreen/10 text-optimalGreen'
                  : 'border-cyan-500/30 bg-cyan-500/10 text-cyan-400'}">
                  {cand.candidate_type === 'Host' ? 'HOST' : cand.candidate_type === 'Srflx' ? 'SRFLX (STUN)' : cand.candidate_type.toUpperCase()}
                </span>
              </td>
              <td class="py-2.5 px-3 text-neutral-200 font-medium whitespace-nowrap">{cand.endpoint}</td>
              <td class="py-2.5 px-3 text-neutral-400 whitespace-nowrap">{cand.protocol}</td>
              <td class="py-2.5 px-3 text-right text-neutral-400 whitespace-nowrap">{cand.priority.toLocaleString()}</td>
              <td class="py-2.5 px-3 text-right whitespace-nowrap text-neutral-300">
                {cand.rtt_ms === null ? 'N/A' : `${cand.rtt_ms.toFixed(1)} ms`}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <div class="mt-4 p-3 rounded bg-neutral-950 border border-cardBorder text-[11px] font-mono text-neutral-400 space-y-1">
      {#each report.notes as note}
        <div>- {note}</div>
      {/each}
      <div class="text-neutral-500 pt-1">
        SERVER: {report.stun_server} • PROBED: {report.probe_timestamp}
      </div>
    </div>
  {/if}
</div>
