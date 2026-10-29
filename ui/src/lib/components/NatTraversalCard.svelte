<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getNatStatus,
    runStunProbe,
    type NatTraversalReport,
    type NatType,
    type IceCandidate,
  } from '$lib/api';

  interface Props {
    connected: boolean;
  }

  let { connected }: Props = $props();

  let report = $state<NatTraversalReport | null>(null);
  let probing = $state(false);
  let probeFeedback = $state<string | null>(null);
  let selectedCandidateId = $state<string | null>(null);

  async function loadNatStatus() {
    try {
      report = await getNatStatus();
      if (!selectedCandidateId && report.candidates.length > 0) {
        const sel = report.candidates.find((c) => c.selected) ?? report.candidates[0];
        selectedCandidateId = sel.id;
      }
    } catch (e) {
      console.warn('Failed to fetch NAT status:', e);
    }
  }

  async function triggerStunProbe() {
    probing = true;
    probeFeedback = 'PROBING STUN REFLEXIVE ENDPOINTS...';
    try {
      report = await runStunProbe();
      probeFeedback = `PROBE COMPLETE — ${report.candidates.length} CANDIDATES DISCOVERED`;
      setTimeout(() => {
        probeFeedback = null;
      }, 4000);
    } catch (e) {
      probeFeedback = 'PROBE FAILED — RELIANCE ON DERP FALLBACK';
      console.error('STUN probe failed:', e);
    } finally {
      probing = false;
    }
  }

  onMount(() => {
    loadNatStatus();
  });

  $effect(() => {
    if (connected !== undefined) {
      loadNatStatus();
    }
  });

  function formatNatType(type: NatType): string {
    switch (type) {
      case 'DirectPublic':
        return 'DIRECT PUBLIC';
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

  function getNatBadgeClass(type: NatType): string {
    switch (type) {
      case 'DirectPublic':
      case 'FullCone':
        return 'border-optimalGreen/50 bg-optimalGreen/10 text-optimalGreen';
      case 'RestrictedCone':
      case 'PortRestricted':
        return 'border-amber-500/50 bg-amber-500/10 text-amber-400';
      case 'Symmetric':
        return 'border-neonOrange/50 bg-neonOrange/10 text-neonOrange';
    }
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5">
  <!-- Header Bar -->
  <div class="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-cardBorder gap-4">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
        <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
          NAT TRAVERSAL & CANDIDATE MATRIX
        </h2>
        <span class="text-[10px] font-mono px-2 py-0.5 rounded border {report ? getNatBadgeClass(report.nat_type) : 'border-neutral-800 text-neutral-500'}">
          {report ? formatNatType(report.nat_type) : 'UNKNOWN NAT'}
        </span>
      </div>
      <p class="text-[11px] font-mono text-neutral-500">
        STUN REFLEXIVE PROBING, UPNP / NAT-PMP IGD ALLOCATION, AND RFC 8445 ICE PATH RANKING
      </p>
    </div>

    <!-- Probe Trigger Button -->
    <div class="flex items-center gap-3">
      {#if probeFeedback}
        <span class="text-[10px] font-mono text-optimalGreen font-semibold animate-pulse">
          {probeFeedback}
        </span>
      {/if}
      <button
        type="button"
        onclick={triggerStunProbe}
        disabled={probing}
        class="px-3 py-1.5 rounded font-mono text-xs font-semibold uppercase tracking-wider transition-all border {probing
          ? 'bg-neutral-800 border-neutral-700 text-neutral-500 cursor-not-allowed'
          : 'bg-black border-neonOrange text-neonOrange hover:bg-neonOrange/10 shadow-glow-orange cursor-pointer'}"
      >
        {probing ? 'PROBING...' : 'RUN STUN PROBE'}
      </button>
    </div>
  </div>

  <!-- Reflexive Diagnostic Grid -->
  {#if report}
    <div class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3 mt-4 text-xs font-mono">
      <!-- External Reflexive IP -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">EXTERNAL REFLEXIVE IP</div>
        <div class="text-neutral-200 font-semibold mt-1 truncate" title={report.external_ip ?? 'NONE'}>
          {report.external_ip ?? 'DISCOVERING...'}
        </div>
      </div>

      <!-- Local Endpoint -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">LOCAL ENDPOINT</div>
        <div class="text-neutral-300 font-semibold mt-1 truncate" title={report.local_endpoint}>
          {report.local_endpoint}
        </div>
      </div>

      <!-- Port Mapping Status -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">PORT MAPPING</div>
        <div class="mt-1 font-semibold {report.port_mapping.active ? 'text-optimalGreen' : 'text-neutral-500'}">
          {report.port_mapping.active ? `${report.port_mapping.protocol.toUpperCase()} :${report.port_mapping.external_port}` : 'INACTIVE'}
        </div>
      </div>

      <!-- Hairpinning -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">HAIRPIN TRANSLATION</div>
        <div class="mt-1 font-semibold {report.hairpinning ? 'text-optimalGreen' : 'text-amber-400'}">
          {report.hairpinning ? 'SUPPORTED' : 'UNSUPPORTED'}
        </div>
      </div>

      <!-- IPv6 Direct -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">ROUTABLE IPV6</div>
        <div class="mt-1 font-semibold {report.ipv6_direct ? 'text-optimalGreen' : 'text-neutral-500'}">
          {report.ipv6_direct ? 'DIRECT DUAL-STACK' : 'IPV4 ONLY'}
        </div>
      </div>

      <!-- P2P Hole Punching -->
      <div class="p-2.5 rounded bg-black border border-cardBorder">
        <div class="text-[10px] text-neutral-500 uppercase">P2P TRAVERSAL</div>
        <div class="mt-1 font-semibold {report.nat_type === 'Symmetric' ? 'text-neonOrange' : 'text-optimalGreen'}">
          {report.nat_type === 'Symmetric' ? 'RELAY REQUIRED' : 'DIRECT P2P READY'}
        </div>
      </div>
    </div>

    <!-- Candidate Matrix Table -->
    <div class="mt-4 border border-cardBorder rounded overflow-x-auto bg-black font-mono">
      <table class="w-full text-left text-xs">
        <thead>
          <tr class="border-b border-cardBorder text-neutral-500 text-[10px] tracking-wider uppercase bg-neutral-950/80">
            <th class="py-2.5 px-3 font-medium">CANDIDATE TYPE</th>
            <th class="py-2.5 px-3 font-medium">NETWORK ENDPOINT</th>
            <th class="py-2.5 px-3 font-medium">PROTOCOL</th>
            <th class="py-2.5 px-3 font-medium text-right">RFC 8445 PRIORITY</th>
            <th class="py-2.5 px-3 font-medium text-right">LATENCY</th>
            <th class="py-2.5 px-3 font-medium text-right">PATH STATUS</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-cardBorder/60">
          {#each report.candidates as cand (cand.id)}
            {@const isSelected = selectedCandidateId === cand.id}
            <tr
              class="hover:bg-neutral-950/60 transition-colors cursor-pointer {isSelected ? 'bg-neutral-950/90' : ''}"
              onclick={() => (selectedCandidateId = cand.id)}
            >
              <!-- Candidate Type -->
              <td class="py-2.5 px-3 whitespace-nowrap">
                <span class="text-[10px] uppercase px-1.5 py-0.5 rounded border {cand.candidate_type === 'Host'
                  ? 'border-optimalGreen/30 bg-optimalGreen/10 text-optimalGreen'
                  : cand.candidate_type === 'Srflx'
                  ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-400'
                  : cand.candidate_type === 'Prflx'
                  ? 'border-purple-500/30 bg-purple-500/10 text-purple-400'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-400'}">
                  {cand.candidate_type === 'Host'
                    ? 'HOST'
                    : cand.candidate_type === 'Srflx'
                    ? 'SRFLX (STUN)'
                    : cand.candidate_type === 'Prflx'
                    ? 'PRFLX (PEER)'
                    : 'RELAY (DERP)'}
                </span>
              </td>

              <!-- Endpoint -->
              <td class="py-2.5 px-3 text-neutral-200 font-medium whitespace-nowrap">
                {cand.endpoint}
              </td>

              <!-- Protocol -->
              <td class="py-2.5 px-3 text-neutral-400 whitespace-nowrap">
                <span class="text-[10px] px-1.5 py-0.5 rounded bg-neutral-900 border border-neutral-800 text-neutral-300">
                  {cand.protocol}
                </span>
              </td>

              <!-- Priority -->
              <td class="py-2.5 px-3 text-right text-neutral-400 whitespace-nowrap">
                {cand.priority.toLocaleString()}
              </td>

              <!-- Latency -->
              <td class="py-2.5 px-3 text-right whitespace-nowrap">
                <span class="{cand.rtt_ms < 15 ? 'text-optimalGreen' : cand.rtt_ms <= 50 ? 'text-amber-400' : 'text-neonOrange'} font-semibold">
                  {cand.rtt_ms.toFixed(1)} ms
                </span>
              </td>

              <!-- Status -->
              <td class="py-2.5 px-3 text-right whitespace-nowrap">
                {#if cand.selected}
                  <span class="text-[10px] uppercase font-bold text-optimalGreen px-2 py-0.5 rounded border border-optimalGreen/40 bg-optimalGreen/10">
                    SELECTED ACTIVE
                  </span>
                {:else if cand.candidate_type === 'Relay'}
                  <span class="text-[10px] uppercase text-neutral-500 px-2 py-0.5 rounded border border-neutral-800 bg-neutral-900">
                    RELAY STANDBY
                  </span>
                {:else}
                  <span class="text-[10px] uppercase text-neutral-400 px-2 py-0.5 rounded border border-neutral-800 bg-neutral-900">
                    CANDIDATE
                  </span>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <!-- NAT Diagnostic Summary Banner -->
    <div class="mt-4 p-3 rounded bg-neutral-950 border border-cardBorder text-[11px] font-mono text-neutral-400 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
      <div class="flex items-center gap-2">
        <span class="w-1.5 h-1.5 rounded-full {report.nat_type === 'Symmetric' ? 'bg-neonOrange' : 'bg-optimalGreen'}"></span>
        <span>
          DIAGNOSTIC: {report.nat_type === 'Symmetric'
            ? 'SYMMETRIC NAT DETECTED — DERP HTTPS RELAY PROVIDES ZERO-LATENCY FALLBACK ROUTING'
            : 'P2P DIRECT MESH CAPABLE — AUTOMATIC UDP HOLE PUNCHING ACTIVE ACROSS ALL PEERS'}
        </span>
      </div>

      <div class="text-neutral-500">
        PROBED: {report.probe_timestamp}
      </div>
    </div>
  {/if}
</div>
