<script lang="ts">
  import { formatRtt, peerConnected, type PeerInfo } from '$lib/api';

  interface Props {
    peers: PeerInfo[];
    connected: boolean;
  }

  let { peers, connected }: Props = $props();

  // Online: peers with an established session, not every peer yipd knows.
  const onlineCount = $derived(peers.filter((p) => peerConnected(p)).length);

  // Nothing counted (null): NO DATA, not 0 B.
  function formatBytes(bytes: number | null | undefined): string {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'NO DATA';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5">
  <div class="flex items-center justify-between mb-4">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
      <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
        ACTIVE MESH PEERS
      </h2>
      <span class="text-[11px] font-mono px-2 py-0.5 rounded bg-neutral-900 border border-neutral-800 text-neutral-400">
        {connected ? onlineCount : 0} ONLINE
      </span>
    </div>

    <div class="text-[11px] font-mono text-neutral-500">
      AUTOMATIC TOPOLOGY MESH
    </div>
  </div>

  <!-- Monospace Dense Peers Table -->
  <div class="border border-cardBorder rounded overflow-x-auto bg-black">
    <table class="w-full text-left text-xs font-mono">
      <thead>
        <tr class="border-b border-cardBorder text-neutral-500 text-[10px] tracking-wider uppercase bg-neutral-950/80">
          <th class="py-2.5 px-3 font-medium">DEVICE NAME</th>
          <th class="py-2.5 px-3 font-medium">TRANSPORT</th>
          <th class="py-2.5 px-3 font-medium">PQC KEM</th>
          <th class="py-2.5 px-3 font-medium">OVERLAY IP</th>
          <th class="py-2.5 px-3 font-medium text-right">LATENCY</th>
          <th class="py-2.5 px-3 font-medium text-right">RX / TX</th>
        </tr>
      </thead>
      <tbody class="divide-y divide-cardBorder/60">
        {#if !connected || peers.length === 0}
          <tr>
            <td colspan="6" class="py-8 text-center text-neutral-600 font-mono text-xs">
              {connected ? '// NO DIRECT PEERS DISCOVERED' : '// MESH OFFLINE — NO PEERS'}
            </td>
          </tr>
        {:else}
          <!-- Keyed by the peer's id: every relayed mobile peer reads "relayed". -->
          {#each peers as peer, i (peer.id || `ip:${peer.ip}:${i}`)}
            <tr class="hover:bg-neutral-950/60 transition-colors">
              <!-- Device Name (address shown on hover per #64) -->
              <td
                class="py-2.5 px-3 text-neutral-200 font-medium whitespace-nowrap"
                title={peer.name_unverified ? `${peer.name} (unverified name) ${peer.ip}` : peer.ip}
              >
                <div class="flex items-center gap-2 min-w-0">
                  <span class="w-1.5 h-1.5 rounded-full shrink-0 {!peerConnected(peer) ? 'bg-neutral-600' : peer.direct ? 'bg-optimalGreen glow-green' : 'bg-neonOrange'}"></span>
                  <!-- A long name truncates; the marker beside it never shrinks. -->
                  <span class="truncate min-w-0 max-w-[28ch]" data-testid="peer-name">{peer.name}</span>
                  {#if peer.name_unverified}
                    <span class="text-neonOrange text-[10px] shrink-0" data-testid="peer-name-unverified">(unverified name)</span>
                  {/if}
                  {#if peer.resolved_name_shown}
                    <span class="text-neutral-500 text-[10px]" data-testid="peer-resolved-name">DNS: {peer.resolved_name_shown}</span>
                  {/if}
                  {#if peer.controller_name && peer.controller_name !== peer.name}
                    <span class="text-neutral-500 text-[10px]" data-testid="peer-controller-name">controller: {peer.controller_name}</span>
                  {/if}
                </div>
              </td>

              <!-- Transport Mode Badge -->
              <td class="py-2.5 px-3 whitespace-nowrap" data-testid="peer-transport">
                <!-- No established session: neither direct nor a relay hop. -->
                {#if !peerConnected(peer)}
                  <span class="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded border border-neutral-600 bg-black text-neutral-400">
                    NOT CONNECTED
                  </span>
                {:else if peer.direct}
                  <span class="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded border border-optimalGreen/30 bg-optimalGreen/10 text-optimalGreen">
                    P2P DIRECT
                  </span>
                {:else}
                  <span class="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded border border-neonOrange/30 bg-neonOrange/10 text-neonOrange">
                    RELAY HOPS
                  </span>
                {/if}
              </td>

              <!-- PQC KEM Badge -->
              <td class="py-2.5 px-3 whitespace-nowrap">
                <span class="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded border border-indigo-500/40 bg-indigo-500/10 text-indigo-300 flex items-center gap-1 w-fit">
                  <span class="w-1 h-1 rounded-full bg-indigo-400"></span>
                  {peer.kem_algo ?? 'unknown'}
                </span>
              </td>

              <!-- IP -->
              <td class="py-2.5 px-3 text-neutral-400 whitespace-nowrap">
                {peer.ip}
              </td>

              <!-- Latency -->
              <td class="py-2.5 px-3 text-right whitespace-nowrap">
                <!-- null means yipd has no RTT yet; 0 is a reading below 1 ms. -->
                {#if peer.rtt_ms !== null && peer.rtt_ms !== undefined}
                  <span class="{peer.rtt_ms < 30 ? 'text-optimalGreen' : peer.rtt_ms < 80 ? 'text-neutral-300' : 'text-amber-400'} font-semibold" data-testid="peer-rtt">
                    {formatRtt(peer.rtt_ms)}
                  </span>
                {:else}
                  <span class="text-neutral-500 font-semibold">NO DATA</span>
                {/if}
              </td>

              <!-- Transfer -->
              <td class="py-2.5 px-3 text-right text-neutral-400 whitespace-nowrap">
                <span class="text-neutral-300">{formatBytes(peer.rx_bytes)}</span>
                <span class="text-neutral-600 mx-1">/</span>
                <span class="text-neutral-300">{formatBytes(peer.tx_bytes)}</span>
              </td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
</div>
