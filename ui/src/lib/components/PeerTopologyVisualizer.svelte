<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getMeshTopology,
    formatRtt,
    latencyCategoryOf,
    type MeshTopologyGraph,
    type TopologyNode,
    type TopologyLink,
    type LatencyCategory,
  } from '$lib/api';

  interface Props {
    connected: boolean;
  }

  let { connected }: Props = $props();

  let topology = $state<MeshTopologyGraph | null>(null);
  let selectedNodeId = $state<string | null>(null);
  let filter = $state<'ALL' | 'DIRECT' | 'RELAYS'>('ALL');
  let loading = $state(false);

  async function loadTopology() {
    loading = true;
    try {
      topology = await getMeshTopology();
      if (!selectedNodeId && topology.nodes.length > 0) {
        selectedNodeId = topology.nodes[0].id;
      }
    } catch (e) {
      console.warn('Failed to fetch mesh topology:', e);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    loadTopology();
    const interval = setInterval(loadTopology, 3000);
    return () => clearInterval(interval);
  });

  $effect(() => {
    // Reload whenever connected state toggles
    if (connected !== undefined) {
      loadTopology();
    }
  });

  const selectedNode = $derived(
    topology?.nodes.find((n) => n.id === selectedNodeId) ?? topology?.nodes[0] ?? null
  );

  // A peer without an established session is neither direct nor relayed.
  function nodeConnected(node: TopologyNode): boolean {
    return node.is_self || node.connected === true;
  }

  const filteredLinks = $derived(
    (topology?.links ?? []).filter((link) => {
      if (filter === 'DIRECT') return link.direct;
      if (filter === 'RELAYS') return link.connected === true && !link.direct;
      return true;
    })
  );

  // Radial geometric projection for peer nodes around the center
  interface ProjectedNode {
    node: TopologyNode;
    x: number;
    y: number;
    visible: boolean;
  }

  const cx = 350;
  const cy = 200;
  const rx = 240;
  const ry = 135;

  const projectedNodes = $derived.by<ProjectedNode[]>(() => {
    if (!topology || topology.nodes.length === 0) return [];

    const selfNode = topology.nodes.find((n) => n.is_self);
    const peerNodes = topology.nodes.filter((n) => !n.is_self);
    const result: ProjectedNode[] = [];

    if (selfNode) {
      result.push({
        node: selfNode,
        x: cx,
        y: cy,
        visible: true,
      });
    }

    const count = peerNodes.length;
    peerNodes.forEach((node, index) => {
      // Distribute peers evenly in an ellipse
      const angle = (index * 2 * Math.PI) / (count || 1) - Math.PI / 2;
      const x = cx + rx * Math.cos(angle);
      const y = cy + ry * Math.sin(angle);

      // Visibility check based on active filter
      let visible = true;
      if (filter === 'DIRECT' && (node.is_relay || !nodeConnected(node))) visible = false;
      if (filter === 'RELAYS' && !node.is_relay) visible = false;

      result.push({
        node,
        x,
        y,
        visible,
      });
    });

    return result;
  });

  // Nothing counted (null, e.g. the local node): NO DATA, not 0 B.
  function formatBytes(bytes: number | null | undefined): string {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'NO DATA';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  // No RTT measured (null) is its own category: neutral, never OPTIMAL.
  // 0 is a real reading below 1 ms.
  const latencyCategory = latencyCategoryOf;

  function getLatencyColor(cat: LatencyCategory): string {
    switch (cat) {
      case 'Optimal':
        return '#00ff88';
      case 'Normal':
        return '#ffcc00';
      case 'Elevated':
        return '#ff6600';
      default:
        return '#737373';
    }
  }

  function getLatencyGlow(cat: LatencyCategory): string {
    switch (cat) {
      case 'Optimal':
        return 'rgba(0, 255, 136, 0.4)';
      case 'Normal':
        return 'rgba(255, 204, 0, 0.4)';
      case 'Elevated':
        return 'rgba(255, 102, 0, 0.4)';
      default:
        return 'rgba(115, 115, 115, 0.3)';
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
          PEER TOPOLOGY VISUALIZER
        </h2>
        <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-neutral-900 border border-neutral-800 text-neutral-400">
          2D MESH GRAPH
        </span>
      </div>
      <p class="text-[11px] font-mono text-neutral-500">
        REAL-TIME RTT HEATMAP & TOPOLOGY DISCOVERY ENGINE
      </p>
    </div>

    <!-- Live Mesh Metrics Banner -->
    <div class="flex flex-wrap items-center gap-3 text-xs font-mono">
      <div class="flex items-center gap-1.5 px-2.5 py-1 rounded bg-black border border-cardBorder">
        <span class="text-neutral-500 text-[10px]">TOTAL:</span>
        <span class="text-neutral-200 font-bold">{connected && topology ? topology.total_peers : 0}</span>
      </div>
      <div class="flex items-center gap-1.5 px-2.5 py-1 rounded bg-black border border-optimalGreen/30 text-optimalGreen">
        <span class="w-1.5 h-1.5 rounded-full bg-optimalGreen"></span>
        <span class="text-[10px]">DIRECT:</span>
        <span class="font-bold">{connected && topology ? topology.direct_peers : 0}</span>
      </div>
      <div class="flex items-center gap-1.5 px-2.5 py-1 rounded bg-black border border-amber-500/30 text-amber-400">
        <span class="w-1.5 h-1.5 rounded-full bg-amber-400"></span>
        <span class="text-[10px]">RELAYS:</span>
        <span class="font-bold">{connected && topology ? topology.relay_peers : 0}</span>
      </div>
      <div class="flex items-center gap-1.5 px-2.5 py-1 rounded bg-black border border-neonOrange/30 text-neonOrange">
        <span class="text-[10px]">AVG RTT:</span>
        <span class="font-bold" data-testid="topology-avg-rtt">{(connected && topology ? formatRtt(topology.avg_rtt_ms) : null) ?? 'NO DATA'}</span>
      </div>
    </div>
  </div>

  <!-- Filter & Legend Toolbar -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between py-3 gap-3 border-b border-cardBorder/60">
    <!-- Link Filter Controls -->
    <div class="flex items-center gap-1.5 font-mono text-[11px]">
      <span class="text-neutral-500 text-[10px] mr-1 uppercase">FILTER:</span>
      <button
        type="button"
        onclick={() => (filter = 'ALL')}
        class="px-2.5 py-1 rounded border text-xs transition-all {filter === 'ALL'
          ? 'bg-neutral-800 border-neonOrange text-neonOrange font-semibold shadow-glow-orange'
          : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
      >
        ALL LINKS
      </button>
      <button
        type="button"
        onclick={() => (filter = 'DIRECT')}
        class="px-2.5 py-1 rounded border text-xs transition-all {filter === 'DIRECT'
          ? 'bg-optimalGreen/10 border-optimalGreen text-optimalGreen font-semibold'
          : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
      >
        DIRECT P2P ONLY
      </button>
      <button
        type="button"
        onclick={() => (filter = 'RELAYS')}
        class="px-2.5 py-1 rounded border text-xs transition-all {filter === 'RELAYS'
          ? 'bg-amber-500/10 border-amber-400 text-amber-400 font-semibold'
          : 'bg-black border-cardBorder text-neutral-400 hover:text-neutral-200'}"
      >
        DERP RELAYS ONLY
      </button>
    </div>

    <!-- RTT Heatmap Legend -->
    <div class="flex items-center gap-3 text-[10px] font-mono text-neutral-400">
      <div class="flex items-center gap-1">
        <span class="w-2 h-2 rounded-full bg-optimalGreen"></span>
        <span>&lt;15ms OPTIMAL</span>
      </div>
      <div class="flex items-center gap-1">
        <span class="w-2 h-2 rounded-full bg-amber-400"></span>
        <span>15-50ms NORMAL</span>
      </div>
      <div class="flex items-center gap-1">
        <span class="w-2 h-2 rounded-full bg-neonOrange"></span>
        <span>&gt;50ms ELEVATED</span>
      </div>
      <div class="flex items-center gap-1">
        <span class="w-2 h-2 rounded-full bg-neutral-500"></span>
        <span>NOT MEASURED</span>
      </div>
    </div>
  </div>

  <!-- SVG Topology Mesh Viewport -->
  <div class="relative w-full bg-black border border-cardBorder rounded mt-4 overflow-hidden">
    <svg
      viewBox="0 0 700 400"
      class="w-full h-[320px] sm:h-[380px] md:h-[420px] block select-none"
      aria-label="Peer Topology Interactive Graph"
    >
      <defs>
        <!-- Background Grid Pattern -->
        <pattern id="topoGrid" width="35" height="35" patternUnits="userSpaceOnUse">
          <line x1="0" y1="0" x2="35" y2="0" stroke="#0f0f0f" stroke-width="0.8" />
          <line x1="0" y1="0" x2="0" y2="35" stroke="#0f0f0f" stroke-width="0.8" />
          <circle cx="35" cy="35" r="0.8" fill="#1c1c1c" />
        </pattern>

        <!-- Cybernetic glow filters -->
        <filter id="glowGreen" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="3" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="glowOrange" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="3.5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <filter id="glowAmber" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="3" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
      </defs>

      <!-- Background Grid -->
      <rect width="100%" height="100%" fill="url(#topoGrid)" />

      <!-- Concentric Orbital Range Circles -->
      <ellipse cx={cx} cy={cy} rx={rx * 0.5} ry={ry * 0.5} fill="none" stroke="#141414" stroke-dasharray="2 4" stroke-width="1" />
      <ellipse cx={cx} cy={cy} rx={rx} ry={ry} fill="none" stroke="#171717" stroke-dasharray="3 5" stroke-width="1" />

      <!-- Offline Backdrop Note -->
      {#if !connected}
        <text
          x={cx}
          y={cy + 85}
          text-anchor="middle"
          fill="#525252"
          font-family="monospace"
          font-size="11"
          letter-spacing="0.1em"
        >
          // MESH OFFLINE — NO PEERS DISCOVERED
        </text>
      {/if}

      <!-- Links (Edges) between Self and Peers -->
      {#if connected}
        {#each filteredLinks as link (link.target)}
          {@const targetNode = projectedNodes.find((p) => p.node.id === link.target)}
          {#if targetNode && targetNode.visible}
            {@const color = link.connected === true ? getLatencyColor(link.latency_category) : '#525252'}
            {@const isSelected = selectedNodeId === link.target || selectedNodeId === 'node-self'}

            <!-- Connecting Line -->
            <line
              x1={cx}
              y1={cy}
              x2={targetNode.x}
              y2={targetNode.y}
              stroke={color}
              stroke-width={isSelected ? 2.5 : 1.5}
              stroke-opacity={isSelected ? 0.9 : 0.5}
              stroke-dasharray={link.connected !== true ? '2 6' : link.direct ? 'none' : '5 4'}
              class="transition-all"
            />

            <!-- Animated High-Speed Packet Flow on Direct Links -->
            {#if link.direct}
              <line
                x1={cx}
                y1={cy}
                x2={targetNode.x}
                y2={targetNode.y}
                stroke={color}
                stroke-width="2.5"
                stroke-dasharray="8 24"
                stroke-linecap="round"
                opacity="0.8"
                style="animation: streamFlow 1.8s linear infinite;"
              />
            {/if}

            <!-- Center Latency Chip along the Link -->
            {@const midX = (cx + targetNode.x) / 2}
            {@const midY = (cy + targetNode.y) / 2}
            <g transform="translate({midX}, {midY})">
              <rect
                x="-24"
                y="-9"
                width="48"
                height="18"
                rx="3"
                fill="#000000"
                stroke={color}
                stroke-width="1"
                opacity="0.95"
              />
              <text
                x="0"
                y="3.5"
                text-anchor="middle"
                fill={color}
                font-family="monospace"
                font-size="9"
                font-weight="bold"
              >
                {link.rtt_ms === null ? '?' : link.rtt_ms < 1 ? '<1ms' : `${link.rtt_ms.toFixed(0)}ms`}
              </text>
            </g>
          {/if}
        {/each}
      {/if}

      <!-- Nodes (Vertices) -->
      {#each projectedNodes as p (p.node.id)}
        {#if p.visible}
          {@const isSelf = p.node.is_self}
          {@const isSelected = selectedNodeId === p.node.id}
          {@const cat: LatencyCategory = latencyCategory(p.node.rtt_ms)}
          {@const nodeColor = isSelf ? '#ff6600' : getLatencyColor(cat)}

          <g
            role="button"
            tabindex="0"
            aria-label="{p.node.label}{p.node.name_unverified ? ' (unverified name)' : ''} node"
            data-latency={isSelf ? 'Self' : cat}
            transform="translate({p.x}, {p.y})"
            class="cursor-pointer transition-transform focus:outline-none"
            onclick={() => (selectedNodeId = p.node.id)}
            onkeydown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                selectedNodeId = p.node.id;
              }
            }}
          >
            <!-- Highlight Selection Aura -->
            {#if isSelected}
              <circle
                r={isSelf ? 28 : 22}
                fill="none"
                stroke={nodeColor}
                stroke-width="1.5"
                stroke-dasharray="3 3"
                opacity="0.8"
                style="animation: rotateAura 6s linear infinite;"
              />
            {/if}

            <!-- Outer Node Shell -->
            <circle
              r={isSelf ? 20 : 15}
              fill="#060606"
              stroke={nodeColor}
              stroke-width={isSelected ? 2.5 : 1.5}
              filter={isSelf ? 'url(#glowOrange)' : cat === 'Optimal' ? 'url(#glowGreen)' : 'url(#glowAmber)'}
            />

            <!-- Inner Core -->
            <circle
              r={isSelf ? 7 : 4.5}
              fill={nodeColor}
            />

            <!-- Top/Bottom Label -->
            <g transform="translate(0, {isSelf ? 32 : 25})">
              <!-- Background backdrop for readability -->
              <rect
                x="-45"
                y="-10"
                width="90"
                height="18"
                rx="3"
                fill="#000000"
                fill-opacity="0.85"
                stroke="#1a1a1a"
                stroke-width="0.8"
              />
              <text
                x="0"
                y="3"
                text-anchor="middle"
                fill={isSelected ? '#ffffff' : '#a3a3a3'}
                font-family="monospace"
                font-size="10"
                font-weight={isSelected ? 'bold' : 'normal'}
              >
                {p.node.label.length > 12 ? p.node.label.slice(0, 11) + '..' : p.node.label}
              </text>
            </g>

            <!-- A name the peer chose itself: marked on the graph too, not
                 only in the inspector. -->
            {#if p.node.name_unverified}
              <text
                x="0"
                y="30"
                text-anchor="middle"
                fill="#ff6600"
                font-family="monospace"
                font-size="7"
                data-testid="topology-node-unverified"
              >
                (unverified name)
              </text>
            {/if}

            <!-- Node Type Pill for Peers -->
            {#if !isSelf}
              {@const online = nodeConnected(p.node)}
              {@const pillColor = !online ? '#737373' : p.node.is_relay ? '#ffaa00' : '#00ff88'}
              <g transform="translate(0, -22)">
                <rect
                  x={online ? -20 : -30}
                  y="-7"
                  width={online ? 40 : 60}
                  height="13"
                  rx="2"
                  fill="#000000"
                  stroke={pillColor}
                  stroke-width="0.7"
                />
                <text
                  x="0"
                  y="2.5"
                  text-anchor="middle"
                  fill={pillColor}
                  font-family="monospace"
                  font-size={online ? 8 : 7}
                  font-weight="bold"
                >
                  {!online ? 'NOT CONNECTED' : p.node.is_relay ? 'RELAY' : 'DIRECT'}
                </text>
              </g>
            {/if}
          </g>
        {/if}
      {/each}
    </svg>
  </div>

  <!-- Interactive Node Details Inspector Drawer -->
  {#if selectedNode}
    <div class="mt-4 p-4 rounded bg-black border border-cardBorder">
      <div class="flex flex-col md:flex-row md:items-center justify-between pb-3 border-b border-cardBorder/60 gap-3">
        <div
          class="flex items-center gap-2 min-w-0"
          title={selectedNode.name_unverified ? `${selectedNode.label} (unverified name)` : selectedNode.label}
        >
          <span class="w-2 h-2 rounded-full shrink-0 {selectedNode.is_self ? 'bg-neonOrange glow-orange' : selectedNode.rtt_ms === null ? 'bg-neutral-500' : selectedNode.rtt_ms < 15 ? 'bg-optimalGreen glow-green' : 'bg-amber-400'}"></span>
          <!-- A long name truncates; the marker beside it never shrinks. -->
          <span class="text-xs font-mono font-bold text-neutral-200 truncate min-w-0">
            NODE INSPECTOR: {selectedNode.label}
          </span>
          {#if selectedNode.name_unverified}
            <span class="text-neonOrange text-[10px] font-mono shrink-0 whitespace-nowrap" data-testid="topology-name-unverified">(unverified name)</span>
          {/if}
          {#if selectedNode.is_self}
            <span class="text-[10px] font-mono px-2 py-0.5 rounded border border-neonOrange/40 bg-neonOrange/10 text-neonOrange">
              LOCAL HOST
            </span>
          {:else if !nodeConnected(selectedNode)}
            <span class="text-[10px] font-mono px-2 py-0.5 rounded border border-neutral-600 bg-black text-neutral-400" data-testid="topology-not-connected">
              NOT CONNECTED
            </span>
          {:else if selectedNode.is_relay}
            <span class="text-[10px] font-mono px-2 py-0.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-400">
              DERP RELAY
            </span>
          {:else}
            <span class="text-[10px] font-mono px-2 py-0.5 rounded border border-optimalGreen/40 bg-optimalGreen/10 text-optimalGreen">
              DIRECT P2P
            </span>
          {/if}
        </div>

        <div class="text-[11px] font-mono text-neutral-500">
          NODE ID: {selectedNode.id}
        </div>
      </div>

      <!-- Dense Monospace Metric Grid -->
      <div class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3 mt-3 text-xs font-mono">
        <!-- Overlay IP -->
        <div class="p-2.5 rounded bg-neutral-950 border border-cardBorder/80">
          <div class="text-[10px] text-neutral-500 uppercase">OVERLAY IP</div>
          <div class="text-neutral-300 font-semibold truncate mt-1" title={selectedNode.ip}>
            {selectedNode.ip}
          </div>
        </div>

        <!-- Latency -->
        <div class="p-2.5 rounded bg-neutral-950 border border-cardBorder/80">
          <div class="text-[10px] text-neutral-500 uppercase">RTT LATENCY</div>
          <div class="font-semibold mt-1 {selectedNode.is_self ? 'text-neutral-400' : selectedNode.rtt_ms === null ? 'text-neutral-500' : selectedNode.rtt_ms < 15 ? 'text-optimalGreen' : selectedNode.rtt_ms <= 50 ? 'text-amber-400' : 'text-neonOrange'}">
            {selectedNode.is_self ? 'LOCAL' : formatRtt(selectedNode.rtt_ms) ?? 'NO DATA'}
          </div>
        </div>

        <!-- Category -->
        <div class="p-2.5 rounded bg-neutral-950 border border-cardBorder/80">
          <div class="text-[10px] text-neutral-500 uppercase">RTT CATEGORY</div>
          <div class="font-semibold mt-1 {selectedNode.is_self ? 'text-neutral-400' : selectedNode.rtt_ms === null ? 'text-neutral-500' : selectedNode.rtt_ms < 15 ? 'text-optimalGreen' : selectedNode.rtt_ms <= 50 ? 'text-amber-400' : 'text-neonOrange'}">
            {selectedNode.is_self ? 'LOCAL' : selectedNode.rtt_ms === null ? 'NO DATA' : selectedNode.rtt_ms < 15 ? 'OPTIMAL' : selectedNode.rtt_ms <= 50 ? 'NORMAL' : 'ELEVATED'}
          </div>
        </div>

        <!-- PQC KEM Algorithm -->
        <div class="p-2.5 rounded bg-neutral-950 border border-cardBorder/80">
          <div class="text-[10px] text-neutral-500 uppercase">PQC KEM ALGO</div>
          <div class="text-indigo-400 font-semibold mt-1 truncate">
            {selectedNode.kem_algo}
          </div>
        </div>

        <!-- Transfer (RX/TX) -->
        <div class="p-2.5 rounded bg-neutral-950 border border-cardBorder/80">
          <div class="text-[10px] text-neutral-500 uppercase">RX / TX</div>
          <div class="text-neutral-300 font-semibold mt-1 truncate" data-testid="topology-rx-tx">
            {formatBytes(selectedNode.rx_bytes)} / {formatBytes(selectedNode.tx_bytes)}
          </div>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  @keyframes streamFlow {
    from {
      stroke-dashoffset: 0;
    }
    to {
      stroke-dashoffset: -32;
    }
  }

  @keyframes rotateAura {
    from {
      transform: rotate(0deg);
    }
    to {
      transform: rotate(360deg);
    }
  }
</style>
