<script lang="ts">
  import type { Profile } from '$lib/api';

  interface Props {
    profiles: Profile[];
    activeProfileId: string | null;
    connected: boolean;
    onselect: (id: string) => void;
    onadd: (profile: Profile) => void;
  }

  let { profiles, activeProfileId, connected, onselect, onadd }: Props = $props();

  let showModal = $state(false);
  let newName = $state('');
  let newNetworkId = $state('');
  let newRouteMode = $state<'MeshOnly' | 'ExitNode' | 'SplitTunnel'>('MeshOnly');

  function handleCreate(e: Event) {
    e.preventDefault();
    if (!newName.trim() || !newNetworkId.trim()) return;

    const newProfile: Profile = {
      id: `prof-${Date.now()}`,
      name: newName.trim(),
      network_id: newNetworkId.trim(),
      route_mode: newRouteMode,
    };

    onadd(newProfile);
    newName = '';
    newNetworkId = '';
    newRouteMode = 'MeshOnly';
    showModal = false;
  }
</script>

<aside class="w-full md:w-56 flex-shrink-0 bg-card border-b md:border-b-0 md:border-r border-cardBorder flex flex-col justify-between p-4">
  <div class="space-y-5">
    <!-- Brand Title Header -->
    <div class="flex items-center justify-between pb-3 border-b border-cardBorder">
      <div class="flex items-center gap-2.5">
        <div class="w-2.5 h-2.5 bg-neonOrange rounded-sm glow-orange"></div>
        <span class="font-mono font-bold tracking-widest text-sm text-neutral-100 uppercase">
          YIP
        </span>
      </div>
      <span class="text-[9px] font-mono uppercase px-1.5 py-0.5 rounded border border-cardBorder bg-black text-neutral-500">
        v0.1.0
      </span>
    </div>

    <!-- Networks section -->
    <div class="space-y-2">
      <div class="flex items-center justify-between px-1">
        <span class="text-[10px] font-mono uppercase tracking-widest text-neutral-500 font-semibold">
          SAVED NETWORKS
        </span>
        <span class="text-[10px] font-mono text-neutral-600">
          [{profiles.length}]
        </span>
      </div>

      <div class="space-y-1">
        {#each profiles as profile (profile.id)}
          {@const isActive = profile.id === activeProfileId}
          <button
            onclick={() => onselect(profile.id)}
            class="w-full text-left p-2.5 rounded transition-all text-xs font-mono border cursor-pointer {isActive
              ? 'bg-neutral-900 border-neonOrange/50 text-white shadow-[0_0_12px_rgba(255,102,0,0.15)]'
              : 'bg-black/40 border-cardBorder text-neutral-400 hover:text-neutral-200 hover:border-neutral-700'}"
          >
            <div class="flex items-center justify-between gap-1 mb-1">
              <span class="font-semibold truncate {isActive ? 'text-neonOrange' : 'text-neutral-300'}">
                {profile.name}
              </span>
              {#if isActive && connected}
                <span class="w-1.5 h-1.5 rounded-full bg-optimalGreen glow-green"></span>
              {/if}
            </div>

            <div class="flex items-center justify-between text-[10px] text-neutral-500">
              <span class="truncate max-w-[100px]">{profile.network_id}</span>
              <span class="uppercase tracking-wider px-1 rounded bg-black border border-cardBorder text-[9px] text-neutral-400">
                {profile.route_mode === 'MeshOnly' ? 'MESH' : profile.route_mode === 'ExitNode' ? 'EXIT' : 'SPLIT'}
              </span>
            </div>
          </button>
        {/each}
      </div>
    </div>
  </div>

  <!-- Bottom Action Button: + Join Network -->
  <div class="pt-4 border-t border-cardBorder mt-4">
    <button
      onclick={() => (showModal = true)}
      class="w-full py-2 px-3 rounded font-mono text-xs uppercase tracking-wider font-semibold border border-dashed border-neutral-700 hover:border-neonOrange text-neutral-300 hover:text-neonOrange bg-black/60 hover:bg-neonOrange/5 transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
    >
      <span class="text-neonOrange font-bold">+</span>
      <span>Join Network</span>
    </button>
  </div>
</aside>

<!-- Join / Add Network Modal Dialog -->
{#if showModal}
  <div class="fixed inset-0 bg-black/80 backdrop-blur-xs flex items-center justify-center z-50 p-4">
    <div class="bg-card border border-cardBorder rounded-lg max-w-sm w-full p-5 space-y-4 shadow-[0_0_32px_rgba(0,0,0,0.8)]">
      <div class="flex items-center justify-between border-b border-cardBorder pb-2.5">
        <h3 class="text-xs font-mono font-bold tracking-widest text-neutral-200 uppercase flex items-center gap-2">
          <span class="w-1.5 h-1.5 bg-neonOrange rounded-full"></span>
          ENROLL MESH NETWORK
        </h3>
        <button
          onclick={() => (showModal = false)}
          aria-label="Close"
          class="text-neutral-500 hover:text-neutral-200 transition-colors p-1"
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <line x1="18" y1="6" x2="6" y2="18"></line>
            <line x1="6" y1="6" x2="18" y2="18"></line>
          </svg>
        </button>
      </div>

      <form onsubmit={handleCreate} class="space-y-3 font-mono text-xs">
        <div>
          <label for="net-name" class="block text-[10px] uppercase text-neutral-500 mb-1">Network Name</label>
          <input
            id="net-name"
            bind:value={newName}
            placeholder="e.g. corp-tailnet"
            required
            class="w-full bg-black border border-cardBorder rounded px-2.5 py-1.5 text-neutral-200 focus:outline-none focus:border-neonOrange text-xs"
          />
        </div>

        <div>
          <label for="net-id" class="block text-[10px] uppercase text-neutral-500 mb-1">Network ID / Hash</label>
          <input
            id="net-id"
            bind:value={newNetworkId}
            placeholder="e.g. net-4f9a-pqc"
            required
            class="w-full bg-black border border-cardBorder rounded px-2.5 py-1.5 text-neutral-200 focus:outline-none focus:border-neonOrange text-xs"
          />
        </div>

        <div>
          <label for="route-mode" class="block text-[10px] uppercase text-neutral-500 mb-1">Routing Mode</label>
          <select
            id="route-mode"
            bind:value={newRouteMode}
            class="w-full bg-black border border-cardBorder rounded px-2.5 py-1.5 text-neutral-200 focus:outline-none focus:border-neonOrange text-xs"
          >
            <option value="MeshOnly">Mesh Only (P2P Overlay)</option>
            <option value="SplitTunnel">Split Tunnel</option>
            <option value="ExitNode">Exit Node Gateway</option>
          </select>
        </div>

        <div class="flex items-center justify-end gap-2 pt-2">
          <button
            type="button"
            onclick={() => (showModal = false)}
            class="px-3 py-1.5 rounded border border-cardBorder text-neutral-400 hover:text-neutral-200 text-xs uppercase"
          >
            Cancel
          </button>
          <button
            type="submit"
            class="px-4 py-1.5 rounded bg-neonOrange text-black font-bold hover:bg-neonOrangeGlow text-xs uppercase glow-orange cursor-pointer"
          >
            Save Network
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
