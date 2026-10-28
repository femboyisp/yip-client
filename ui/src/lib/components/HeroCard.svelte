<script lang="ts">
  interface Props {
    connected: boolean;
    overlayIp: string | null;
    networkId: string | null;
    ontoggle: () => void;
    activeKem?: string;
  }

  let { connected, overlayIp, networkId, ontoggle, activeKem }: Props = $props();

  let copied = $state(false);

  function copyIp() {
    if (overlayIp) {
      navigator.clipboard?.writeText(overlayIp);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    }
  }
</script>

<div class="relative bg-card border border-cardBorder rounded-lg p-5 overflow-hidden transition-all duration-300 {connected ? 'border-cardBorder shadow-[0_0_24px_rgba(255,102,0,0.06)]' : 'border-cardBorder'}">
  <!-- Subtle top accent line -->
  <div class="absolute top-0 left-0 right-0 h-[2px] transition-colors duration-500 {connected ? 'bg-gradient-to-r from-neonOrange/40 via-neonOrange to-neonOrange/40' : 'bg-neutral-800'}"></div>

  <div class="flex flex-col md:flex-row md:items-center justify-between gap-5">
    <!-- Overlay Identity & Status info -->
    <div class="space-y-3 flex-1 min-w-0">
      <div class="flex items-center gap-2.5 flex-wrap">
        <span class="text-[10px] tracking-wider uppercase font-mono px-2 py-0.5 rounded border {connected ? 'border-optimalGreen/40 bg-optimalGreen/10 text-optimalGreen' : 'border-neutral-700 bg-neutral-900 text-neutral-400'}">
          {connected ? '● MESH ONLINE' : '○ DISCONNECTED'}
        </span>

        <span class="text-[10px] tracking-wider uppercase font-mono px-2 py-0.5 rounded border border-neutral-800 bg-black/60 text-neutral-400">
          NET: <span class="text-neutral-200">{networkId ?? 'NONE'}</span>
        </span>

        <span class="text-[10px] tracking-wider uppercase font-mono px-2 py-0.5 rounded border border-neutral-800 bg-black/60 text-neutral-400 flex items-center gap-1.5">
          <span class="w-1.5 h-1.5 rounded-full {connected ? 'bg-optimalGreen glow-green' : 'bg-neutral-600'}"></span>
          <span>{activeKem ?? 'ML-KEM-768 (FIPS 203)'}</span>
        </span>
      </div>

      <!-- Large IPv6 Display -->
      <div>
        <div class="text-[11px] font-mono uppercase tracking-widest text-neutral-500 mb-1">
          VIRTUAL OVERLAY IPV6
        </div>
        <div class="flex items-center gap-3">
          <button
            onclick={copyIp}
            title="Click to copy overlay IPv6"
            class="group text-left focus:outline-none"
          >
            <div class="font-mono text-xl sm:text-2xl font-semibold tracking-tight {connected ? 'text-neutral-100 group-hover:text-neonOrange' : 'text-neutral-600'} transition-colors">
              {overlayIp ?? '::/128 (OFFLINE)'}
            </div>
          </button>
          {#if connected && overlayIp}
            <button
              onclick={copyIp}
              class="px-2 py-1 text-[10px] font-mono uppercase tracking-wider rounded border border-cardBorder hover:border-neutral-700 bg-neutral-950 text-neutral-400 hover:text-neutral-200 transition-colors"
            >
              {copied ? 'COPIED' : 'COPY'}
            </button>
          {/if}
        </div>
      </div>

      <!-- Cryptographic Proof Badges -->
      <div class="flex items-center gap-4 text-[11px] font-mono text-neutral-500 pt-1">
        <div class="flex items-center gap-1.5">
          <span class="text-neutral-600">//</span>
          <span>HYBRID:</span>
          <span class="text-neutral-300">X25519 + {activeKem ? activeKem.split(' ')[0] : 'ML-KEM-768'}</span>
        </div>
        <div class="flex items-center gap-1.5">
          <span class="text-neutral-600">//</span>
          <span>CA:</span>
          <span class="text-neutral-300">FROST (3-OF-5)</span>
        </div>
      </div>
    </div>

    <!-- Glowing Rectangular Action Toggle Button -->
    <div class="flex-shrink-0 flex items-center">
      <button
        onclick={ontoggle}
        class="w-full md:w-44 py-3.5 px-6 rounded font-mono font-bold text-xs uppercase tracking-widest flex items-center justify-center gap-2.5 transition-all duration-200 cursor-pointer {connected
          ? 'bg-neonOrange hover:bg-neonOrangeGlow text-black glow-orange active:scale-[0.98]'
          : 'bg-neutral-900 hover:bg-neutral-800 text-neutral-300 border border-cardBorder hover:border-neutral-700'}"
      >
        <span class="w-2.5 h-2.5 rounded-full {connected ? 'bg-black/80' : 'bg-neutral-600'}"></span>
        <span>{connected ? 'CONNECTED' : 'DISCONNECTED'}</span>
      </button>
    </div>
  </div>
</div>
