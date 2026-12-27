<script lang="ts">
  import type { Profile } from '$lib/api';
  import { encodeTicket, generateQrSvg } from '$lib/ticket';

  interface Props {
    profile: Profile;
    onclose: () => void;
  }

  let { profile, onclose }: Props = $props();

  let copied = $state(false);

  // A network ID outside yip-core's rule makes no ticket: the modal says
  // so instead of failing to open.
  const ticket = $derived.by((): { uri: string; error: null } | { uri: null; error: string } => {
    try {
      return {
        uri: encodeTicket({
          name: profile.name,
          network_id: profile.network_id,
          route_mode: profile.route_mode,
        }),
        error: null,
      };
    } catch (err: unknown) {
      return { uri: null, error: err instanceof Error ? err.message : String(err) };
    }
  });
  const ticketUri = $derived(ticket.uri);

  const qrSvg = $derived(ticketUri ? generateQrSvg(ticketUri, { pixelSize: 6 }) : '');

  async function handleCopy() {
    if (!ticketUri) return;
    try {
      await navigator.clipboard.writeText(ticketUri);
      copied = true;
      setTimeout(() => (copied = false), 2000);
    } catch {
      copied = false;
    }
  }

  function handleDownload() {
    if (!ticketUri) return;
    const payload = JSON.stringify(
      {
        v: 1,
        name: profile.name,
        network_id: profile.network_id,
        route_mode: profile.route_mode,
        created_at: new Date().toISOString(),
      },
      null,
      2
    );

    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${profile.name}.conf`;
    a.click();
    URL.revokeObjectURL(url);
  }
</script>

<div class="fixed inset-0 bg-black/85 backdrop-blur-xs flex items-center justify-center z-50 p-4">
  <div class="bg-card border border-neonOrange/40 rounded-lg max-w-sm w-full p-5 space-y-4 shadow-[0_0_35px_rgba(255,102,0,0.18)] font-mono">
    <!-- Header -->
    <div class="flex items-center justify-between border-b border-cardBorder pb-2.5">
      <div class="flex items-center gap-2">
        <span class="w-2 h-2 bg-neonOrange rounded-xs glow-orange"></span>
        <h3 class="text-xs font-bold tracking-widest text-neutral-100 uppercase">
          NETWORK INVITATION QR
        </h3>
      </div>
      <button
        onclick={onclose}
        aria-label="Close"
        class="text-neutral-500 hover:text-neutral-200 transition-colors p-1 cursor-pointer"
      >
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
          <line x1="18" y1="6" x2="6" y2="18"></line>
          <line x1="6" y1="6" x2="18" y2="18"></line>
        </svg>
      </button>
    </div>

    <!-- QR Code Display Box -->
    <div class="flex flex-col items-center justify-center py-2">
      <div class="p-3 bg-black border-2 border-neonOrange/60 rounded-md shadow-[0_0_20px_rgba(255,102,0,0.2)]">
        <div class="w-48 h-48 flex items-center justify-center">
          {#if ticket.error}
            <span class="text-[10px] text-neonOrange text-center" data-testid="share-ticket-error">{ticket.error}</span>
          {:else}
            {@html qrSvg}
          {/if}
        </div>
      </div>
      <span class="text-[9px] uppercase tracking-widest text-neutral-500 mt-2.5">
        Scan from mobile app or import ticket
      </span>
    </div>

    <!-- Network Details Pill -->
    <div class="p-2.5 bg-black border border-cardBorder rounded text-[10px] space-y-1">
      <div class="flex justify-between items-center">
        <span class="text-neutral-500 uppercase">Network Name</span>
        <span class="text-neutral-200 font-semibold">{profile.name}</span>
      </div>
      <div class="flex justify-between items-center">
        <span class="text-neutral-500 uppercase">Network ID</span>
        <span class="text-neonOrange truncate max-w-[170px]">{profile.network_id}</span>
      </div>
      <div class="flex justify-between items-center">
        <span class="text-neutral-500 uppercase">Route Mode</span>
        <span class="text-optimalGreen uppercase tracking-wider">{profile.route_mode}</span>
      </div>
    </div>

    <!-- Action Buttons -->
    <div class="grid grid-cols-2 gap-2 pt-1">
      <button
        onclick={handleCopy}
        disabled={!ticketUri}
        class="py-2 px-3 rounded border {copied ? 'border-optimalGreen text-optimalGreen bg-optimalGreen/10' : 'border-cardBorder text-neutral-300 hover:border-neonOrange hover:text-neonOrange bg-black/60'} text-xs uppercase tracking-wider font-semibold transition-all cursor-pointer flex items-center justify-center gap-1.5"
      >
        {#if copied}
          <span>COPIED!</span>
        {:else}
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
          </svg>
          <span>Copy Ticket</span>
        {/if}
      </button>

      <button
        onclick={handleDownload}
        disabled={!ticketUri}
        class="py-2 px-3 rounded border border-cardBorder text-neutral-300 hover:border-neonOrange hover:text-neonOrange bg-black/60 text-xs uppercase tracking-wider font-semibold transition-all cursor-pointer flex items-center justify-center gap-1.5"
      >
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
          <polyline points="7 10 12 15 17 10"></polyline>
          <line x1="12" y1="15" x2="12" y2="3"></line>
        </svg>
        <span>Export File</span>
      </button>
    </div>
  </div>
</div>
