<script lang="ts">
  import type { CertificateInfo } from '$lib/api';

  interface Props {
    certInfo: CertificateInfo | null;
    activeProfileName: string;
    onrenew: () => Promise<void>;
    onrevoke: (reason: string) => Promise<void>;
  }

  let { certInfo, activeProfileName, onrenew, onrevoke }: Props = $props();

  let renewing = $state(false);
  let renewSuccess = $state(false);

  const cert = $derived(certInfo?.certificate ?? null);
  const isRevoked = $derived(
    cert?.is_revoked ||
      (typeof certInfo?.status === 'object' && 'Revoked' in certInfo.status)
  );

  const revocationReason = $derived.by(() => {
    if (cert?.revocation_reason) return cert.revocation_reason;
    if (
      typeof certInfo?.status === 'object' &&
      'Revoked' in certInfo.status &&
      certInfo.status.Revoked.reason
    ) {
      return certInfo.status.Revoked.reason;
    }
    return 'Revoked by CA authority quorum';
  });

  const isDue = $derived(certInfo?.is_due_for_renewal ?? false);
  const progress = $derived(certInfo?.renewal_progress ?? 0);
  const ttlSecs = $derived(certInfo?.ttl_remaining_secs ?? 0);

  function formatDuration(seconds: number): string {
    if (seconds <= 0) return '0s (EXPIRED)';
    const hours = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    if (hours > 0) return `${hours}h ${mins}m remaining`;
    if (mins > 0) return `${mins}m ${secs}s remaining`;
    return `${secs}s remaining`;
  }

  function truncateHex(hex: string | undefined, head = 10, tail = 8): string {
    if (!hex) return '—';
    if (hex.length <= head + tail) return hex;
    return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
  }

  async function handleRenew() {
    renewing = true;
    try {
      await onrenew();
      renewSuccess = true;
      setTimeout(() => (renewSuccess = false), 2500);
    } catch (e) {
      console.warn('Renewal failed:', e);
    } finally {
      renewing = false;
    }
  }

  async function handleSimulateRevocation() {
    await onrevoke('Key compromise simulated by security test');
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-4 font-mono">
  <!-- Top Header Bar -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-cardBorder pb-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 {isRevoked ? 'bg-red-500 animate-pulse' : isDue ? 'bg-neonOrange' : 'bg-optimalGreen'} rounded-xs"></span>
      <div>
        <h2 class="text-xs font-bold tracking-widest text-neutral-200 uppercase">
          DECENTRALIZED THRESHOLD CA (YIP-CA)
        </h2>
        <div class="text-[10px] text-neutral-500">
          RFC 9591 FROST(Ed25519) + ROAST 2-OF-3 QUORUM
        </div>
      </div>
    </div>

    <!-- Status Badges -->
    <div class="flex items-center gap-2 text-[10px]">
      {#if isRevoked}
        <span class="px-2 py-0.5 rounded border border-red-500/60 bg-red-950/60 text-red-400 font-bold uppercase tracking-wider shadow-[0_0_12px_rgba(239,68,68,0.25)] flex items-center gap-1.5">
          <span class="w-1.5 h-1.5 rounded-full bg-red-400 animate-ping"></span>
          <span>REVOKED BY QUORUM</span>
        </span>
      {:else if isDue}
        <span class="px-2 py-0.5 rounded border border-neonOrange/60 bg-neonOrange/10 text-neonOrange font-bold uppercase tracking-wider flex items-center gap-1.5 glow-orange">
          <span class="w-1.5 h-1.5 rounded-full bg-neonOrange animate-pulse"></span>
          <span>70% TTL RENEWAL DUE</span>
        </span>
      {:else}
        <span class="px-2 py-0.5 rounded border border-optimalGreen/40 bg-optimalGreen/10 text-optimalGreen font-bold uppercase tracking-wider flex items-center gap-1.5 glow-green">
          <span class="w-1.5 h-1.5 rounded-full bg-optimalGreen"></span>
          <span>2-OF-3 FROST VERIFIED</span>
        </span>
      {/if}
    </div>
  </div>

  <!-- Revocation Alert Banner (Shown only when revoked) -->
  {#if isRevoked}
    <div class="p-3.5 bg-red-950/50 border border-red-500/70 rounded-md text-red-200 text-xs space-y-1.5 shadow-[0_0_20px_rgba(239,68,68,0.2)]">
      <div class="flex items-center gap-2 text-red-400 font-bold uppercase tracking-wider text-[11px]">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path>
          <line x1="12" y1="9" x2="12" y2="13"></line>
          <line x1="12" y1="17" x2="12.01" y2="17"></line>
        </svg>
        <span>SECURITY ALERT: CERTIFICATE REVOKED BY MESH CA QUORUM</span>
      </div>
      <div class="text-[11px] text-neutral-300">
        Reason: <span class="text-red-300 font-semibold">{revocationReason}</span>
      </div>
      <div class="text-[10px] text-neutral-400">
        All active YIP transport sessions were dropped by remote peers. Re-admission refused until fresh threshold credentials are issued.
      </div>
    </div>
  {/if}

  <!-- 70% TTL Auto-Renewal Lifetime Visualizer -->
  <div class="space-y-2">
    <div class="flex items-center justify-between text-[11px]">
      <span class="text-neutral-400 uppercase tracking-wider">
        CERTIFICATE LIFETIME (70% AUTO-RENEWAL GATE)
      </span>
      <span class="{isRevoked ? 'text-red-400' : isDue ? 'text-neonOrange' : 'text-neutral-300'} font-semibold">
        {formatDuration(ttlSecs)}
      </span>
    </div>

    <!-- Progress Track with 70% Threshold Marker -->
    <div class="relative w-full h-4 bg-black border border-cardBorder rounded overflow-hidden">
      <!-- 70% Gate Vertical Marker -->
      <div
        class="absolute top-0 bottom-0 left-[70%] w-[2px] bg-neonOrange/70 z-10 pointer-events-none"
        title="70% Auto-Renewal Threshold"
      ></div>

      <!-- Filled Bar -->
      <div
        class="h-full transition-all duration-500 {isRevoked
          ? 'bg-red-600'
          : isDue
            ? 'bg-gradient-to-r from-optimalGreen via-neonOrange to-neonOrangeGlow'
            : 'bg-optimalGreen'}"
        style="width: {Math.min(100, progress)}%;"
      ></div>
    </div>

    <!-- Sub-track Markers & Legend -->
    <div class="flex items-center justify-between text-[9px] text-neutral-500">
      <span>0% (ISSUED)</span>
      <span class="text-neonOrange font-semibold tracking-wider">▲ 70% AUTO-RENEWAL GATE</span>
      <span>100% (EXPIRED)</span>
    </div>
  </div>

  <!-- Key Fingerprints Grid -->
  <div class="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-[10px]">
    <div class="bg-black border border-cardBorder p-2.5 rounded">
      <div class="text-neutral-500 uppercase tracking-wider mb-0.5">CA ROOT GROUP PUBKEY</div>
      <div class="text-neutral-200 font-semibold truncate" title={certInfo?.root_pubkey}>
        {truncateHex(certInfo?.root_pubkey)}
      </div>
      <div class="text-neutral-600 text-[9px] mt-0.5">2-of-3 Threshold Master</div>
    </div>

    <div class="bg-black border border-cardBorder p-2.5 rounded">
      <div class="text-neutral-500 uppercase tracking-wider mb-0.5">NODE MEMBER PUBKEY</div>
      <div class="text-neutral-200 font-semibold truncate" title={cert?.member_pubkey}>
        {truncateHex(cert?.member_pubkey)}
      </div>
      <div class="text-neutral-600 text-[9px] mt-0.5">Data-Plane Identity</div>
    </div>

    <div class="bg-black border border-cardBorder p-2.5 rounded">
      <div class="text-neutral-500 uppercase tracking-wider mb-0.5">ACTIVE PROFILE</div>
      <div class="text-neonOrange font-semibold truncate">
        {activeProfileName}
      </div>
      <div class="text-neutral-600 text-[9px] mt-0.5">Auto-Renewal Active</div>
    </div>
  </div>

  <!-- Interactive Threshold Operations Footer -->
  <div class="pt-2 border-t border-cardBorder/70 flex flex-wrap items-center justify-between gap-2 text-[11px]">
    <div class="flex items-center gap-2">
      <button
        type="button"
        onclick={handleRenew}
        disabled={renewing}
        class="py-1.5 px-3 rounded border {renewSuccess
          ? 'border-optimalGreen bg-optimalGreen/15 text-optimalGreen'
          : 'border-neonOrange bg-neonOrange/10 hover:bg-neonOrange/20 text-neonOrange'} font-bold uppercase tracking-wider text-[10px] transition-all cursor-pointer disabled:cursor-not-allowed flex items-center gap-1.5"
      >
        {#if renewSuccess}
          <span class="w-1.5 h-1.5 rounded-full bg-optimalGreen"></span>
          <span>RENEWED & 70% RESET!</span>
        {:else if renewing}
          <span class="w-1.5 h-1.5 rounded-full bg-neonOrange animate-ping"></span>
          <span>RENEWING WITH QUORUM...</span>
        {:else}
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="23 4 23 10 17 10"></polyline>
            <polyline points="1 20 1 14 7 14"></polyline>
            <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"></path>
          </svg>
          <span>Renew Certificate (Online Quorum)</span>
        {/if}
      </button>

      {#if !isRevoked}
        <button
          type="button"
          onclick={handleSimulateRevocation}
          class="py-1.5 px-2.5 rounded border border-cardBorder hover:border-red-500/50 text-neutral-500 hover:text-red-400 hover:bg-red-950/20 text-[10px] uppercase tracking-wider transition-colors cursor-pointer"
        >
          Simulate Revocation
        </button>
      {/if}
    </div>

    <div class="text-[10px] text-neutral-500 flex items-center gap-1">
      <span class="w-1.5 h-1.5 rounded-full bg-neutral-600"></span>
      <span>BACKGROUND DAEMON RENEWAL AT &ge; 70% TTL</span>
    </div>
  </div>
</div>
