<script lang="ts">
  import type { CertificateInfo } from '$lib/api';

  interface Props {
    certInfo: CertificateInfo | null;
    onrenew: () => Promise<string>;
  }

  let { certInfo, onrenew }: Props = $props();

  let renewing = $state(false);
  let renewMessage = $state<string | null>(null);
  let renewError = $state<string | null>(null);

  const available = $derived(certInfo?.available ?? false);
  const cert = $derived(certInfo?.status ?? null);
  const isExpired = $derived(certInfo?.is_expired ?? false);
  const isDue = $derived(certInfo?.is_due_for_renewal ?? false);
  const progress = $derived(certInfo?.renewal_progress ?? 0);
  const ttlSecs = $derived(cert?.ttl_remaining_secs ?? 0);
  // No certificate details: no renewal marker (not a made-up 70%).
  const thresholdPct = $derived.by(() => {
    if (!cert) return null;
    const total = cert.not_after - cert.not_before;
    return total > 0 ? Math.min(100, Math.max(0, (cert.renewal_threshold_secs / total) * 100)) : null;
  });

  function formatDuration(seconds: number): string {
    if (seconds <= 0) return '0s (EXPIRED)';
    const hours = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    if (hours > 0) return `${hours}h ${mins}m remaining`;
    if (mins > 0) return `${mins}m ${secs}s remaining`;
    return `${secs}s remaining`;
  }

  function formatTime(epochSecs: number | undefined): string {
    if (!epochSecs) return '-';
    return new Date(epochSecs * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }

  async function handleRenew() {
    renewing = true;
    renewMessage = null;
    renewError = null;
    try {
      renewMessage = await onrenew();
    } catch (e) {
      renewError = String(e);
    } finally {
      renewing = false;
    }
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-4 font-mono">
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-cardBorder pb-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 {!available || isExpired ? 'bg-red-500' : isDue ? 'bg-neonOrange' : 'bg-optimalGreen'} rounded-xs"></span>
      <div>
        <h2 class="text-xs font-bold tracking-widest text-neutral-200 uppercase">NODE CERTIFICATE (YIPD)</h2>
        <div class="text-[10px] text-neutral-500">As reported by the local yipd daemon</div>
      </div>
    </div>

    <div class="flex items-center gap-2 text-[10px]">
      {#if !available}
        <span class="px-2 py-0.5 rounded border border-neutral-600 bg-black text-neutral-400 font-bold uppercase tracking-wider">
          STATUS UNAVAILABLE
        </span>
      {:else if isExpired}
        <span class="px-2 py-0.5 rounded border border-red-500/60 bg-red-950/60 text-red-400 font-bold uppercase tracking-wider">
          EXPIRED
        </span>
      {:else if isDue}
        <span class="px-2 py-0.5 rounded border border-neonOrange/60 bg-neonOrange/10 text-neonOrange font-bold uppercase tracking-wider">
          RENEWAL DUE
        </span>
      {:else}
        <span class="px-2 py-0.5 rounded border border-optimalGreen/40 bg-optimalGreen/10 text-optimalGreen font-bold uppercase tracking-wider">
          VALID
        </span>
      {/if}
    </div>
  </div>

  {#if !available}
    <div class="p-3 bg-black border border-cardBorder rounded text-[11px] text-neutral-400">
      {certInfo?.error ?? 'Certificate status not available yet.'}
    </div>
  {:else}
    <div class="space-y-2">
      <div class="flex items-center justify-between text-[11px]">
        <span class="text-neutral-400 uppercase tracking-wider">CERTIFICATE LIFETIME</span>
        <span class="{isExpired ? 'text-red-400' : isDue ? 'text-neonOrange' : 'text-neutral-300'} font-semibold">
          <!-- No details reported: NO DATA, not "0s (EXPIRED)". -->
          {cert ? formatDuration(ttlSecs) : 'NO DATA'}
        </span>
      </div>

      <div class="relative w-full h-4 bg-black border border-cardBorder rounded overflow-hidden">
        {#if thresholdPct !== null}
          <div
            class="absolute top-0 bottom-0 w-[2px] bg-neonOrange/70 z-10 pointer-events-none"
            style="left: {thresholdPct}%;"
            title="yipd renewal threshold"
          ></div>
        {/if}
        <div
          class="h-full transition-all duration-500 {isExpired ? 'bg-red-600' : isDue ? 'bg-neonOrange' : 'bg-optimalGreen'}"
          style="width: {Math.min(100, progress)}%;"
        ></div>
      </div>
    </div>

    <div class="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-[10px]">
      <div class="bg-black border border-cardBorder p-2.5 rounded">
        <div class="text-neutral-500 uppercase tracking-wider mb-0.5">NOT BEFORE</div>
        <div class="text-neutral-200 font-semibold">{formatTime(cert?.not_before)}</div>
      </div>
      <div class="bg-black border border-cardBorder p-2.5 rounded">
        <div class="text-neutral-500 uppercase tracking-wider mb-0.5">NOT AFTER</div>
        <div class="text-neutral-200 font-semibold">{formatTime(cert?.not_after)}</div>
      </div>
      <div class="bg-black border border-cardBorder p-2.5 rounded">
        <div class="text-neutral-500 uppercase tracking-wider mb-0.5">RENEWALS</div>
        <div class="text-neutral-200 font-semibold">
          {cert?.renewals ?? 'NO DATA'}{cert?.renewal_in_progress ? ' (renewal running)' : ''}
        </div>
      </div>
    </div>

    {#if cert?.last_renewal_error}
      <div class="p-2 bg-red-950/40 border border-red-500/40 rounded text-[10px] text-red-400">
        Last renewal failed: {cert.last_renewal_error}
      </div>
    {/if}
    {#if cert?.cert_save_error}
      <div class="p-2 bg-red-950/40 border border-red-500/40 rounded text-[10px] text-red-400">
        Renewed certificate not saved: {cert.cert_save_error}
      </div>
    {/if}
  {/if}

  <div class="pt-2 border-t border-cardBorder/70 flex flex-wrap items-center justify-between gap-2 text-[11px]">
    <button
      type="button"
      onclick={handleRenew}
      disabled={renewing || !available}
      title={available ? 'Ask yipd to renew the certificate with its CA' : 'Not available yet: yipd did not report a certificate'}
      class="py-1.5 px-3 rounded border border-neonOrange bg-neonOrange/10 hover:bg-neonOrange/20 text-neonOrange font-bold uppercase tracking-wider text-[10px] transition-all cursor-pointer disabled:cursor-not-allowed disabled:opacity-50"
    >
      {renewing ? 'REQUESTING RENEWAL...' : 'Renew Certificate'}
    </button>

    {#if renewMessage}
      <span class="text-[10px] text-optimalGreen">{renewMessage}</span>
    {:else if renewError}
      <span class="text-[10px] text-red-400">{renewError}</span>
    {/if}
  </div>
</div>
