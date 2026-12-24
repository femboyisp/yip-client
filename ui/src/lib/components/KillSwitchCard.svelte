<script lang="ts">
  import { onMount } from 'svelte';
  import {
    armKillSwitch,
    disarmKillSwitch,
    getKillSwitchStatus,
    killSwitchNeedsAdmin,
    type KillSwitchStatus,
  } from '$lib/api';

  interface Props {
    /** yipd's tunnel interface. */
    tunnel?: string;
    /** The active profile sends all traffic through an exit node. */
    exitNode: boolean;
  }

  let { tunnel = 'yip0', exitNode }: Props = $props();

  let status = $state<KillSwitchStatus | null>(null);
  let allowLan = $state(false);
  let allowForward = $state(false);
  let busy = $state(false);
  let actionError = $state<string | null>(null);
  let needsAdmin = $state(false);
  let warnings = $state<string[]>([]);

  async function refresh() {
    try {
      status = await getKillSwitchStatus();
      const saved = status.saved?.config;
      if (saved) {
        allowLan = saved.allow_lan;
        allowForward = saved.allow_forward;
      }
    } catch (e) {
      actionError = e instanceof Error ? e.message : String(e);
    }
  }

  onMount(() => {
    refresh();
  });

  async function arm(admin = false) {
    busy = true;
    actionError = null;
    needsAdmin = false;
    try {
      const report = await armKillSwitch({ tunnel, exitNode, allowLan, allowForward, admin });
      warnings = report.warnings ?? [];
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      actionError = msg;
      needsAdmin = !admin && killSwitchNeedsAdmin(msg);
    } finally {
      busy = false;
      await refresh();
    }
  }

  async function disarm() {
    busy = true;
    actionError = null;
    needsAdmin = false;
    try {
      const report = await disarmKillSwitch();
      warnings = report.warnings ?? [];
    } catch (e) {
      actionError = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
      await refresh();
    }
  }
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-4" data-testid="killswitch-card">
  <div class="flex items-center justify-between gap-3 border-b border-cardBorder/80 pb-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
      <h2 class="text-xs font-mono font-bold tracking-widest text-neutral-300 uppercase">
        KILL SWITCH (LINUX)
      </h2>
    </div>
    <span
      data-testid="killswitch-state"
      class="text-[10px] font-mono px-1.5 py-0.5 rounded border {status?.armed
        ? 'border-green-700 text-green-400'
        : 'border-neutral-700 text-neutral-400'}"
    >
      {status === null ? 'CHECKING' : status.armed ? 'ARMED' : 'OFF'}
    </span>
  </div>

  <p class="text-[11px] font-mono text-neutral-400">
    While armed, this computer sends nothing outside the yip tunnel, even if yipd stops. It stays armed
    across reboots until you disarm it. It can only be armed while yipd's tunnel is up, unless you use the
    administrator password.
  </p>

  {#if status?.error}
    <p data-testid="killswitch-error" class="text-[11px] font-mono text-red-400 border border-red-900 rounded p-2">
      {status.error}
    </p>
  {/if}

  {#each status?.warnings ?? [] as w}
    <p data-testid="killswitch-warning" class="text-[11px] font-mono text-yellow-400">{w}</p>
  {/each}

  {#if status?.pending}
    <p data-testid="killswitch-pending" class="text-[11px] font-mono text-yellow-400">
      The last settings are not applied yet: the kill switch still has its previous rules, and the watch
      service keeps trying.
    </p>
  {/if}

  {#if status?.armed && status.status.ip_rules === false}
    <p class="text-[11px] font-mono text-yellow-400">
      The firewall table is in place but its routing rules are missing; the watch service puts them back.
    </p>
  {/if}

  <div class="space-y-3">
    <label class="flex items-start gap-2 text-[11px] font-mono text-neutral-300">
      <input type="checkbox" bind:checked={allowLan} disabled={busy} data-testid="killswitch-allow-lan" />
      <span>
        <span class="font-bold">Allow local network</span>: this computer may reach private and link-local
        addresses outside the tunnel (printers, file shares, and replies to SSH from the LAN). DNS to the LAN
        stays blocked, and so do mDNS, LLMNR and NetBIOS name lookups, which would announce this computer's
        name. Mesh addresses never leave outside the tunnel. Off by default: the LAN is blocked too.
      </span>
    </label>
    <label class="flex items-start gap-2 text-[11px] font-mono text-neutral-300">
      <input type="checkbox" bind:checked={allowForward} disabled={busy} data-testid="killswitch-allow-forward" />
      <span>
        <span class="font-bold">Allow forwarded traffic to the local network</span>: containers and virtual
        machines on this computer may reach those addresses too. Their other traffic still only goes through
        the tunnel. Off by default: forwarding is blocked.
      </span>
    </label>
    {#if status?.armed && status.saved && (status.saved.config.allow_lan !== allowLan || status.saved.config.allow_forward !== allowForward)}
      <p class="text-[10px] font-mono text-neutral-400">Arm again to apply the changed settings.</p>
    {/if}
  </div>

  <div class="flex flex-wrap gap-2">
    <button
      type="button"
      onclick={() => arm(false)}
      disabled={busy}
      class="py-1 px-3 rounded border border-neonOrange/60 text-neonOrange text-[11px] font-mono"
    >
      {status?.armed ? 'Arm again' : 'Arm'}
    </button>
    <button
      type="button"
      onclick={disarm}
      disabled={busy || (status !== null && !status.armed && !status.error)}
      class="py-1 px-3 rounded border border-neutral-700 text-neutral-300 text-[11px] font-mono"
    >
      Disarm
    </button>
    {#if needsAdmin}
      <button
        type="button"
        onclick={() => arm(true)}
        disabled={busy}
        data-testid="killswitch-arm-admin"
        class="py-1 px-3 rounded border border-red-800 text-red-300 text-[11px] font-mono"
      >
        Arm with administrator password
      </button>
    {/if}
  </div>

  {#if actionError}
    <p data-testid="killswitch-action-error" class="text-[11px] font-mono text-red-400">{actionError}</p>
  {/if}
  {#each warnings as w}
    <p class="text-[10px] font-mono text-yellow-400">{w}</p>
  {/each}
</div>
