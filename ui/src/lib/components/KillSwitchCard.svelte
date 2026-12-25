<script lang="ts">
  import { onMount } from 'svelte';
  import {
    armKillSwitch,
    disarmKillSwitch,
    getKillSwitchStatus,
    killSwitchNeedsAdmin,
    unknownKillSwitchStatus,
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
  /** The user changed a setting since the form was last filled: refreshes
   * leave the form alone, so Arm sends what is shown. */
  let formChanged = $state(false);
  /** The form has been filled from a saved state once. Until then every
   * refresh may fill it: the first read can be UNKNOWN (no saved state). */
  let formFilled = false;

  /** Updates the status; fills the form from the saved settings only when
   * `fillForm` (after arming) or it was never filled, and the user has
   * changed nothing. */
  async function refresh(fillForm = false) {
    try {
      status = await getKillSwitchStatus();
    } catch (e) {
      // Never keep showing an earlier ARMED when the state can't be read.
      status = unknownKillSwitchStatus(e instanceof Error ? e.message : String(e));
    }
    const saved = status.saved?.config;
    if ((fillForm || !formFilled) && !formChanged && saved) {
      allowLan = saved.allow_lan;
      allowForward = saved.allow_forward;
      formFilled = true;
    }
  }

  const badge = $derived(
    status === null
      ? { text: 'CHECKING', cls: 'border-neutral-700 text-neutral-400' }
      : status.unknown
        ? { text: 'UNKNOWN', cls: 'border-yellow-700 text-yellow-400' }
        : status.armed
          ? { text: 'ARMED', cls: 'border-green-700 text-green-400' }
          : status.saved || status.error
            ? { text: 'NOT IN FORCE', cls: 'border-red-800 text-red-400' }
            : { text: 'OFF', cls: 'border-neutral-700 text-neutral-400' },
  );

  /** How often the card re-reads the status while it is open. Reading
   * never asks for a password: it is the summary the helper's watch
   * service keeps, not a helper run. */
  const REFRESH_MS = 5000;

  onMount(() => {
    refresh();
    const t = setInterval(() => {
      if (!busy) refresh();
    }, REFRESH_MS);
    return () => clearInterval(t);
  });

  async function arm(admin = false) {
    if (exitNode) return;
    busy = true;
    actionError = null;
    needsAdmin = false;
    try {
      const report = await armKillSwitch({ tunnel, exitNode, allowLan, allowForward, admin });
      warnings = report.warnings ?? [];
      // Armed with what the form shows: it is in step with the saved state.
      formChanged = false;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      actionError = msg;
      needsAdmin = !admin && killSwitchNeedsAdmin(msg);
    } finally {
      busy = false;
      await refresh(true);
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
    <span data-testid="killswitch-state" class="text-[10px] font-mono px-1.5 py-0.5 rounded border {badge.cls}">
      {badge.text}
    </span>
  </div>

  <p class="text-[11px] font-mono text-neutral-400">
    While armed, this computer sends nothing outside the yip tunnel except yipd's own traffic to its peers
    and relays, even if yipd stops. It stays armed across reboots until you disarm it. It can only be armed
    while yipd's tunnel is up, unless you use the administrator password.
  </p>

  <p data-testid="killswitch-offline-warning" class="text-[11px] font-mono text-yellow-400">
    Before you arm it: websites and everything else on the internet stop working, because only mesh
    peers are reachable through the tunnel. Names outside the mesh do not resolve either, since DNS to
    your router or provider is blocked.
  </p>

  <p class="text-[10px] font-mono text-neutral-500">
    What it does not cover: any program on this computer, not only yipd, may reach the peer and relay
    addresses yipd is configured with. Traffic this computer forwards from the mesh to elsewhere leaves
    outside the tunnel. Virtual machines on a bridge or macvlan, and yipd's AF_XDP driver, send past
    the firewall.
  </p>

  {#if exitNode}
    <p data-testid="killswitch-exit-node" class="text-[11px] font-mono text-red-400 border border-red-900 rounded p-2">
      The active profile uses an exit node, and the kill switch can't be armed for an exit node yet: it
      needs a yip release in which yipd marks its own traffic. Use the exit node without the kill switch,
      or arm the kill switch with a profile that is not an exit node.
    </p>
  {/if}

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

  <div class="space-y-3">
    <label class="flex items-start gap-2 text-[11px] font-mono text-neutral-300">
      <input
        type="checkbox"
        bind:checked={allowLan}
        onchange={() => (formChanged = true)}
        disabled={busy}
        data-testid="killswitch-allow-lan"
      />
      <span>
        <span class="font-bold">Allow local network</span>: this computer may reach private and link-local
        addresses outside the tunnel (printers, file shares, and replies to SSH from the LAN). DNS to the LAN
        stays blocked, and so do mDNS, LLMNR and NetBIOS name lookups, which would announce this computer's
        name. Private addresses past your router (another site's 10.x network, say) count as local too.
        Mesh addresses never leave outside the tunnel. Off by default: the LAN is blocked too.
      </span>
    </label>
    <label class="flex items-start gap-2 text-[11px] font-mono text-neutral-300">
      <input
        type="checkbox"
        bind:checked={allowForward}
        onchange={() => (formChanged = true)}
        disabled={busy}
        data-testid="killswitch-allow-forward"
      />
      <span>
        <span class="font-bold">Allow forwarded traffic to the local network</span>: containers and virtual
        machines on this computer may reach those addresses too. Their other traffic is blocked outside the
        tunnel, except bridged and macvlan guests, which the firewall does not see. Off by default:
        forwarding to the local network is blocked.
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
      disabled={busy || exitNode}
      data-testid="killswitch-arm"
      class="py-1 px-3 rounded border border-neonOrange/60 text-neonOrange text-[11px] font-mono"
    >
      {status?.armed ? 'Arm again' : 'Arm'}
    </button>
    <button
      type="button"
      onclick={disarm}
      disabled={busy || (status !== null && !status.armed && !status.error && !status.saved)}
      class="py-1 px-3 rounded border border-neutral-700 text-neutral-300 text-[11px] font-mono"
    >
      Disarm
    </button>
    {#if needsAdmin}
      <button
        type="button"
        onclick={() => arm(true)}
        disabled={busy || exitNode}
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
