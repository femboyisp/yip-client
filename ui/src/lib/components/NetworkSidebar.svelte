<script lang="ts">
  import { onMount } from 'svelte';
  import {
    formatRtt,
    getTrayPreferences,
    previewTicketImport,
    setTrayPreferences,
    type Profile,
    type TicketImportPreview,
    type TrayPreferences,
  } from '$lib/api';
  import { scanQrCode } from '$lib/ticket';
  import QrShareModal from './QrShareModal.svelte';

  interface Props {
    profiles: Profile[];
    activeProfileId: string | null;
    connected: boolean;
    overlayIp?: string | null;
    avgRttMs?: number | null;
    onselect: (id: string) => void;
    onadd: (profile: Profile) => void;
    /** Import a ticket, keeping its keys (#115): bound to the preview. */
    onimport: (ticket: string, ticketHash: string, confirm: boolean) => Promise<void>;
    onedit?: (profile: Profile) => void;
  }

  let {
    profiles,
    activeProfileId,
    connected,
    overlayIp = null,
    avgRttMs = null,
    onselect,
    onadd,
    onimport,
    onedit,
  }: Props = $props();

  let showModal = $state(false);
  let editingProfile = $state<Profile | null>(null);
  let sharingProfile = $state<Profile | null>(null);
  let enrollTab = $state<'manual' | 'import'>('manual');
  let showTraySettings = $state(false);
  let newEndpoint = $state('');
  let newAssignedIp = $state('');

  let trayPrefs = $state<TrayPreferences>({
    close_to_tray: true,
    start_minimized: false,
    show_latency: true,
  });

  onMount(async () => {
    try {
      trayPrefs = await getTrayPreferences();
    } catch (e) {
      console.warn('Failed to load tray preferences:', e);
    }
  });

  async function updatePref(key: keyof TrayPreferences, val: boolean) {
    trayPrefs[key] = val;
    try {
      await setTrayPreferences(trayPrefs);
    } catch (e) {
      console.warn('Failed to save tray preference:', e);
    }
  }

  const activeProfile = $derived(profiles.find((p) => p.id === activeProfileId));
  const tooltipPreview = $derived.by(() => {
    if (connected) {
      const ip = overlayIp ?? '::';
      const name = activeProfile?.name ?? 'Mesh';
      const rtt = formatRtt(avgRttMs);
      if (trayPrefs.show_latency && rtt !== null) {
        return `yip: ${name} (${ip}) • ${rtt} RTT`;
      }
      return `yip: ${name} (${ip}) • Connected`;
    }
    const nameStr = activeProfile ? ` [${activeProfile.name}]` : '';
    return `yip: Disconnected${nameStr}`;
  });

  // Manual Form State
  let newName = $state('');
  let newNetworkId = $state('');
  let newRouteMode = $state<Profile['route_mode']>('MeshOnly');

  // Import Ticket State
  let rawTicketInput = $state('');
  // What the import would add, as the Rust side reads the ticket. Only
  // this is shown: nothing counts as valid until it arrives.
  let importPreview = $state<TicketImportPreview | null>(null);
  let confirmImport = $state(false);
  let importing = $state(false);

  $effect(() => {
    const raw = rawTicketInput;
    importPreview = null;
    confirmImport = false;
    if (!raw.trim()) return;
    let cancelled = false;
    previewTicketImport(raw)
      .then((p) => {
        if (!cancelled) importPreview = p;
      })
      .catch((e) => {
        if (!cancelled) ticketError = e instanceof Error ? e.message : String(e);
      });
    return () => {
      cancelled = true;
    };
  });
  let ticketError = $state<string | null>(null);

  // Camera Scanner State
  let cameraActive = $state(false);
  let cameraError = $state<string | null>(null);
  let videoEl = $state<HTMLVideoElement | null>(null);
  let canvasEl = $state<HTMLCanvasElement | null>(null);
  let cameraStream: MediaStream | null = null;
  let scanIntervalId: number | null = null;

  function resetManualForm() {
    editingProfile = null;
    newName = '';
    newNetworkId = '';
    newRouteMode = 'MeshOnly';
    newEndpoint = '';
    newAssignedIp = '';
  }

  function openCreateModal() {
    resetManualForm();
    enrollTab = 'manual';
    showModal = true;
  }

  function closeModal() {
    stopCamera();
    resetManualForm();
    showModal = false;
  }

  function switchTab(tab: 'manual' | 'import') {
    if (tab !== enrollTab && cameraActive) {
      stopCamera();
    }
    enrollTab = tab;
  }

  async function startCamera() {
    cameraError = null;
    ticketError = null;
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
      cameraError = 'Camera API is not supported in this environment';
      return;
    }

    try {
      cameraActive = true;
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      cameraStream = stream;
      if (videoEl) {
        videoEl.srcObject = stream;
        videoEl.play().catch(() => {});
      }

      scanIntervalId = window.setInterval(() => {
        if (!videoEl || !canvasEl || !cameraActive) return;
        if (videoEl.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA) {
          const w = videoEl.videoWidth || 320;
          const h = videoEl.videoHeight || 240;
          canvasEl.width = w;
          canvasEl.height = h;
          const ctx = canvasEl.getContext('2d');
          if (ctx) {
            ctx.drawImage(videoEl, 0, 0, w, h);
            const imgData = ctx.getImageData(0, 0, w, h);
            const res = scanQrCode(imgData);
            if (res && res.ticket) {
              rawTicketInput = res.data;
              ticketError = null;
              stopCamera();
            }
          }
        }
      }, 200);
    } catch (err: unknown) {
      stopCamera();
      cameraError = err instanceof Error ? err.message : 'Camera access denied or unavailable';
    }
  }

  function stopCamera() {
    if (scanIntervalId !== null) {
      clearInterval(scanIntervalId);
      scanIntervalId = null;
    }
    if (cameraStream) {
      cameraStream.getTracks().forEach((track) => track.stop());
      cameraStream = null;
    }
    if (videoEl) {
      videoEl.srcObject = null;
    }
    cameraActive = false;
  }

  $effect(() => {
    return () => {
      stopCamera();
    };
  });

  function openEditModal(profile: Profile) {
    editingProfile = profile;
    enrollTab = 'manual';
    newName = profile.name;
    newNetworkId = profile.network_id;
    newRouteMode = profile.route_mode;
    newEndpoint = profile.endpoint ?? '';
    newAssignedIp = profile.assigned_ip ?? '';
    showModal = true;
  }

  function handleCreate(e: Event) {
    e.preventDefault();
    if (!newName.trim() || !newNetworkId.trim()) return;

    const trimmedEndpoint = newEndpoint.trim();
    const trimmedIp = newAssignedIp.trim();
    const savedProfile: Profile = editingProfile
      ? {
          ...editingProfile,
          name: newName.trim(),
          network_id: newNetworkId.trim(),
          route_mode: newRouteMode,
          endpoint: trimmedEndpoint || undefined,
          assigned_ip: trimmedIp || undefined,
        }
      : {
          id: `prof-${Date.now()}`,
          name: newName.trim(),
          network_id: newNetworkId.trim(),
          route_mode: newRouteMode,
          endpoint: trimmedEndpoint || undefined,
          assigned_ip: trimmedIp || undefined,
        };

    if (editingProfile && onedit) {
      onedit(savedProfile);
    } else {
      onadd(savedProfile);
    }
    closeModal();
  }

  function handleTicketInput(val: string) {
    rawTicketInput = val;
    ticketError = null;
  }

  // The whole ticket goes to the Rust side, which keeps every credential
  // it carries (keys, certificate, CA, PSK) in the owner-only profiles.json.
  async function handleEnrollImported() {
    if (!importPreview) return;
    if (importPreview.needs_confirmation && !confirmImport) return;
    importing = true;
    try {
      await onimport(rawTicketInput, importPreview.ticket_hash, confirmImport);
      rawTicketInput = '';
      ticketError = null;
      showModal = false;
    } catch (e) {
      ticketError = e instanceof Error ? e.message : String(e);
    } finally {
      importing = false;
    }
  }

  async function handleFileUpload(e: Event) {
    const input = e.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const file = input.files[0];

    // If it is a text / .conf / legacy .yipnet / json file (#46):
    if (
      file.name.endsWith('.conf') ||
      file.name.endsWith('.yipnet') ||
      file.type === 'application/json' ||
      file.type === 'text/plain'
    ) {
      const text = await file.text();
      handleTicketInput(text);
      return;
    }

    // If it is an image (QR screenshot / photo):
    if (file.type.startsWith('image/')) {
      const img = new Image();
      img.src = URL.createObjectURL(file);
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          ticketError = 'Canvas context not available';
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, img.width, img.height);
        const res = scanQrCode(imageData);
        if (res && res.ticket) {
          rawTicketInput = res.data;
          ticketError = null;
        } else if (res && res.error) {
          ticketError = `QR Decoded with error: ${res.error}`;
        } else {
          ticketError = 'No valid QR code detected in image';
        }
        URL.revokeObjectURL(img.src);
      };
      img.onerror = () => {
        ticketError = 'Failed to load image file';
      };
    }
  }
</script>

<aside class="w-full md:w-56 h-auto md:h-full min-h-0 flex-shrink-0 bg-card border-b md:border-b-0 md:border-r border-cardBorder flex flex-col justify-between p-4 overflow-y-auto">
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
        v0.2.1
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
          <div class="relative group">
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
                <div class="flex items-center gap-1.5 group-hover:opacity-0 group-focus-within:opacity-0 transition-opacity">
                  {#if isActive && connected}
                    <span class="w-1.5 h-1.5 rounded-full bg-optimalGreen glow-green"></span>
                  {/if}
                </div>
              </div>

              <div class="flex items-center justify-between text-[10px] text-neutral-500">
                <span class="truncate max-w-[85px]">{profile.network_id}</span>
                {#if profile.route_mode === 'ExitNode'}
                  <span class="uppercase tracking-wider px-1 rounded bg-black border border-neonOrange/50 text-[9px] text-neonOrange">
                    EXIT
                  </span>
                {:else}
                  <span class="uppercase tracking-wider px-1 rounded bg-black border border-cardBorder text-[9px] text-neutral-400">
                    {profile.route_mode === 'MeshOnly' ? 'MESH' : 'SPLIT'}
                  </span>
                {/if}
              </div>
            </button>

            <!-- Quick Edit Config button (#46) -->
            <button
              type="button"
              title="Edit Network Config"
              aria-label="Edit Network Config"
              onclick={(e) => {
                e.stopPropagation();
                openEditModal(profile);
              }}
              class="absolute top-2 right-8 p-1 rounded bg-black/80 border border-cardBorder hover:border-neonOrange text-neutral-400 hover:text-neonOrange opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 focus:opacity-100 transition-opacity cursor-pointer z-10"
            >
              <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 20h9"></path>
                <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"></path>
              </svg>
            </button>

            <!-- Quick Share QR button -->
            <button
              type="button"
              title="Share via QR Code"
              aria-label="Share via QR Code"
              onclick={(e) => {
                e.stopPropagation();
                sharingProfile = profile;
              }}
              class="absolute top-2 right-2 p-1 rounded bg-black/80 border border-cardBorder hover:border-neonOrange text-neutral-400 hover:text-neonOrange opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 focus:opacity-100 transition-opacity cursor-pointer z-10"
            >
              <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="3" width="7" height="7"></rect>
                <rect x="14" y="3" width="7" height="7"></rect>
                <rect x="14" y="14" width="7" height="7"></rect>
                <rect x="3" y="14" width="7" height="7"></rect>
              </svg>
            </button>
          </div>
        {/each}
      </div>
    </div>

    <!-- Desktop & System Tray Preferences -->
    <div class="mt-4 pt-3 border-t border-cardBorder font-mono">
      <button
        type="button"
        onclick={() => (showTraySettings = !showTraySettings)}
        class="w-full flex items-center justify-between text-left px-1 py-1 text-[10px] uppercase tracking-wider text-neutral-400 hover:text-neutral-200 cursor-pointer transition-colors"
      >
        <span class="flex items-center gap-1.5 font-semibold">
          <span class="text-neonOrange text-[9px] transition-transform duration-200 {showTraySettings ? 'rotate-90' : ''}">▶</span>
          <span>SYSTEM TRAY SETTINGS</span>
        </span>
        <span class="text-[9px] text-neutral-600">[{trayPrefs.close_to_tray ? 'TRAY ON' : 'TRAY OFF'}]</span>
      </button>

      {#if showTraySettings}
        <div class="mt-2 space-y-2 p-2.5 rounded bg-black/60 border border-cardBorder text-[11px] text-neutral-300">
          <label class="flex items-center gap-2 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={trayPrefs.close_to_tray}
              onchange={(e) => updatePref('close_to_tray', e.currentTarget.checked)}
              class="accent-neonOrange rounded cursor-pointer"
            />
            <span>Close Window to Tray</span>
          </label>

          <label class="flex items-center gap-2 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={trayPrefs.start_minimized}
              onchange={(e) => updatePref('start_minimized', e.currentTarget.checked)}
              class="accent-neonOrange rounded cursor-pointer"
            />
            <span>Start Minimized to Tray</span>
          </label>

          <label class="flex items-center gap-2 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={trayPrefs.show_latency}
              onchange={(e) => updatePref('show_latency', e.currentTarget.checked)}
              class="accent-neonOrange rounded cursor-pointer"
            />
            <span>Show RTT in Tooltip</span>
          </label>

          <!-- Live Tooltip Preview -->
          <div class="mt-2 pt-2 border-t border-cardBorder/60">
            <div class="text-[9px] text-neutral-500 uppercase tracking-wider mb-1">
              // TRAY TOOLTIP PREVIEW
            </div>
            <div class="text-[10px] text-neutral-200 bg-neutral-950 p-1.5 rounded border border-neutral-900 font-mono truncate" title={tooltipPreview}>
              {tooltipPreview}
            </div>
          </div>
        </div>
      {/if}
    </div>
  </div>

  <!-- Bottom Action Button: + Join Network -->
  <div class="pt-4 border-t border-cardBorder mt-4">
    <button
      onclick={openCreateModal}
      class="w-full py-2 px-3 rounded font-mono text-xs uppercase tracking-wider font-semibold border border-dashed border-neutral-700 hover:border-neonOrange text-neutral-300 hover:text-neonOrange bg-black/60 hover:bg-neonOrange/5 transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
    >
      <span class="text-neonOrange font-bold">+</span>
      <span>Join Network</span>
    </button>
  </div>
</aside>

<!-- Join / Enroll Network Modal Dialog -->
{#if showModal}
  <div class="fixed inset-0 bg-black/80 backdrop-blur-xs flex items-center justify-center z-50 p-4">
    <div class="bg-card border border-cardBorder rounded-lg max-w-sm w-full p-5 space-y-4 shadow-[0_0_32px_rgba(0,0,0,0.8)] font-mono">
      <div class="flex items-center justify-between border-b border-cardBorder pb-2.5">
        <h3 class="text-xs font-bold tracking-widest text-neutral-200 uppercase flex items-center gap-2">
          <span class="w-1.5 h-1.5 bg-neonOrange rounded-full"></span>
          {editingProfile ? 'EDIT NETWORK CONFIG' : 'ENROLL MESH NETWORK'}
        </h3>
        <button
          onclick={closeModal}
          aria-label="Close"
          class="text-neutral-500 hover:text-neutral-200 transition-colors p-1 cursor-pointer"
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <line x1="18" y1="6" x2="6" y2="18"></line>
            <line x1="6" y1="6" x2="18" y2="18"></line>
          </svg>
        </button>
      </div>

      <!-- Tab Switcher (hidden while editing an existing profile) -->
      {#if !editingProfile}
        <div class="flex border-b border-cardBorder text-[10px] uppercase tracking-wider">
          <button
            type="button"
            onclick={() => switchTab('manual')}
            class="flex-1 py-1.5 text-center font-semibold transition-colors cursor-pointer {enrollTab === 'manual'
              ? 'text-neonOrange border-b-2 border-neonOrange bg-neonOrange/5'
              : 'text-neutral-500 hover:text-neutral-300'}"
          >
            Manual Setup
          </button>
          <button
            type="button"
            onclick={() => switchTab('import')}
            class="flex-1 py-1.5 text-center font-semibold transition-colors cursor-pointer {enrollTab === 'import'
              ? 'text-neonOrange border-b-2 border-neonOrange bg-neonOrange/5'
              : 'text-neutral-500 hover:text-neutral-300'}"
          >
            Import / Scan QR
          </button>
        </div>
      {/if}

      {#if enrollTab === 'manual'}
        <form onsubmit={handleCreate} class="space-y-3 text-xs">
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
              <option value="ExitNode">Exit Node (Full Tunnel)</option>
            </select>
          </div>

          <div>
            <label for="endpoint-input" class="block text-[10px] uppercase text-neutral-500 mb-1">Endpoint (Optional)</label>
            <input
              id="endpoint-input"
              type="text"
              bind:value={newEndpoint}
              placeholder="relay.example.com:4444"
              class="w-full bg-black border border-cardBorder rounded px-2.5 py-1.5 text-neutral-200 focus:outline-none focus:border-neonOrange text-xs"
            />
          </div>

          <div>
            <label for="assigned-ip-input" class="block text-[10px] uppercase text-neutral-500 mb-1">Assigned Overlay IP (Optional)</label>
            <input
              id="assigned-ip-input"
              type="text"
              bind:value={newAssignedIp}
              placeholder="fd00:7969:70::1"
              class="w-full bg-black border border-cardBorder rounded px-2.5 py-1.5 text-neutral-200 focus:outline-none focus:border-neonOrange text-xs"
            />
          </div>

          <div class="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onclick={closeModal}
              class="px-3 py-1.5 rounded border border-cardBorder text-neutral-400 hover:text-neutral-200 text-xs uppercase cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              class="px-4 py-1.5 rounded bg-neonOrange text-black font-bold hover:bg-neonOrangeGlow text-xs uppercase glow-orange cursor-pointer"
            >
              {editingProfile ? 'Update Config' : 'Save Network'}
            </button>
          </div>
        </form>
      {:else}
        <!-- Import / Scan QR Tab -->
        <div class="space-y-3 text-xs">
          <!-- Camera Viewfinder Section -->
          {#if cameraActive}
            <div class="relative bg-black border border-neonOrange/60 rounded overflow-hidden">
              <video
                bind:this={videoEl}
                playsinline
                autoplay
                muted
                class="w-full h-44 object-cover bg-black"
              ></video>
              <!-- Scanner overlay reticle -->
              <div class="absolute inset-0 pointer-events-none flex items-center justify-center">
                <div class="w-32 h-32 border border-neonOrange/70 rounded relative shadow-[0_0_15px_rgba(255,102,0,0.3)]">
                  <div class="absolute -top-1 -left-1 w-3 h-3 border-t-2 border-l-2 border-neonOrange"></div>
                  <div class="absolute -top-1 -right-1 w-3 h-3 border-t-2 border-r-2 border-neonOrange"></div>
                  <div class="absolute -bottom-1 -left-1 w-3 h-3 border-b-2 border-l-2 border-neonOrange"></div>
                  <div class="absolute -bottom-1 -right-1 w-3 h-3 border-b-2 border-r-2 border-neonOrange"></div>
                </div>
              </div>
              <div class="absolute bottom-2 inset-x-2 flex items-center justify-between bg-black/85 backdrop-blur-xs px-2.5 py-1.5 rounded border border-cardBorder">
                <span class="text-[10px] text-neonOrange tracking-widest uppercase flex items-center gap-1.5">
                  <span class="w-1.5 h-1.5 rounded-full bg-neonOrange animate-ping"></span>
                  SCANNING VIEWFINDER...
                </span>
                <button
                  type="button"
                  onclick={stopCamera}
                  class="px-2 py-0.5 rounded border border-red-500/50 text-red-400 hover:bg-red-950/40 text-[10px] uppercase cursor-pointer"
                >
                  Stop Camera
                </button>
              </div>
            </div>
            <canvas bind:this={canvasEl} class="hidden"></canvas>
          {:else}
            <button
              type="button"
              onclick={startCamera}
              class="w-full py-2 px-3 rounded border border-cardBorder text-neutral-300 hover:border-neonOrange hover:text-neonOrange bg-black/50 text-[11px] uppercase tracking-wider font-semibold transition-all cursor-pointer flex items-center justify-center gap-2"
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path>
                <circle cx="12" cy="13" r="4"></circle>
              </svg>
              <span>Scan with Camera / Viewfinder</span>
            </button>
          {/if}

          {#if cameraError}
            <div class="p-2 bg-red-950/40 border border-red-500/40 rounded text-[10px] text-red-400">
              {cameraError}
            </div>
          {/if}

          <div>
            <label for="ticket-input" class="block text-[10px] uppercase text-neutral-500 mb-1">
              Paste Ticket Link or Base64 Payload
            </label>
            <textarea
              id="ticket-input"
              value={rawTicketInput}
              oninput={(e) => handleTicketInput((e.target as HTMLTextAreaElement).value)}
              placeholder="yip://join?ticket=... or Base64/JSON string"
              class="w-full bg-black border border-cardBorder rounded p-2 text-neutral-200 focus:outline-none focus:border-neonOrange text-[11px] h-16 font-mono resize-none"
            ></textarea>
          </div>

          <div>
            <span class="block text-[10px] uppercase text-neutral-500 mb-1">
              Or Upload Ticket File / QR Image
            </span>
            <label class="border border-dashed border-cardBorder hover:border-neonOrange rounded p-3 text-center cursor-pointer block bg-black/40 transition-colors">
              <input
                type="file"
                accept=".conf,.yipnet,application/json,image/*"
                onchange={handleFileUpload}
                class="hidden"
              />
              <span class="text-[10px] text-neutral-400 flex items-center justify-center gap-1.5">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
                  <polyline points="17 8 12 3 7 8"></polyline>
                  <line x1="12" y1="3" x2="12" y2="15"></line>
                </svg>
                <span>Select .conf file or QR image</span>
              </span>
            </label>
          </div>

          {#if importPreview}
            <div class="p-2.5 bg-optimalGreen/10 border border-optimalGreen/40 rounded space-y-1 text-[10px]" data-testid="ticket-preview">
              <div class="text-optimalGreen font-bold uppercase tracking-wider flex items-center gap-1.5">
                <span class="w-1.5 h-1.5 rounded-full bg-optimalGreen"></span>
                <span>Valid Invitation Decoded</span>
              </div>
              <div class="text-neutral-300">Name: <span class="font-bold text-white">{importPreview.profile_name}</span></div>
              <div class="text-neutral-300 break-all">Network: <span class="text-neonOrange">{importPreview.network_id}</span></div>
              <div class="text-neutral-300">Mode: <span class="uppercase font-semibold">{importPreview.route_mode}</span></div>
              <div class="text-neutral-300" data-testid="ticket-keys">
                {importPreview.has_keys
                  ? 'KEYS: IN THE TICKET, KEPT IN PROFILES.JSON (OWNER-ONLY ON UNIX)'
                  : 'KEYS: NONE IN THIS TICKET (THE PROFILE CANNOT BE BACKED UP)'}
              </div>
              {#if importPreview.settings.length > 0}
                <table class="w-full" data-testid="ticket-settings">
                  <tbody>
                    {#each importPreview.settings as setting (setting.field)}
                      <tr class="border-t border-neutral-900">
                        <td class="pr-2 text-neutral-500 whitespace-nowrap align-top">{setting.field.replaceAll('_', ' ').toUpperCase()}</td>
                        <td class="text-neutral-200 break-all whitespace-pre-wrap">{setting.value}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
              <div class="text-amber-300">
                YIPD DOES NOT GET THESE KEYS: IT RUNS THE NETWORK ITS OWN YIPD.CONF NAMES (FEMBOYISP/YIP#577).
              </div>
              {#if importPreview.unusual_settings.length > 0}
                <div class="text-amber-400 font-bold" data-testid="ticket-unusual-warning">
                  THIS TICKET SETS MORE THAN A NETWORK TICKET NORMALLY DOES:
                  {importPreview.unusual_settings.map((f) => f.replaceAll('_', ' ').toUpperCase()).join(', ')}. CHECK THEM ABOVE.
                </div>
              {/if}
              {#if importPreview.similar_profiles.length > 0}
                <div class="text-amber-400 font-bold" data-testid="ticket-similar-warning">
                  {#each importPreview.similar_profiles as similar, i (i)}
                    <div>
                      "{similar.profile_name}" ALREADY HAS THE SAME
                      {similar.same_name && similar.same_network ? 'NAME AND NETWORK ID' : similar.same_name ? 'NAME' : 'NETWORK ID'}:
                      IMPORTING ADDS A SEPARATE PROFILE AND LEAVES IT AS IT IS.
                    </div>
                  {/each}
                </div>
              {/if}
              {#if importPreview.needs_confirmation}
                <label class="flex items-center gap-2 text-amber-300">
                  <input type="checkbox" bind:checked={confirmImport} data-testid="confirm-import" disabled={importing} />
                  IMPORT IT ANYWAY
                </label>
              {/if}
            </div>
          {/if}

          {#if ticketError}
            <div class="p-2 bg-red-950/40 border border-red-500/40 rounded text-[10px] text-red-400">
              {ticketError}
            </div>
          {/if}

          <div class="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onclick={closeModal}
              class="px-3 py-1.5 rounded border border-cardBorder text-neutral-400 hover:text-neutral-200 text-xs uppercase cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!importPreview || importing || (importPreview.needs_confirmation && !confirmImport)}
              onclick={handleEnrollImported}
              class="px-4 py-1.5 rounded bg-neonOrange disabled:bg-neutral-800 disabled:text-neutral-600 text-black font-bold text-xs uppercase glow-orange cursor-pointer disabled:cursor-not-allowed"
            >
              Enroll Network
            </button>
          </div>
        </div>
      {/if}
    </div>
  </div>
{/if}

<!-- QR Share Modal Dialog -->
{#if sharingProfile}
  <QrShareModal profile={sharingProfile} onclose={() => (sharingProfile = null)} />
{/if}
