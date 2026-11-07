<script lang="ts">
  import { onMount } from 'svelte';
  import {
    getAuditLogs,
    exportAuditLogs,
    exportSessionKeylog,
    exportWiresharkDissector,
    exportPcapngCapture,
    getCryptoSessions,
    triggerPeerRekey,
    type AuditLogEntry,
    type AuditLevel,
    type PeerCryptoStatus,
  } from '$lib/api';

  interface Props {
    connected?: boolean;
  }

  let { connected = true }: Props = $props();

  let auditLogs = $state<AuditLogEntry[]>([]);
  let cryptoSessions = $state<PeerCryptoStatus[]>([]);
  let selectedLevel = $state<string>('ALL');
  let searchQuery = $state<string>('');
  let loading = $state<boolean>(false);
  let showSessions = $state<boolean>(false);
  let expandedEntryId = $state<string | null>(null);

  // User feedback states for export actions
  let copyKeylogSuccess = $state<boolean>(false);
  let exportSuccessMsg = $state<string | null>(null);
  let rekeyingPeerId = $state<string | null>(null);

  async function loadAuditData() {
    loading = true;
    try {
      const [logs, sessions] = await Promise.all([
        getAuditLogs(selectedLevel === 'ALL' ? null : selectedLevel, searchQuery),
        getCryptoSessions(),
      ]);
      auditLogs = logs;
      cryptoSessions = sessions;
    } catch (e) {
      console.warn('Failed to load cryptographic audit data:', e);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    loadAuditData();
  });

  function handleFilterLevel(lvl: string) {
    selectedLevel = lvl;
    loadAuditData();
  }

  function handleSearchInput(e: Event) {
    const target = e.target as HTMLInputElement;
    searchQuery = target.value;
    loadAuditData();
  }

  function toggleExpandDetails(id: string) {
    if (expandedEntryId === id) {
      expandedEntryId = null;
    } else {
      expandedEntryId = id;
    }
  }

  function formatTime(timestampMs: number): string {
    const d = new Date(timestampMs);
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    const ms = String(d.getMilliseconds()).padStart(3, '0');
    return `${hh}:${mm}:${ss}.${ms}`;
  }

  function truncateHex(hex: string | undefined, head = 8, tail = 6): string {
    if (!hex) return '—';
    if (hex.length <= head + tail) return hex;
    return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
  }

  function triggerDownload(content: string | Uint8Array, filename: string, mimeType: string) {
    const blob = new Blob([content as any], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function handleExportJson() {
    try {
      const json = await exportAuditLogs('json', selectedLevel === 'ALL' ? null : selectedLevel, searchQuery);
      triggerDownload(json, `yip_crypto_audit_${Date.now()}.json`, 'application/json');
      showFeedback('JSON EXPORT READY');
    } catch (e) {
      console.error('Failed to export JSON:', e);
    }
  }

  async function handleExportCsv() {
    try {
      const csv = await exportAuditLogs('csv', selectedLevel === 'ALL' ? null : selectedLevel, searchQuery);
      triggerDownload(csv, `yip_crypto_audit_${Date.now()}.csv`, 'text/csv');
      showFeedback('CSV EXPORT READY');
    } catch (e) {
      console.error('Failed to export CSV:', e);
    }
  }

  async function handleCopyKeylog() {
    try {
      const keylog = await exportSessionKeylog();
      await navigator.clipboard.writeText(keylog);
      copyKeylogSuccess = true;
      setTimeout(() => (copyKeylogSuccess = false), 2500);
      loadAuditData();
    } catch (e) {
      console.error('Failed to copy SSLKEYLOGFILE:', e);
    }
  }

  async function handleDownloadDissector() {
    try {
      const lua = await exportWiresharkDissector([51820, 443]);
      triggerDownload(lua, 'yip_dissector.lua', 'text/x-lua');
      showFeedback('DISSECTOR DOWNLOADED');
    } catch (e) {
      console.error('Failed to export dissector:', e);
    }
  }

  async function handleDownloadPcapng() {
    try {
      const bytes = await exportPcapngCapture(30);
      triggerDownload(bytes, `yip_audit_capture_${Date.now()}.pcapng`, 'application/vnd.tcpdump.pcap');
      showFeedback('PCAPng DOWNLOADED');
      loadAuditData();
    } catch (e) {
      console.error('Failed to export PCAPng capture:', e);
    }
  }

  async function handleTriggerRekey(peerId: string) {
    rekeyingPeerId = peerId;
    try {
      await triggerPeerRekey(peerId);
      showFeedback(`REKEY INITIATED: ${truncateHex(peerId, 6, 4)}`);
      await loadAuditData();
    } catch (e) {
      console.error('Failed to trigger peer rekey:', e);
    } finally {
      rekeyingPeerId = null;
    }
  }

  function showFeedback(msg: string) {
    exportSuccessMsg = msg;
    setTimeout(() => {
      if (exportSuccessMsg === msg) {
        exportSuccessMsg = null;
      }
    }, 3000);
  }

  const levelColorMap: Record<AuditLevel, { badge: string; text: string }> = {
    INFO: { badge: 'bg-optimalGreen/15 text-optimalGreen border-optimalGreen/30', text: 'text-optimalGreen' },
    WARN: { badge: 'bg-amber-500/15 text-amber-400 border-amber-500/30', text: 'text-amber-400' },
    SEC_CRIT: { badge: 'bg-red-500/15 text-red-400 border-red-500/30', text: 'text-red-400' },
  };
</script>

<div class="bg-card border border-cardBorder rounded-lg p-5 space-y-4 font-mono">
  <!-- Header Bar -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-cardBorder pb-3">
    <div class="flex items-center gap-2">
      <span class="w-1.5 h-3 bg-neonOrange rounded-xs"></span>
      <div>
        <h2 class="text-xs font-bold tracking-widest text-neutral-200 uppercase">
          CRYPTOGRAPHIC SESSION AUDIT TRAIL
        </h2>
        <p class="text-[10px] text-neutral-500 tracking-wider uppercase">
          FORWARD SECRECY LOG, PCAPng CAPTURE & WIRESHARK DISSECTOR
        </p>
      </div>
    </div>

    <!-- Telemetry Badges & Sessions Toggle -->
    <div class="flex items-center gap-2 text-[10px]">
      <span class="px-2 py-0.5 rounded border border-cardBorder bg-neutral-900 text-neutral-400">
        {auditLogs.length} EVENTS
      </span>
      <button
        onclick={() => (showSessions = !showSessions)}
        class="px-2.5 py-1 rounded border transition-colors flex items-center gap-1.5 {showSessions
          ? 'bg-neonOrange/20 border-neonOrange text-neonOrange'
          : 'bg-neutral-900 border-cardBorder text-neutral-300 hover:border-neutral-600'}"
        title="Toggle active forward-secrecy epoch session status"
      >
        <span>{showSessions ? '[-]' : '[+]'}</span>
        <span>{cryptoSessions.length} ACTIVE SESSIONS</span>
      </button>
      <button
        onclick={loadAuditData}
        class="px-2 py-1 rounded border border-cardBorder bg-neutral-900 text-neutral-400 hover:text-neutral-200 hover:border-neutral-600 transition-colors"
        title="Refresh audit trail"
      >
        REFRESH
      </button>
    </div>
  </div>

  <!-- Active Forward-Secrecy Sessions Drawer -->
  {#if showSessions}
    <div class="p-3 bg-neutral-950/80 border border-neutral-800 rounded space-y-3">
      <div class="flex items-center justify-between text-[11px] text-neutral-400 border-b border-neutral-800 pb-1.5">
        <span class="text-neonOrange font-bold tracking-wider">ACTIVE PEER FORWARD-SECRECY EPOCHS</span>
        <span class="text-[10px] text-neutral-500">ML-KEM-768 HYBRID KEM / ANTI-REPLAY WINDOW</span>
      </div>

      {#if cryptoSessions.length === 0}
        <div class="text-[11px] text-neutral-600 italic py-2 text-center">
          No active cryptographic peer sessions detected.
        </div>
      {:else}
        <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
          {#each cryptoSessions as session (session.peer)}
            <div class="p-2.5 bg-neutral-900/60 border border-neutral-800/80 rounded space-y-1.5">
              <div class="flex items-center justify-between">
                <span class="font-bold text-neutral-200 flex items-center gap-1.5">
                  <span class="w-1.5 h-1.5 rounded-full {session.session_state === 'Established' ? 'bg-optimalGreen' : 'bg-amber-400'}"></span>
                  {truncateHex(session.peer, 10, 6)}
                </span>
                <span class="text-[10px] px-1.5 py-0.2 rounded border border-cardBorder bg-neutral-950 text-neutral-400">
                  {session.session_state}
                </span>
              </div>

              <div class="grid grid-cols-2 gap-x-2 gap-y-1 text-[10px] text-neutral-400">
                <div>
                  <span class="text-neutral-600">CIPHER:</span> {session.cipher_suite.split('-')[0]}
                </div>
                <div>
                  <span class="text-neutral-600">CURRENT EPOCH:</span>
                  <span class="text-optimalGreen font-bold">e:{session.current_epoch ?? 0}</span>
                  {#if session.current_epoch_age_secs !== null && session.current_epoch_age_secs !== undefined}
                    <span class="text-neutral-500 text-[9px]">({session.current_epoch_age_secs}s)</span>
                  {/if}
                </div>
                <div>
                  <span class="text-neutral-600">SEND COUNTER:</span> {session.send_counter ?? 0}
                </div>
                <div>
                  <span class="text-neutral-600">REPLAY WINDOW:</span> {session.replay_floor ?? 0}..{session.replay_latest ?? 0}
                </div>
                {#if session.endpoint}
                  <div class="col-span-2 truncate">
                    <span class="text-neutral-600">ENDPOINT:</span> {session.endpoint}
                  </div>
                {/if}
              </div>

              <div class="pt-1.5 flex items-center justify-end">
                <button
                  onclick={() => handleTriggerRekey(session.peer)}
                  disabled={rekeyingPeerId === session.peer}
                  class="px-2 py-0.5 text-[10px] rounded border border-neonOrange/40 text-neonOrange bg-neonOrange/10 hover:bg-neonOrange/20 disabled:opacity-50 transition-colors"
                >
                  {rekeyingPeerId === session.peer ? 'REKEYING...' : 'TRIGGER REKEY'}
                </button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}

  <!-- Toolbar: Filter Pills & Search -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
    <div class="flex items-center gap-1.5 text-xs">
      <span class="text-[10px] text-neutral-500 uppercase mr-1">LEVEL:</span>
      {#each ['ALL', 'INFO', 'WARN', 'SEC_CRIT'] as lvl}
        <button
          onclick={() => handleFilterLevel(lvl)}
          class="px-2 py-1 text-[10px] rounded border transition-colors {selectedLevel === lvl
            ? lvl === 'INFO'
              ? 'bg-optimalGreen/20 border-optimalGreen text-optimalGreen'
              : lvl === 'WARN'
                ? 'bg-amber-500/20 border-amber-500 text-amber-400'
                : lvl === 'SEC_CRIT'
                  ? 'bg-red-500/20 border-red-500 text-red-400'
                  : 'bg-neutral-800 border-neutral-600 text-white'
            : 'bg-neutral-950 border-cardBorder text-neutral-400 hover:border-neutral-700'}"
        >
          {lvl}
        </button>
      {/each}
    </div>

    <!-- Live Search Input -->
    <div class="relative w-full sm:w-64">
      <input
        type="text"
        placeholder="Filter by peer, summary, algo..."
        value={searchQuery}
        oninput={handleSearchInput}
        class="w-full bg-neutral-950 border border-cardBorder focus:border-neonOrange focus:outline-hidden text-xs text-neutral-200 px-3 py-1.5 rounded placeholder-neutral-600"
      />
    </div>
  </div>

  <!-- Audit Log Monospace Table -->
  <div class="overflow-x-auto border border-cardBorder rounded bg-neutral-950/40">
    <table class="w-full text-left text-xs border-collapse">
      <thead>
        <tr class="border-b border-cardBorder text-[10px] text-neutral-500 uppercase bg-neutral-900/40">
          <th class="py-2 px-3">TIME</th>
          <th class="py-2 px-2">LEVEL</th>
          <th class="py-2 px-2">EVENT TYPE</th>
          <th class="py-2 px-2">PEER / TARGET</th>
          <th class="py-2 px-2">EPOCH</th>
          <th class="py-2 px-3">SUMMARY</th>
          <th class="py-2 px-2 text-right">DETAILS</th>
        </tr>
      </thead>
      <tbody class="divide-y divide-neutral-900 text-[11px]">
        {#if auditLogs.length === 0}
          <tr>
            <td colspan="7" class="py-6 text-center text-neutral-600 italic">
              {loading ? 'Querying cryptographic audit trail...' : 'No cryptographic audit entries found matching criteria.'}
            </td>
          </tr>
        {:else}
          {#each auditLogs as entry (entry.id)}
            <tr class="hover:bg-neutral-900/30 transition-colors">
              <td class="py-2 px-3 whitespace-nowrap text-[10px] text-neutral-400">
                {formatTime(entry.timestamp_ms)}
              </td>
              <td class="py-2 px-2 whitespace-nowrap">
                <span class="px-1.5 py-0.5 rounded text-[9px] border font-bold {levelColorMap[entry.level]?.badge ?? 'border-neutral-700 text-neutral-400'}">
                  {entry.level}
                </span>
              </td>
              <td class="py-2 px-2 whitespace-nowrap font-bold text-neutral-300">
                {entry.event_type}
              </td>
              <td class="py-2 px-2 whitespace-nowrap text-neutral-300">
                {#if entry.peer_name}
                  <span class="text-neutral-200">{entry.peer_name}</span>
                  <span class="text-[9px] text-neutral-500 block">{truncateHex(entry.peer_id, 8, 4)}</span>
                {:else}
                  <span>{truncateHex(entry.peer_id, 8, 4)}</span>
                {/if}
              </td>
              <td class="py-2 px-2 whitespace-nowrap text-optimalGreen font-bold">
                e:{entry.epoch}
              </td>
              <td class="py-2 px-3 text-neutral-300 max-w-xs truncate" title={entry.summary}>
                {entry.summary}
              </td>
              <td class="py-2 px-2 whitespace-nowrap text-right">
                <button
                  onclick={() => toggleExpandDetails(entry.id)}
                  class="px-2 py-0.5 text-[10px] rounded border border-cardBorder text-neutral-400 hover:text-neutral-200 hover:border-neutral-600 transition-colors"
                >
                  {expandedEntryId === entry.id ? 'HIDE [-]' : 'VIEW [+]'}
                </button>
              </td>
            </tr>

            <!-- Expanded Details JSON Drawer -->
            {#if expandedEntryId === entry.id}
              <tr class="bg-neutral-950/90 border-b border-neutral-800">
                <td colspan="7" class="p-3 text-[10px]">
                  <div class="space-y-1.5">
                    <div class="flex items-center justify-between text-neutral-500 pb-1 border-b border-neutral-800">
                      <span>AUDIT ENTRY ID: <strong class="text-neutral-300">{entry.id}</strong></span>
                      <span>ALGORITHM: <strong class="text-neonOrange">{entry.kem_algo}</strong></span>
                    </div>
                    <pre class="bg-neutral-900 p-2.5 rounded text-neutral-300 font-mono text-[10px] overflow-x-auto whitespace-pre-wrap">{JSON.stringify(entry.details, null, 2)}</pre>
                  </div>
                </td>
              </tr>
            {/if}
          {/each}
        {/if}
      </tbody>
    </table>
  </div>

  <!-- Export Suite & Feedback Action Bar -->
  <div class="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-t border-cardBorder">
    <!-- Feedback Notification -->
    <div class="text-[11px] text-optimalGreen font-bold tracking-wider">
      {#if exportSuccessMsg}
        <span>[OK] {exportSuccessMsg}</span>
      {:else if copyKeylogSuccess}
        <span>[OK] SSLKEYLOGFILE COPIED TO CLIPBOARD</span>
      {:else}
        <span class="text-neutral-500 font-normal">WIRESHARK & PCAPng COMPLIANT AUDIT SUITE</span>
      {/if}
    </div>

    <!-- Export Action Buttons -->
    <div class="flex flex-wrap items-center gap-2 text-xs">
      <button
        onclick={handleExportJson}
        class="px-2.5 py-1.5 text-[10px] rounded border border-cardBorder bg-neutral-900 text-neutral-300 hover:border-neutral-600 hover:text-white transition-colors"
        title="Export audit logs in structured JSON format"
      >
        EXPORT JSON
      </button>

      <button
        onclick={handleExportCsv}
        class="px-2.5 py-1.5 text-[10px] rounded border border-cardBorder bg-neutral-900 text-neutral-300 hover:border-neutral-600 hover:text-white transition-colors"
        title="Export audit logs in RFC 4180 CSV format"
      >
        EXPORT CSV
      </button>

      <button
        onclick={handleCopyKeylog}
        class="px-2.5 py-1.5 text-[10px] rounded border border-neonOrange/50 bg-neonOrange/10 text-neonOrange hover:bg-neonOrange/20 transition-colors"
        title="Copy SSLKEYLOGFILE format session keys to clipboard for Wireshark live decrypt"
      >
        {copyKeylogSuccess ? 'COPIED' : 'COPY SSLKEYLOGFILE'}
      </button>

      <button
        onclick={handleDownloadDissector}
        class="px-2.5 py-1.5 text-[10px] rounded border border-cardBorder bg-neutral-900 text-neutral-300 hover:border-neutral-600 hover:text-white transition-colors"
        title="Download yip_dissector.lua Wireshark packet dissector script"
      >
        DISSECTOR (.LUA)
      </button>

      <button
        onclick={handleDownloadPcapng}
        class="px-2.5 py-1.5 text-[10px] rounded border border-optimalGreen/50 bg-optimalGreen/10 text-optimalGreen hover:bg-optimalGreen/20 transition-colors"
        title="Download standardized RFC 9649 PCAPng session packet capture"
      >
        DOWNLOAD PCAPNG
      </button>
    </div>
  </div>
</div>
