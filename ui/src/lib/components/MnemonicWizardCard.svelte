<script lang="ts">
  import {
    generateNodeMnemonic,
    validateNodeMnemonic,
    createMnemonicQuiz,
    createKeyBackup,
    verifyKeyBackup,
    restoreNodeFromMnemonic,
    getMnemonicBackupStatus,
    type Profile,
    type MnemonicGenerationResult,
    type MnemonicValidationResult,
    type BackupQuiz,
    type MnemonicBackupStatus,
    type NodeRestoreResult,
    type KeyBackupFile,
  } from '$lib/api';

  // The profile's keys are issued at enrolment, so a phrase cannot derive
  // them. The phrase seals them (BIP-39 seed -> BLAKE3 KDF -> XChaCha20-
  // Poly1305) into a backup file. Restoring needs the file AND the phrase.
  // The phrase is never stored, and a profile is marked backed up only after
  // the saved file has been reopened with it (#110).

  interface Props {
    activeProfile?: Profile | null;
    onrestored?: (result: NodeRestoreResult) => void;
  }

  let { activeProfile = null, onrestored }: Props = $props();

  type TabMode = 'backup' | 'recover';
  type BackupStep = 'reveal' | 'quiz' | 'save' | 'confirmed';

  let activeTab = $state<TabMode>('backup');
  let backupStep = $state<BackupStep>('reveal');
  let wordsBlurred = $state(false);
  let copyFeedback = $state(false);

  let mnemonicData = $state<MnemonicGenerationResult | null>(null);
  let backupStatus = $state<MnemonicBackupStatus | null>(null);
  let loadingPhrase = $state(false);
  let sealPassphrase = $state('');

  let quizData = $state<BackupQuiz | null>(null);
  let userAnswers = $state<Record<number, string>>({});
  let backupError = $state<string | null>(null);
  let working = $state(false);
  let backupFile = $state<KeyBackupFile | null>(null);

  let recoveryPhraseInput = $state('');
  let recoveryPassphraseInput = $state('');
  let recoveryPinInput = $state('');
  let recoveryFileText = $state('');
  let recoveryFileName = $state('');
  let validationResult = $state<MnemonicValidationResult | null>(null);
  let restoreResult = $state<NodeRestoreResult | null>(null);
  let restoreError = $state<string | null>(null);
  let restoring = $state(false);

  // One flow per selected profile: forget the previous profile's phrase and
  // file, load the status, and offer a new phrase only if not backed up.
  async function openProfile(id: string) {
    mnemonicData = null;
    quizData = null;
    userAnswers = {};
    backupFile = null;
    backupError = null;
    sealPassphrase = '';
    backupStatus = null;
    backupStep = 'reveal';
    if (!id) return;
    try {
      const status = await getMnemonicBackupStatus(id);
      if (activeProfile?.id !== id) return;
      backupStatus = status;
    } catch (e) {
      console.warn('Failed to load backup status:', e);
    }
    if (activeProfile?.id !== id) return;
    if (backupStatus?.backed_up) {
      backupStep = 'confirmed';
    } else {
      await newPhrase();
    }
  }

  async function newPhrase() {
    loadingPhrase = true;
    backupError = null;
    backupFile = null;
    quizData = null;
    userAnswers = {};
    try {
      mnemonicData = await generateNodeMnemonic();
      backupStep = 'reveal';
    } catch (e) {
      backupError = String(e);
    } finally {
      loadingPhrase = false;
    }
  }

  async function startQuiz() {
    if (!mnemonicData) return;
    backupError = null;
    userAnswers = {};
    try {
      quizData = await createMnemonicQuiz(mnemonicData.phrase, 3);
      backupStep = 'quiz';
    } catch (e) {
      backupError = String(e);
    }
  }

  async function sealBackup() {
    if (!mnemonicData || !quizData || !activeProfile) return;
    const answers: [number, string][] = quizData.questions.map((q) => [q.slot, userAnswers[q.slot] ?? '']);
    if (!answers.every(([, a]) => a.length > 0)) {
      backupError = 'ANSWER EVERY QUESTION FIRST.';
      return;
    }
    working = true;
    backupError = null;
    try {
      backupFile = await createKeyBackup(activeProfile.id, mnemonicData.phrase, answers, sealPassphrase || undefined);
      backupStep = 'save';
    } catch (e) {
      backupError = String(e);
    } finally {
      working = false;
    }
  }

  function downloadBackup() {
    if (!backupFile) return;
    const blob = new Blob([backupFile.contents], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = backupFile.file_name;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function readFile(e: Event): Promise<{ name: string; text: string } | null> {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return null;
    return { name: file.name, text: await file.text() };
  }

  async function verifySavedFile(e: Event) {
    if (!mnemonicData || !activeProfile) return;
    const picked = await readFile(e);
    if (!picked) return;
    working = true;
    backupError = null;
    try {
      backupStatus = await verifyKeyBackup(activeProfile.id, picked.text, mnemonicData.phrase, sealPassphrase || undefined);
      backupStep = 'confirmed';
      // The phrase is no longer needed here: forget it.
      mnemonicData = null;
      quizData = null;
      backupFile = null;
      sealPassphrase = '';
    } catch (err) {
      backupError = `THE SAVED FILE DID NOT VERIFY: ${err}`;
    } finally {
      working = false;
    }
  }

  async function copyPhraseToClipboard() {
    if (!mnemonicData) return;
    try {
      await navigator.clipboard?.writeText(mnemonicData.phrase);
    } catch (e) {
      console.warn('Clipboard write error:', e);
    }
    copyFeedback = true;
    setTimeout(() => (copyFeedback = false), 2000);
  }

  async function handleRecoveryInputChange() {
    restoreError = null;
    restoreResult = null;
    validationResult = recoveryPhraseInput.trim() ? await validateNodeMnemonic(recoveryPhraseInput) : null;
  }

  async function pickRecoveryFile(e: Event) {
    const picked = await readFile(e);
    if (picked) {
      recoveryFileName = picked.name;
      recoveryFileText = picked.text;
    }
  }

  async function executeRestore() {
    if (!validationResult?.valid || !recoveryFileText) return;
    restoring = true;
    restoreError = null;
    restoreResult = null;
    try {
      restoreResult = await restoreNodeFromMnemonic(
        recoveryPhraseInput,
        recoveryFileText,
        recoveryPassphraseInput || undefined,
        recoveryPinInput || undefined
      );
      recoveryPhraseInput = '';
      onrestored?.(restoreResult);
    } catch (e) {
      restoreError = String(e);
    } finally {
      restoring = false;
    }
  }

  let openedFor: string | null = null;
  $effect(() => {
    const id = activeProfile?.id ?? '';
    if (id !== openedFor) {
      openedFor = id;
      openProfile(id);
    }
  });
</script>

<div class="border border-cardBorder bg-cardBg rounded-none p-5 font-mono text-xs text-neutral-200">
  <div class="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-cardBorder gap-3">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <span class="text-neonOrange text-sm font-bold tracking-wider">// KEY BACKUP: RECOVERY PHRASE + SEALED FILE</span>
      </div>
      <p class="text-[11px] text-neutral-400">
        THE 24-WORD PHRASE SEALS THIS PROFILE'S KEYS INTO A BACKUP FILE. RESTORING NEEDS BOTH. THE PHRASE IS NOT STORED.
      </p>
    </div>

    <div class="flex items-center bg-black border border-cardBorder p-0.5 self-start sm:self-auto">
      <button
        type="button"
        class="px-3 py-1.5 text-[11px] transition-colors {activeTab === 'backup'
          ? 'bg-neutral-900 text-neonOrange border border-neonOrange/40 font-bold'
          : 'text-neutral-400 hover:text-white'}"
        onclick={() => (activeTab = 'backup')}
      >
        BACKUP WIZARD
      </button>
      <button
        type="button"
        class="px-3 py-1.5 text-[11px] transition-colors {activeTab === 'recover'
          ? 'bg-neutral-900 text-neonOrange border border-neonOrange/40 font-bold'
          : 'text-neutral-400 hover:text-white'}"
        onclick={() => (activeTab = 'recover')}
      >
        RECOVERY IMPORTER
      </button>
    </div>
  </div>

  <div class="py-3 px-3.5 my-4 bg-black/60 border border-neutral-900 flex flex-wrap items-center justify-between gap-3 text-[11px]">
    <div class="flex items-center gap-2.5">
      <span class="text-neutral-500">BACKUP STATUS:</span>
      {#if backupStatus?.backed_up}
        <span class="px-2 py-0.5 bg-optimalGreen/10 text-optimalGreen border border-optimalGreen/30 font-bold">
          BACKUP FILE VERIFIED
        </span>
      {:else}
        <span class="px-2 py-0.5 bg-neonOrange/10 text-neonOrange border border-neonOrange/30 font-bold">
          NOT BACKED UP
        </span>
      {/if}
    </div>
    <div class="text-[10px] text-neutral-400">
      KEY FINGERPRINT: <strong class="text-neutral-300">{backupStatus?.fingerprint || 'NO KEYS IN THIS PROFILE'}</strong>
    </div>
  </div>

  {#if backupError}
    <div class="p-3 mb-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold">
      {backupError}
    </div>
  {/if}

  {#if activeTab === 'backup'}
    {#if !activeProfile}
      <div class="p-4 border border-neutral-900 bg-black text-neutral-500">SELECT A NETWORK PROFILE FIRST.</div>
    {:else if backupStep === 'reveal'}
      <div class="space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px]">
          <div class="text-neutral-300">WRITE DOWN THESE 24 WORDS IN ORDER, ON PAPER.</div>
          <div class="flex items-center gap-2">
            <button
              type="button"
              class="px-2.5 py-1 bg-black border border-neutral-800 text-neutral-400 hover:text-white text-[10px]"
              onclick={() => (wordsBlurred = !wordsBlurred)}
            >
              {wordsBlurred ? 'REVEAL WORDS' : 'BLUR WORDS'}
            </button>
            <button
              type="button"
              class="px-2.5 py-1 bg-black border border-neutral-800 {copyFeedback ? 'text-optimalGreen border-optimalGreen/40' : 'text-neutral-400 hover:text-white'} text-[10px]"
              onclick={copyPhraseToClipboard}
            >
              {copyFeedback ? 'COPIED TO CLIPBOARD' : 'COPY 24 WORDS'}
            </button>
          </div>
        </div>

        {#if loadingPhrase}
          <div class="p-8 text-center text-neutral-500 border border-neutral-900 bg-black">GENERATING PHRASE...</div>
        {:else if mnemonicData}
          <div class="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-2">
            {#each mnemonicData.words as word, index}
              <div class="bg-black border border-neutral-900 p-2 flex items-center justify-between">
                <span class="text-[10px] text-neutral-600 font-bold select-none">{String(index + 1).padStart(2, '0')}</span>
                <span class="text-neutral-100 font-bold select-all tracking-wide {wordsBlurred ? 'blur-sm select-none' : ''}">{word}</span>
              </div>
            {/each}
          </div>
        {/if}

        <div class="space-y-1 max-w-sm">
          <label for="seal-passphrase" class="text-[10px] text-neutral-400 block">EXTRA PASSPHRASE (OPTIONAL, ALSO NEEDED TO RESTORE)</label>
          <input
            id="seal-passphrase"
            type="password"
            bind:value={sealPassphrase}
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>

        <div class="pt-2 flex justify-end">
          <button
            type="button"
            class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange border border-neonOrange/50 font-bold text-xs tracking-wider"
            onclick={startQuiz}
          >
            START VERIFICATION QUIZ ->
          </button>
        </div>
      </div>
    {:else if backupStep === 'quiz'}
      <div class="space-y-4">
        <div class="flex items-center justify-between border-b border-neutral-900 pb-2">
          <div class="text-[11px] text-neutral-300">CHECK YOUR PAPER COPY: PICK THE WORD FOR EACH SLOT.</div>
          <button type="button" class="text-[10px] text-neutral-500 hover:text-neutral-300" onclick={() => (backupStep = 'reveal')}>
            &lt;- BACK TO PHRASE
          </button>
        </div>

        {#if quizData}
          {#each quizData.questions as q, qIdx}
            <div class="bg-black border border-neutral-900 p-3.5 space-y-2.5">
              <div class="text-neonOrange font-bold tracking-wide">
                QUESTION {qIdx + 1} OF {quizData.questions.length}: WHAT IS WORD #{String(q.slot).padStart(2, '0')}?
              </div>
              <div class="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {#each q.options as opt}
                  <button
                    type="button"
                    class="p-2 border text-left text-xs {userAnswers[q.slot] === opt
                      ? 'bg-neutral-900 border-neonOrange text-neonOrange font-bold'
                      : 'bg-black border-neutral-800 text-neutral-300 hover:border-neutral-600'}"
                    onclick={() => (userAnswers[q.slot] = opt)}
                  >
                    {opt}
                  </button>
                {/each}
              </div>
            </div>
          {/each}
        {/if}

        <div class="pt-2 flex justify-end">
          <button
            type="button"
            class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-optimalGreen border border-optimalGreen/50 font-bold text-xs tracking-wider disabled:opacity-50"
            disabled={working}
            onclick={sealBackup}
          >
            {working ? 'SEALING...' : 'SEAL KEYS INTO BACKUP FILE'}
          </button>
        </div>
      </div>
    {:else if backupStep === 'save' && backupFile}
      <div class="space-y-4">
        <div class="p-3 bg-black border border-neutral-900 text-[11px] text-neutral-300 space-y-1">
          <div>1. SAVE THE SEALED FILE <strong class="text-neutral-100">{backupFile.file_name}</strong> SOMEWHERE OFF THIS MACHINE.</div>
          <div>2. OPEN THE SAVED COPY BELOW. IT IS CHECKED AGAINST YOUR PHRASE AND THIS PROFILE'S KEYS.</div>
          <div class="text-neutral-500">KEY FINGERPRINT IN FILE: {backupFile.fingerprint}</div>
        </div>
        <div class="flex flex-wrap items-center gap-3">
          <button
            type="button"
            class="px-4 py-2 bg-neutral-900 border border-neonOrange/50 text-neonOrange font-bold text-xs"
            onclick={downloadBackup}
          >
            DOWNLOAD BACKUP FILE
          </button>
          <label class="px-4 py-2 bg-neutral-900 border border-optimalGreen/50 text-optimalGreen font-bold text-xs cursor-pointer">
            {working ? 'VERIFYING...' : 'VERIFY SAVED FILE'}
            <input type="file" accept=".yipkeys,application/json" class="hidden" data-testid="verify-backup-file" onchange={verifySavedFile} />
          </label>
        </div>
      </div>
    {:else if backupStep === 'confirmed'}
      <div class="p-6 bg-black border border-optimalGreen/40 space-y-4 text-center">
        <div class="inline-block px-3 py-1 bg-optimalGreen/10 text-optimalGreen border border-optimalGreen/40 font-bold text-xs tracking-wider">
          BACKUP FILE VERIFIED
        </div>
        <p class="text-xs text-neutral-300 max-w-lg mx-auto">
          The saved file opened with your phrase and holds this profile's current keys. Keep the paper phrase
          and the file in separate safe places: restoring needs both.
        </p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-md mx-auto text-left text-[11px]">
          <div class="bg-neutral-950 p-2.5 border border-neutral-900 space-y-1">
            <span class="text-neutral-500 block text-[10px]">VERIFIED AT</span>
            <span class="text-neutral-200 font-bold">{backupStatus?.verified_at ?? 'UNKNOWN'}</span>
          </div>
          <div class="bg-neutral-950 p-2.5 border border-neutral-900 space-y-1">
            <span class="text-neutral-500 block text-[10px]">KEY FINGERPRINT</span>
            <span class="text-optimalGreen font-bold break-all">{backupStatus?.fingerprint ?? ''}</span>
          </div>
        </div>
        <button
          type="button"
          class="px-4 py-2 bg-neutral-900 border border-neutral-700 text-neutral-300 hover:text-white text-xs font-bold"
          onclick={newPhrase}
        >
          MAKE A NEW BACKUP
        </button>
      </div>
    {/if}
  {:else}
    <div class="space-y-4">
      <div class="text-[11px] text-neutral-300">
        OPEN A SEALED BACKUP FILE WITH ITS 24-WORD PHRASE TO RESTORE THE PROFILE AND ITS KEYS.
      </div>

      <div class="space-y-1.5">
        <label for="recovery-phrase" class="text-[10px] text-neutral-400 block font-bold">RECOVERY PHRASE</label>
        <textarea
          id="recovery-phrase"
          rows={3}
          bind:value={recoveryPhraseInput}
          oninput={handleRecoveryInputChange}
          class="w-full bg-black border border-neutral-800 p-2.5 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange font-mono"
        ></textarea>
      </div>

      {#if validationResult}
        <div class="p-3 bg-black border {validationResult.valid ? 'border-optimalGreen/40' : 'border-neonOrange/40'} text-[11px]">
          WORDS: <strong class="text-white">{validationResult.word_count}</strong> • STATUS:
          {#if validationResult.valid}
            <strong class="text-optimalGreen">CHECKSUM VALID (BIP-39)</strong>
          {:else}
            <strong class="text-neonOrange">{validationResult.error ?? 'INVALID CHECKSUM'}</strong>
          {/if}
        </div>
      {/if}

      <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 text-[11px]">
        <div class="space-y-1">
          <span class="text-[10px] text-neutral-400 block">BACKUP FILE</span>
          <label class="block w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-300 cursor-pointer truncate">
            {recoveryFileName || 'CHOOSE .YIPKEYS FILE'}
            <input type="file" accept=".yipkeys,application/json" class="hidden" data-testid="restore-backup-file" onchange={pickRecoveryFile} />
          </label>
        </div>
        <div class="space-y-1">
          <label for="recovery-passphrase" class="text-[10px] text-neutral-400 block">EXTRA PASSPHRASE (IF USED)</label>
          <input
            id="recovery-passphrase"
            type="password"
            bind:value={recoveryPassphraseInput}
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>
        <div class="space-y-1">
          <label for="recovery-pin" class="text-[10px] text-neutral-400 block">PIN CODE (OPTIONAL)</label>
          <input
            id="recovery-pin"
            type="password"
            maxlength={6}
            bind:value={recoveryPinInput}
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>
      </div>

      {#if restoreError}
        <div class="p-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold">RESTORE FAILED: {restoreError}</div>
      {/if}

      {#if restoreResult}
        <div class="p-3.5 bg-black border border-optimalGreen space-y-1.5 text-[11px]">
          <div class="text-optimalGreen font-bold">PROFILE AND KEYS RESTORED • {restoreResult.profile_name}</div>
          <div class="text-[10px] text-neutral-400 grid grid-cols-1 sm:grid-cols-2 gap-1">
            <div>NETWORK: <strong class="text-neutral-200">{restoreResult.network_id}</strong></div>
            <div>OVERLAY IP: <strong class="text-neutral-200">{restoreResult.overlay_ipv6 || 'NONE'}</strong></div>
            <div class="truncate">KEY FINGERPRINT: <strong class="text-neutral-300">{restoreResult.fingerprint}</strong></div>
          </div>
        </div>
      {/if}

      <div class="pt-2 flex justify-end">
        <button
          type="button"
          class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange border border-neonOrange/50 font-bold text-xs tracking-wider disabled:opacity-40"
          disabled={!validationResult?.valid || !recoveryFileText || restoring}
          onclick={executeRestore}
        >
          {restoring ? 'RESTORING...' : 'RESTORE PROFILE FROM BACKUP'}
        </button>
      </div>
    </div>
  {/if}
</div>
