<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import {
    generateNodeMnemonic,
    validateNodeMnemonic,
    createMnemonicQuiz,
    createKeyBackup,
    verifyKeyBackup,
    previewKeyBackup,
    restoreNodeFromMnemonic,
    getMnemonicBackupStatus,
    MAX_BACKUP_BYTES,
    type Profile,
    type MnemonicGenerationResult,
    type MnemonicValidationResult,
    type BackupQuiz,
    type MnemonicBackupStatus,
    type NodeRestoreResult,
    type KeyBackupFile,
    type KeyBackupPreview,
  } from '$lib/api';

  // The profile's keys are issued at enrolment, so a phrase cannot derive
  // them. The phrase seals them (BIP-39 seed -> BLAKE3 KDF -> XChaCha20-
  // Poly1305) into a backup file. Restoring needs the file AND the phrase.
  // The phrase is never stored. A profile is marked backed up only after the
  // saved file has been reopened with the phrase and passphrase typed again
  // from paper (#110).

  interface Props {
    activeProfile?: Profile | null;
    onrestored?: (result: NodeRestoreResult) => void | Promise<void>;
  }

  let { activeProfile = null, onrestored }: Props = $props();

  type TabMode = 'backup' | 'recover';
  type BackupStep = 'reveal' | 'quiz' | 'save' | 'confirmed';

  let activeTab = $state<TabMode>('backup');
  let backupStep = $state<BackupStep>('reveal');
  let wordsBlurred = $state(false);
  let copyFeedback = $state<string | null>(null);
  // The exact text this card put on the clipboard, until it is cleared.
  let copiedText: string | null = null;
  let clipboardTimer: number | undefined;
  let clipboardNotice = $state<string | null>(null);
  const CLIPBOARD_CLEAR_MS = 30_000;

  let mnemonicData = $state<MnemonicGenerationResult | null>(null);
  let backupStatus = $state<MnemonicBackupStatus | null>(null);
  let statusLoaded = $state(false);
  let loadingPhrase = $state(false);
  let sealPassphrase = $state('');

  let quizData = $state<BackupQuiz | null>(null);
  let userAnswers = $state<Record<number, string>>({});
  let backupError = $state<string | null>(null);
  let working = $state(false);
  let backupFile = $state<KeyBackupFile | null>(null);

  // Typed again from paper for the verify step: never the values in memory.
  let verifyPhraseInput = $state('');
  let verifyPassphraseInput = $state('');

  let recoveryPhraseInput = $state('');
  let recoveryPassphraseInput = $state('');
  let recoveryFileText = $state('');
  let recoveryFileName = $state('');
  let validationResult = $state<MnemonicValidationResult | null>(null);
  let preview = $state<KeyBackupPreview | null>(null);
  // The exact inputs the preview was made from: the restore uses these, not
  // whatever the fields hold by the time the button is pressed.
  let previewSnapshot: { text: string; phrase: string; passphrase: string } | null = null;
  let confirmReplace = $state(false);
  let restoreResult = $state<NodeRestoreResult | null>(null);
  // Show the uncut form of long values and lists in the preview.
  let showFull = $state(false);
  let restoreError = $state<string | null>(null);
  let restoring = $state(false);

  // A profile without its own private keys (yipd holds them) has nothing
  // to back up: the status carries an empty fingerprint for it.
  const keyless = $derived(statusLoaded && !!backupStatus && backupStatus.fingerprint === '');

  // Clear the clipboard if it still holds the phrase this card put there.
  // The clipboard is never wiped blindly: if it cannot be read (no focus or
  // permission) it may hold something else by now, so the clear stays
  // pending, the user is told, and it is retried when the window regains
  // focus. `copiedText` is forgotten only once the clear has succeeded.
  async function clearCopiedPhrase() {
    // The target is taken before any await: a copy made while this runs
    // replaces `copiedText`, and that newer copy must stay tracked.
    const target = copiedText;
    if (target === null) return;
    window.clearTimeout(clipboardTimer);
    try {
      if (!navigator.clipboard) throw new Error('clipboard unavailable');
      const current = await navigator.clipboard.readText();
      if (current === target) {
        await navigator.clipboard.writeText('');
      }
      if (copiedText === target) {
        copiedText = null;
        clipboardNotice = null;
        if (copyFeedback?.startsWith('COPIED')) copyFeedback = null;
      }
    } catch (e) {
      if (copiedText !== target) return;
      clipboardNotice = `YOUR RECOVERY PHRASE MAY STILL BE ON THE CLIPBOARD: IT COULD NOT BE CHECKED (${e instanceof Error ? e.message : String(e)}). THE APP RETRIES WHEN ITS WINDOW HAS FOCUS; CLEAR THE CLIPBOARD YOURSELF TO BE SAFE.`;
    }
  }

  function clearBackupSecrets() {
    mnemonicData = null;
    quizData = null;
    userAnswers = {};
    sealPassphrase = '';
    verifyPhraseInput = '';
    verifyPassphraseInput = '';
    void clearCopiedPhrase();
  }

  function clearPreview() {
    preview = null;
    previewSnapshot = null;
    confirmReplace = false;
  }

  function clearRecoverySecrets() {
    recoveryPhraseInput = '';
    recoveryPassphraseInput = '';
    recoveryFileText = '';
    recoveryFileName = '';
    validationResult = null;
    clearPreview();
  }

  // One flow per selected profile: forget the previous profile's phrase and
  // file, load the status, and offer a new phrase only if not backed up.
  async function openProfile(id: string) {
    clearBackupSecrets();
    backupFile = null;
    backupError = null;
    backupStatus = null;
    statusLoaded = false;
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
    statusLoaded = true;
    if (backupStatus?.fingerprint === '') return;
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
    clearBackupSecrets();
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
    // Leaving the reveal step: the phrase must not stay on the clipboard.
    await clearCopiedPhrase();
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
    const profileId = activeProfile.id;
    try {
      const file = await createKeyBackup(profileId, mnemonicData.phrase, answers, sealPassphrase || undefined);
      // Another profile was selected meanwhile: this file is not for it.
      if (activeProfile?.id !== profileId) return;
      backupFile = file;
      // From here on the phrase lives only on paper: the verify step asks
      // for it (and the passphrase) again, so a typo is caught now.
      clearBackupSecrets();
      backupStep = 'save';
    } catch (e) {
      backupError = String(e);
    } finally {
      working = false;
    }
  }

  // From the verify step: lost the paper copy or mistyped the passphrase
  // when sealing? Drop this file and start again with a new phrase.
  async function startOver() {
    backupFile = null;
    backupError = null;
    await newPhrase();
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
    input.value = '';
    if (!file) return null;
    if (file.size > MAX_BACKUP_BYTES) {
      throw new Error(`${file.name} is larger than ${MAX_BACKUP_BYTES} bytes: not a yip key backup`);
    }
    return { name: file.name, text: await file.text() };
  }

  async function verifySavedFile(e: Event) {
    if (!activeProfile) return;
    backupError = null;
    let picked: { name: string; text: string } | null;
    try {
      picked = await readFile(e);
    } catch (err) {
      backupError = String(err);
      return;
    }
    if (!picked) return;
    if (!verifyPhraseInput.trim()) {
      backupError = 'TYPE THE 24 WORDS FROM YOUR PAPER COPY FIRST.';
      return;
    }
    working = true;
    const profileId = activeProfile.id;
    try {
      const status = await verifyKeyBackup(
        profileId,
        picked.text,
        verifyPhraseInput,
        verifyPassphraseInput || undefined
      );
      // Only show the status for the profile it belongs to.
      if (activeProfile?.id !== profileId) return;
      backupStatus = status;
      backupStep = 'confirmed';
      backupFile = null;
      clearBackupSecrets();
    } catch (err) {
      backupError = `THE SAVED FILE DID NOT OPEN WITH WHAT YOU TYPED (CHECK THE WORDS AND PASSPHRASE): ${err}`;
    } finally {
      working = false;
    }
  }

  async function copyPhraseToClipboard() {
    if (!mnemonicData) return;
    const phrase = mnemonicData.phrase;
    try {
      if (!navigator.clipboard) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(phrase);
      copiedText = phrase;
      window.clearTimeout(clipboardTimer);
      clipboardTimer = window.setTimeout(() => void clearCopiedPhrase(), CLIPBOARD_CLEAR_MS);
      copyFeedback = 'COPIED: CLEARED AT THE QUIZ OR IN 30 S (YOU ARE TOLD IF IT CANNOT BE). QUITTING THE APP BEFORE THEN LEAVES IT ON THE CLIPBOARD.';
    } catch (e) {
      copyFeedback = `COPY FAILED: ${e instanceof Error ? e.message : String(e)}`;
    }
    // A failure message goes after 3 s; the COPIED label stays while the
    // phrase is tracked, so the user can see it is still on the clipboard.
    setTimeout(() => {
      if (copiedText === null || !copyFeedback?.startsWith('COPIED')) copyFeedback = null;
    }, 3000);
  }

  async function handleRecoveryInputChange() {
    restoreError = null;
    restoreResult = null;
    clearPreview();
    validationResult = recoveryPhraseInput.trim() ? await validateNodeMnemonic(recoveryPhraseInput) : null;
  }

  async function pickRecoveryFile(e: Event) {
    restoreError = null;
    clearPreview();
    try {
      const picked = await readFile(e);
      if (picked) {
        recoveryFileName = picked.name;
        recoveryFileText = picked.text;
      }
    } catch (err) {
      restoreError = String(err);
    }
  }

  async function openPreview() {
    if (!validationResult?.valid || !recoveryFileText) return;
    restoring = true;
    restoreError = null;
    clearPreview();
    const snapshot = {
      text: recoveryFileText,
      phrase: recoveryPhraseInput,
      passphrase: recoveryPassphraseInput,
    };
    try {
      const result = await previewKeyBackup(snapshot.phrase, snapshot.text, snapshot.passphrase || undefined);
      preview = result;
      previewSnapshot = snapshot;
    } catch (e) {
      restoreError = String(e);
    } finally {
      restoring = false;
    }
  }

  const needsConfirmation = $derived(!!preview?.existing?.needs_confirmation);

  async function executeRestore() {
    const shown = preview;
    const snapshot = previewSnapshot;
    if (!shown || !snapshot || (needsConfirmation && !confirmReplace)) return;
    restoring = true;
    restoreError = null;
    restoreResult = null;
    try {
      restoreResult = await restoreNodeFromMnemonic(
        snapshot.phrase,
        snapshot.text,
        snapshot.passphrase || undefined,
        shown.backup_hash,
        shown.existing?.profile_hash ?? null,
        needsConfirmation && confirmReplace
      );
      clearRecoverySecrets();
      await onrestored?.(restoreResult);
      // The restored profile may be the one shown on the backup tab.
      if (activeProfile?.id) {
        await openProfile(activeProfile.id);
      }
    } catch (e) {
      restoreError = String(e);
    } finally {
      restoring = false;
    }
  }

  function switchTab(tab: TabMode) {
    if (tab !== activeTab) {
      void clearCopiedPhrase();
    }
    activeTab = tab;
  }

  let openedFor: string | null = null;
  $effect(() => {
    const id = activeProfile?.id ?? '';
    if (id !== openedFor) {
      openedFor = id;
      openProfile(id);
    }
  });

  // Hiding or closing the window clears a copied phrase (best effort: a
  // failure is reported on the card). Quitting the app from the tray ends
  // the web view without these events, so the label says to clear first.
  function onHidden() {
    if (document.visibilityState === 'hidden') void clearCopiedPhrase();
  }
  function onPageHide() {
    void clearCopiedPhrase();
  }
  // A clear that could not run (no focus or permission) is retried once the
  // window has focus again.
  function onFocus() {
    if (copiedText !== null && clipboardNotice !== null) void clearCopiedPhrase();
  }
  onMount(() => {
    document.addEventListener('visibilitychange', onHidden);
    window.addEventListener('pagehide', onPageHide);
    window.addEventListener('focus', onFocus);
  });

  onDestroy(() => {
    document.removeEventListener('visibilitychange', onHidden);
    window.removeEventListener('pagehide', onPageHide);
    window.removeEventListener('focus', onFocus);
    window.clearTimeout(clipboardTimer);
    void clearCopiedPhrase();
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
        onclick={() => switchTab('backup')}
      >
        BACKUP WIZARD
      </button>
      <button
        type="button"
        class="px-3 py-1.5 text-[11px] transition-colors {activeTab === 'recover'
          ? 'bg-neutral-900 text-neonOrange border border-neonOrange/40 font-bold'
          : 'text-neutral-400 hover:text-white'}"
        onclick={() => switchTab('recover')}
      >
        RECOVERY IMPORTER
      </button>
    </div>
  </div>

  {#if clipboardNotice}
    <div class="p-2.5 mt-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold flex items-center justify-between gap-3" data-testid="clipboard-notice">
      <span>{clipboardNotice}</span>
      <button type="button" class="px-2 py-1 border border-red-700 text-red-300 text-[10px] shrink-0" onclick={() => void clearCopiedPhrase()}>
        TRY AGAIN
      </button>
    </div>
  {/if}

  {#if activeTab === 'backup'}
    {#if !activeProfile}
      <div class="p-4 mt-4 border border-neutral-900 bg-black text-neutral-500">SELECT A NETWORK PROFILE FIRST.</div>
    {:else if keyless}
      <div class="p-4 mt-4 border border-neutral-800 bg-black text-neutral-400 space-y-1" data-testid="backup-keyless">
        <div class="font-bold text-neutral-300">NOTHING TO BACK UP FOR THIS PROFILE</div>
        <div>
          It holds no private keys of its own: yipd keeps this node's keys (or they were not imported into the
          app), so a backup made here would restore nothing.
        </div>
      </div>
    {:else}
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
          KEY FINGERPRINT: <strong class="text-neutral-300">{backupStatus?.fingerprint || '—'}</strong>
        </div>
      </div>

      {#if backupError}
        <div class="p-3 mb-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold">
          {backupError}
        </div>
      {/if}

      {#if backupStep === 'reveal'}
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
                class="px-2.5 py-1 bg-black border border-neutral-800 {copyFeedback?.startsWith('COPIED') ? 'text-optimalGreen border-optimalGreen/40' : copyFeedback ? 'text-red-400 border-red-800' : 'text-neutral-400 hover:text-white'} text-[10px]"
                onclick={copyPhraseToClipboard}
              >
                {copyFeedback ?? 'COPY 24 WORDS'}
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
                  <span data-testid="mnemonic-word" class="text-neutral-100 font-bold select-all tracking-wide {wordsBlurred ? 'blur-sm select-none' : ''}">{word}</span>
                </div>
              {/each}
            </div>
          {/if}

          <div class="space-y-1 max-w-sm">
            <label for="seal-passphrase" class="text-[10px] text-neutral-400 block">EXTRA PASSPHRASE (OPTIONAL, ALSO NEEDED TO RESTORE)</label>
            <input
              id="seal-passphrase"
              type="password"
              autocomplete="off"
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
            <div>2. TYPE THE 24 WORDS (AND PASSPHRASE, IF YOU SET ONE) FROM YOUR PAPER COPY, THEN OPEN THE SAVED FILE.</div>
            <div class="text-neutral-500">THE WORDS ARE NO LONGER ON SCREEN: THIS CHECKS THE PAPER COPY, NOT THE APP'S MEMORY.</div>
          </div>
          <div class="space-y-1.5">
            <label for="verify-phrase" class="text-[10px] text-neutral-400 block font-bold">RECOVERY PHRASE (FROM PAPER)</label>
            <textarea
              id="verify-phrase"
              rows={2}
              autocomplete="off"
              spellcheck="false"
              bind:value={verifyPhraseInput}
              class="w-full bg-black border border-neutral-800 p-2.5 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange font-mono"
            ></textarea>
          </div>
          <div class="space-y-1 max-w-sm">
            <label for="verify-passphrase" class="text-[10px] text-neutral-400 block">EXTRA PASSPHRASE (IF YOU SET ONE)</label>
            <input
              id="verify-passphrase"
              type="password"
              autocomplete="off"
              bind:value={verifyPassphraseInput}
              class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
            />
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
            <button
              type="button"
              class="px-4 py-2 bg-neutral-900 border border-neutral-700 text-neutral-300 text-xs"
              onclick={startOver}
              disabled={working}
            >
              START OVER WITH A NEW PHRASE
            </button>
          </div>
        </div>
      {:else if backupStep === 'confirmed'}
        <div class="p-6 bg-black border border-optimalGreen/40 space-y-4 text-center">
          <div class="inline-block px-3 py-1 bg-optimalGreen/10 text-optimalGreen border border-optimalGreen/40 font-bold text-xs tracking-wider">
            BACKUP FILE VERIFIED
          </div>
          <p class="text-xs text-neutral-300 max-w-lg mx-auto">
            The saved file opened with the words you typed and holds this profile's current keys. Keep the paper
            phrase and the file in separate safe places: restoring needs both.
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
    {/if}
  {:else}
    <div class="space-y-4 mt-4">
      <div class="text-[11px] text-neutral-300">
        OPEN A SEALED BACKUP FILE WITH ITS 24-WORD PHRASE TO RESTORE THE PROFILE AND ITS KEYS INTO THIS APP.
      </div>
      <div class="p-2.5 border border-amber-500/40 bg-amber-950/20 text-amber-300 text-[11px]" data-testid="restore-yipd-note">
        THIS RESTORES THE PROFILE IN THE APP ONLY. YIPD DOES NOT GET THESE KEYS FROM THE APP: IT KEEPS USING ITS OWN
        CONFIGURATION.
      </div>

      <div class="space-y-1.5">
        <label for="recovery-phrase" class="text-[10px] text-neutral-400 block font-bold">RECOVERY PHRASE</label>
        <textarea
          id="recovery-phrase"
          rows={3}
          autocomplete="off"
          spellcheck="false"
          bind:value={recoveryPhraseInput}
          oninput={handleRecoveryInputChange}
          disabled={restoring}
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

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-[11px]">
        <div class="space-y-1">
          <span class="text-[10px] text-neutral-400 block">BACKUP FILE</span>
          <label class="block w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-300 cursor-pointer truncate">
            {recoveryFileName || 'CHOOSE .YIPKEYS FILE'}
            <input type="file" accept=".yipkeys,application/json" class="hidden" data-testid="restore-backup-file" onchange={pickRecoveryFile} disabled={restoring} />
          </label>
        </div>
        <div class="space-y-1">
          <label for="recovery-passphrase" class="text-[10px] text-neutral-400 block">EXTRA PASSPHRASE (IF USED)</label>
          <input
            id="recovery-passphrase"
            type="password"
            autocomplete="off"
            bind:value={recoveryPassphraseInput}
            oninput={clearPreview}
            disabled={restoring}
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>
      </div>

      {#if restoreError}
        <div class="p-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold">RESTORE FAILED: {restoreError}</div>
      {/if}

      {#if preview}
        <div class="p-3.5 bg-black border border-neutral-700 space-y-2 text-[11px]" data-testid="restore-preview">
          <div class="text-neutral-200 font-bold">THIS BACKUP HOLDS</div>
          <div class="text-[10px] text-neutral-400">
            KEY FINGERPRINT: <strong class="text-neutral-200">{preview.fingerprint}</strong> • SEALED AT:
            <strong class="text-neutral-200">{preview.created_at}</strong>
          </div>
          {#if preview.settings.some((s) => s.full_value) || preview.existing?.differences.some((d) => d.full_current || d.full_backup)}
            <button type="button" class="text-[10px] text-neutral-400 underline" data-testid="restore-show-full" onclick={() => (showFull = !showFull)}>
              {showFull ? 'SHOW SHORT VALUES' : 'SOME VALUES ARE CUT: SHOW ALL ENTRIES AND FULL TEXT'}
            </button>
          {/if}
          <table class="w-full text-[10px]">
            <tbody>
              {#each preview.settings as setting (setting.field)}
                <tr class="border-t border-neutral-900">
                  <td class="py-0.5 pr-3 text-neutral-500 whitespace-nowrap uppercase">{setting.field.replaceAll('_', ' ').toUpperCase()}</td>
                  <td class="py-0.5 text-neutral-200 break-all whitespace-pre-wrap">{showFull && setting.full_value ? setting.full_value : setting.value}</td>
                </tr>
              {/each}
            </tbody>
          </table>
          {#if preview.reset_settings.length > 0}
            <div class="pt-1 text-amber-400 font-bold" data-testid="restore-reset-warning">
              SOME SETTINGS IN THIS BACKUP ARE INVALID. THE KEYS ARE RESTORED; THESE SECTIONS ARE RESET:
              {#each preview.reset_settings as r, i (i)}
                <div class="font-normal whitespace-pre-wrap break-all">{r}</div>
              {/each}
            </div>
          {/if}
          {#if preview.unknown_fields.length > 0}
            <div class="pt-1 text-amber-400 font-bold" data-testid="restore-unknown-warning">
              THIS BACKUP WAS MADE BY A NEWER APP. THIS VERSION DOES NOT KNOW THESE SETTINGS AND DROPS THEM:
              <span class="font-normal break-all">{preview.unknown_fields.join(', ')}</span>
            </div>
          {/if}
          {#if !preview.existing && preview.extra_secrets.length > 0}
            <div class="pt-1 text-neutral-300" data-testid="restore-extra-secrets">
              BESIDES THE PRIVATE KEYS, THIS BACKUP ALSO HOLDS: {preview.extra_secrets.join(', ').toUpperCase()} (NOT SHOWN).
            </div>
          {/if}
          {#if preview.similar_profiles.length > 0}
            <div class="pt-1 text-amber-400 font-bold" data-testid="restore-similar-warning">
              {#each preview.similar_profiles as similar, i (i)}
                <div>
                  NOT THE SAME PROFILE AS "{similar.profile_name}", WHICH HAS THE SAME
                  {similar.same_name && similar.same_network ? 'NAME AND NETWORK ID' : similar.same_name ? 'NAME' : 'NETWORK ID'}
                  BUT A DIFFERENT ID: RESTORING ADDS A SEPARATE PROFILE AND LEAVES "{similar.profile_name}" AS IT IS.
                </div>
              {/each}
            </div>
          {/if}
          {#if preview.existing && !preview.existing.needs_confirmation}
            <div class="text-neutral-400 pt-1">
              "{preview.existing.profile_name}" already holds these keys and settings: restoring rewrites it with the
              backup's copy.
            </div>
          {:else if preview.existing}
            <div class="pt-1 text-red-400 font-bold" data-testid="restore-replace-warning">
              RESTORING REPLACES "{preview.existing.profile_name}" (SAME ID):
              {#if !preview.existing.same_keys}
                ITS KEY FINGERPRINT DIFFERS ({preview.existing.fingerprint || 'NO KEYS'} NOW): DIFFERENT KEYS, OR THE SAME
                KEYS WITH A RENEWED CERTIFICATE, TICKET OR ROOTS.
              {/if}
            </div>
            {#if preview.existing.differences.length > 0}
              <table class="w-full text-[10px]" data-testid="restore-differences">
                <thead>
                  <tr class="text-neutral-500 uppercase">
                    <th class="text-left font-medium">SETTING</th>
                    <th class="text-left font-medium">NOW</th>
                    <th class="text-left font-medium">AFTER RESTORE</th>
                  </tr>
                </thead>
                <tbody>
                  {#each preview.existing.differences as d (d.field)}
                    <tr class="border-t border-neutral-900">
                      <td class="py-0.5 pr-3 text-neutral-400 uppercase whitespace-nowrap">{d.field.replaceAll('_', ' ').toUpperCase()}</td>
                      <td class="py-0.5 pr-3 text-neutral-300 break-all whitespace-pre-wrap">{showFull && d.full_current ? d.full_current : d.current}</td>
                      <td class="py-0.5 text-red-300 break-all whitespace-pre-wrap">{showFull && d.full_backup ? d.full_backup : d.backup}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/if}
            <label class="flex items-center gap-2 text-red-300">
              <input type="checkbox" bind:checked={confirmReplace} data-testid="confirm-replace" disabled={restoring} />
              REPLACE "{preview.existing.profile_name}" WITH THE BACKUP'S KEYS AND SETTINGS
            </label>
          {/if}
        </div>
      {/if}

      {#if restoreResult}
        <div class="p-3.5 bg-black border border-optimalGreen space-y-1.5 text-[11px]">
          <div class="text-optimalGreen font-bold">PROFILE AND KEYS RESTORED IN THE APP • {restoreResult.profile_name}</div>
          <div class="text-[10px] text-neutral-400 grid grid-cols-1 sm:grid-cols-2 gap-1">
            <div>NETWORK: <strong class="text-neutral-200">{restoreResult.network_id}</strong></div>
            <div>OVERLAY IP: <strong class="text-neutral-200">{restoreResult.overlay_ipv6 || 'NONE'}</strong></div>
            <div class="truncate">KEY FINGERPRINT: <strong class="text-neutral-300">{restoreResult.fingerprint}</strong></div>
          </div>
          {#if restoreResult.reset_settings.length > 0}
            <div class="text-amber-400" data-testid="restore-result-reset">
              RESET TO DEFAULTS BECAUSE THEY WERE INVALID:
              {#each restoreResult.reset_settings as r, i (i)}
                <div class="whitespace-pre-wrap break-all">{r}</div>
              {/each}
            </div>
          {/if}
        </div>
      {/if}

      <div class="pt-2 flex justify-end gap-2">
        {#if !preview}
          <button
            type="button"
            class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange border border-neonOrange/50 font-bold text-xs tracking-wider disabled:opacity-40"
            disabled={!validationResult?.valid || !recoveryFileText || restoring}
            onclick={openPreview}
          >
            {restoring ? 'OPENING...' : 'OPEN BACKUP'}
          </button>
        {:else}
          <button
            type="button"
            class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange border border-neonOrange/50 font-bold text-xs tracking-wider disabled:opacity-40"
            disabled={restoring || (needsConfirmation && !confirmReplace)}
            onclick={executeRestore}
          >
            {restoring ? 'RESTORING...' : 'RESTORE PROFILE FROM BACKUP'}
          </button>
        {/if}
      </div>
    </div>
  {/if}
</div>
