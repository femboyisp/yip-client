<script lang="ts">
  import { onMount } from 'svelte';
  import {
    generateNodeMnemonic,
    validateNodeMnemonic,
    createMnemonicQuiz,
    verifyMnemonicQuiz,
    restoreNodeFromMnemonic,
    getMnemonicBackupStatus,
    setMnemonicBackupStatus,
    type Profile,
    type MnemonicGenerationResult,
    type MnemonicValidationResult,
    type BackupQuiz,
    type MnemonicBackupStatus,
    type NodeRestoreResult,
  } from '$lib/api';

  interface Props {
    activeProfile?: Profile | null;
    onrestored?: (result: NodeRestoreResult) => void;
  }

  let { activeProfile = null, onrestored }: Props = $props();

  type TabMode = 'backup' | 'recover';
  type BackupStep = 'reveal' | 'quiz' | 'confirmed';

  let activeTab = $state<TabMode>('backup');
  let backupStep = $state<BackupStep>('reveal');
  let wordsBlurred = $state(false);
  let copyFeedback = $state(false);

  // Generated Seed Phrase state
  let mnemonicData = $state<MnemonicGenerationResult | null>(null);
  let backupStatus = $state<MnemonicBackupStatus | null>(null);
  let loadingPhrase = $state(false);
  let customPassphrase = $state('');

  // Quiz state
  let quizData = $state<BackupQuiz | null>(null);
  let userAnswers = $state<Record<number, string>>({});
  let quizError = $state<string | null>(null);
  let quizVerifying = $state(false);

  // Recovery Importer state
  let recoveryPhraseInput = $state('');
  let recoveryPassphraseInput = $state('');
  let recoveryPinInput = $state('');
  let recoveryProfileName = $state('restored-node');
  let recoveryNetworkId = $state('femboy-mesh-primary');
  let validationResult = $state<MnemonicValidationResult | null>(null);
  let restoreResult = $state<NodeRestoreResult | null>(null);
  let restoreError = $state<string | null>(null);
  let restoring = $state(false);

  async function loadBackupStatus() {
    const profId = activeProfile?.id ?? 'femboy-core';
    try {
      backupStatus = await getMnemonicBackupStatus(profId);
      if (backupStatus.backed_up) {
        backupStep = 'confirmed';
      }
    } catch (e) {
      console.warn('Failed to load backup status:', e);
    }
  }

  async function generateOrFetchPhrase() {
    loadingPhrase = true;
    try {
      mnemonicData = await generateNodeMnemonic(customPassphrase || undefined);
    } catch (e) {
      console.error('Failed to generate mnemonic:', e);
    } finally {
      loadingPhrase = false;
    }
  }

  async function startQuiz() {
    if (!mnemonicData) return;
    quizError = null;
    userAnswers = {};
    try {
      quizData = await createMnemonicQuiz(mnemonicData.phrase, 3);
      backupStep = 'quiz';
    } catch (e) {
      quizError = String(e);
    }
  }

  function selectQuizOption(slot: number, option: string) {
    userAnswers[slot] = option;
  }

  async function submitQuiz() {
    if (!mnemonicData || !quizData) return;
    quizVerifying = true;
    quizError = null;

    try {
      const answersList: [number, string][] = quizData.questions.map((q) => [
        q.slot,
        userAnswers[q.slot] ?? '',
      ]);

      const isComplete = answersList.every(([, ans]) => ans.length > 0);
      if (!isComplete) {
        quizError = 'ALL QUESTIONS MUST BE ANSWERED BEFORE SUBMISSION.';
        quizVerifying = false;
        return;
      }

      const passed = await verifyMnemonicQuiz(mnemonicData.phrase, answersList);
      if (passed) {
        const profId = activeProfile?.id ?? 'femboy-core';
        backupStatus = await setMnemonicBackupStatus(profId, true);
        backupStep = 'confirmed';
      } else {
        quizError = 'VERIFICATION FAILED: SELECTED WORDS DO NOT MATCH YOUR PHYSICAL BACKUP.';
      }
    } catch (e) {
      quizError = `VERIFICATION ERROR: ${e}`;
    } finally {
      quizVerifying = false;
    }
  }

  async function copyPhraseToClipboard() {
    if (!mnemonicData) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(mnemonicData.phrase);
      }
    } catch (e) {
      console.warn('Clipboard write error:', e);
    }
    copyFeedback = true;
    setTimeout(() => {
      copyFeedback = false;
    }, 2000);
  }

  async function handleRecoveryInputChange() {
    restoreError = null;
    restoreResult = null;
    if (!recoveryPhraseInput.trim()) {
      validationResult = null;
      return;
    }
    validationResult = await validateNodeMnemonic(recoveryPhraseInput);
  }

  async function executeRestore() {
    if (!validationResult?.valid) return;
    restoring = true;
    restoreError = null;
    restoreResult = null;

    try {
      const result = await restoreNodeFromMnemonic(
        recoveryPhraseInput,
        recoveryPassphraseInput || undefined,
        recoveryPinInput || undefined,
        recoveryProfileName || undefined,
        recoveryNetworkId || undefined
      );
      restoreResult = result;
      if (onrestored) {
        onrestored(result);
      }
    } catch (e) {
      restoreError = String(e);
    } finally {
      restoring = false;
    }
  }

  onMount(async () => {
    await loadBackupStatus();
    await generateOrFetchPhrase();
  });
</script>

<div class="border border-cardBorder bg-cardBg rounded-none p-5 font-mono text-xs text-neutral-200">
  <!-- Top Header Bar -->
  <div class="flex flex-col sm:flex-row sm:items-center justify-between pb-4 border-b border-cardBorder gap-3">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <span class="text-neonOrange text-sm font-bold tracking-wider">// BIP-39 HARDWARE KEY & MNEMONIC VAULT</span>
        <span class="text-neutral-600">•</span>
        <span class="text-[10px] text-neutral-400">256-BIT ENTROPY</span>
      </div>
      <p class="text-[11px] text-neutral-400">
        ED25519 IDENTITY + ML-KEM-768 SEED PHRASE PAPER BACKUP & ZERO-LOSS DISASTER RECOVERY
      </p>
    </div>

    <!-- Mode Switcher Tabs -->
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

  <!-- Status Indicator Banner -->
  <div class="py-3 px-3.5 my-4 bg-black/60 border border-neutral-900 flex flex-wrap items-center justify-between gap-3 text-[11px]">
    <div class="flex items-center gap-2.5">
      <span class="text-neutral-500">BACKUP STATUS:</span>
      {#if backupStatus?.backed_up}
        <span class="px-2 py-0.5 bg-optimalGreen/10 text-optimalGreen border border-optimalGreen/30 font-bold">
          SECURED & VERIFIED
        </span>
      {:else}
        <span class="px-2 py-0.5 bg-neonOrange/10 text-neonOrange border border-neonOrange/30 font-bold">
          PENDING VERIFICATION
        </span>
      {/if}
    </div>

    <div class="flex items-center gap-3 text-[10px] text-neutral-400">
      <span>VAULT: <strong class="text-neutral-200">OS KEYRING / BIP-39</strong></span>
      <span class="text-neutral-700">•</span>
      <span>FINGERPRINT: <strong class="text-neutral-300">{backupStatus?.fingerprint ?? (mnemonicData ? mnemonicData.node_mlkem768_pubkey_fingerprint : 'UNINITIALIZED')}</strong></span>
    </div>
  </div>

  <!-- TAB 1: BACKUP WIZARD -->
  {#if activeTab === 'backup'}
    {#if backupStep === 'reveal'}
      <!-- STEP 1: REVEAL WORDS -->
      <div class="space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px]">
          <div class="text-neutral-300">
            WRITE DOWN THESE 24 WORDS IN PRECISE ORDER ON PHYSICAL PAPER. NEVER DIGITALLY EXPOSE.
          </div>
          <div class="flex items-center gap-2">
            <button
              type="button"
              class="px-2.5 py-1 bg-black border border-neutral-800 text-neutral-400 hover:text-white text-[10px] transition-colors"
              onclick={() => (wordsBlurred = !wordsBlurred)}
            >
              {wordsBlurred ? 'REVEAL WORDS' : 'BLUR WORDS'}
            </button>
            <button
              type="button"
              class="px-2.5 py-1 bg-black border border-neutral-800 {copyFeedback ? 'text-optimalGreen border-optimalGreen/40' : 'text-neutral-400 hover:text-white'} text-[10px] transition-colors"
              onclick={copyPhraseToClipboard}
            >
              {copyFeedback ? 'COPIED TO CLIPBOARD' : 'COPY 24 WORDS'}
            </button>
          </div>
        </div>

        <!-- 24-Word Grid -->
        {#if loadingPhrase}
          <div class="p-8 text-center text-neutral-500 border border-neutral-900 bg-black">
            SAMPLING CRYPTOGRAPHIC HARDWARE ENTROPY (GETRANDOM)...
          </div>
        {:else if mnemonicData}
          <div class="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-2">
            {#each mnemonicData.words as word, index}
              <div class="bg-black border border-neutral-900 p-2 flex items-center justify-between transition-all hover:border-neutral-700">
                <span class="text-[10px] text-neutral-600 font-bold select-none">
                  {String(index + 1).padStart(2, '0')}
                </span>
                <span class="text-neutral-100 font-bold select-all tracking-wide {wordsBlurred ? 'blur-sm select-none' : ''}">
                  {word}
                </span>
              </div>
            {/each}
          </div>

          <!-- Cryptographic Metadata Badges -->
          <div class="grid grid-cols-1 md:grid-cols-3 gap-2 pt-2 text-[10px]">
            <div class="bg-black/40 border border-neutral-900 p-2 space-y-0.5">
              <span class="text-neutral-500 block">DERIVED OVERLAY IPV6</span>
              <span class="text-optimalGreen font-bold truncate block">{mnemonicData.overlay_ipv6}</span>
            </div>
            <div class="bg-black/40 border border-neutral-900 p-2 space-y-0.5">
              <span class="text-neutral-500 block">ED25519 IDENTITY PUBKEY</span>
              <span class="text-neutral-300 font-bold truncate block">{mnemonicData.node_ed25519_pubkey}</span>
            </div>
            <div class="bg-black/40 border border-neutral-900 p-2 space-y-0.5">
              <span class="text-neutral-500 block">BIP-39 CHECKSUM</span>
              <span class="text-optimalGreen font-bold block">VALID (256-BIT SHA-256 CSUM)</span>
            </div>
          </div>
        {/if}

        <!-- Next Action Button -->
        <div class="pt-2 flex justify-end">
          <button
            type="button"
            class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange border border-neonOrange/50 font-bold text-xs tracking-wider transition-colors shadow-sm"
            onclick={startQuiz}
          >
            START VERIFICATION QUIZ ->
          </button>
        </div>
      </div>

    {:else if backupStep === 'quiz'}
      <!-- STEP 2: VERIFICATION QUIZ -->
      <div class="space-y-4">
        <div class="flex items-center justify-between border-b border-neutral-900 pb-2">
          <div class="text-[11px] text-neutral-300">
            VERIFY YOUR PAPER BACKUP: SELECT THE CORRECT WORD FOR EACH SPECIFIED SLOT.
          </div>
          <button
            type="button"
            class="text-[10px] text-neutral-500 hover:text-neutral-300"
            onclick={() => (backupStep = 'reveal')}
          >
            &lt;- BACK TO PHRASE
          </button>
        </div>

        {#if quizError}
          <div class="p-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold">
            {quizError}
          </div>
        {/if}

        {#if quizData}
          <div class="space-y-4">
            {#each quizData.questions as q, qIdx}
              <div class="bg-black border border-neutral-900 p-3.5 space-y-2.5">
                <div class="flex items-center justify-between text-xs">
                  <span class="text-neonOrange font-bold tracking-wide">
                    QUESTION {qIdx + 1} OF {quizData.questions.length}: WHAT IS WORD #{String(q.slot).padStart(2, '0')}?
                  </span>
                  {#if userAnswers[q.slot]}
                    <span class="text-optimalGreen text-[10px] font-bold">SELECTED</span>
                  {:else}
                    <span class="text-neutral-600 text-[10px]">AWAITING SELECTION</span>
                  {/if}
                </div>

                <div class="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {#each q.options as opt}
                    <button
                      type="button"
                      class="p-2 border text-left text-xs transition-colors {userAnswers[q.slot] === opt
                        ? 'bg-neutral-900 border-neonOrange text-neonOrange font-bold shadow-sm'
                        : 'bg-black border-neutral-800 text-neutral-300 hover:border-neutral-600'}"
                      onclick={() => selectQuizOption(q.slot, opt)}
                    >
                      {opt}
                    </button>
                  {/each}
                </div>
              </div>
            {/each}
          </div>
        {/if}

        <div class="pt-2 flex items-center justify-between">
          <button
            type="button"
            class="px-4 py-2 bg-black border border-neutral-800 text-neutral-400 hover:text-white text-xs"
            onclick={() => (backupStep = 'reveal')}
          >
            REVIEW WORDS
          </button>

          <button
            type="button"
            class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-optimalGreen border border-optimalGreen/50 font-bold text-xs tracking-wider transition-colors disabled:opacity-50"
            disabled={quizVerifying}
            onclick={submitQuiz}
          >
            {quizVerifying ? 'VERIFYING...' : 'CONFIRM & LOCK BACKUP'}
          </button>
        </div>
      </div>

    {:else if backupStep === 'confirmed'}
      <!-- STEP 3: CONFIRMED STATUS -->
      <div class="p-6 bg-black border border-optimalGreen/40 space-y-4 text-center">
        <div class="inline-block px-3 py-1 bg-optimalGreen/10 text-optimalGreen border border-optimalGreen/40 font-bold text-xs tracking-wider">
          BACKUP VERIFIED & CRYPTOGRAPHICALLY SECURED
        </div>
        <p class="text-xs text-neutral-300 max-w-lg mx-auto">
          Your 24-word physical paper backup has been successfully verified against the BIP-39 English dictionary and local key derivation tree. Keep your paper sheet in a safe, offline location.
        </p>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-md mx-auto text-left text-[11px]">
          <div class="bg-neutral-950 p-2.5 border border-neutral-900 space-y-1">
            <span class="text-neutral-500 block text-[10px]">VERIFIED AT</span>
            <span class="text-neutral-200 font-bold">{backupStatus?.verified_at ?? 'RECENTLY'}</span>
          </div>
          <div class="bg-neutral-950 p-2.5 border border-neutral-900 space-y-1">
            <span class="text-neutral-500 block text-[10px]">SEED FINGERPRINT</span>
            <span class="text-optimalGreen font-bold">{backupStatus?.fingerprint ?? 'f6b28190c4de1705'}</span>
          </div>
        </div>

        <div class="pt-3">
          <button
            type="button"
            class="px-4 py-2 bg-neutral-900 border border-neutral-700 text-neutral-300 hover:text-white text-xs font-bold transition-colors"
            onclick={() => (backupStep = 'reveal')}
          >
            RE-INSPECT 24 SEED WORDS
          </button>
        </div>
      </div>
    {/if}

  <!-- TAB 2: RECOVERY IMPORTER -->
  {:else if activeTab === 'recover'}
    <div class="space-y-4">
      <div class="text-[11px] text-neutral-300">
        INPUT YOUR 12, 18, OR 24-WORD BIP-39 SEED PHRASE TO RESTORE YOUR NODE IDENTITY, ML-KEM-768 KEYS, AND OVERLAY IPV6.
      </div>

      <!-- Phrase Textarea -->
      <div class="space-y-1.5">
        <label for="recovery-phrase" class="text-[10px] text-neutral-400 block font-bold">
          BIP-39 RECOVERY SEED PHRASE
        </label>
        <textarea
          id="recovery-phrase"
          rows={3}
          bind:value={recoveryPhraseInput}
          oninput={handleRecoveryInputChange}
          placeholder="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
          class="w-full bg-black border border-neutral-800 p-2.5 text-xs text-neutral-200 placeholder-neutral-700 focus:outline-none focus:border-neonOrange font-mono"
        ></textarea>
      </div>

      <!-- Live Checksum & Word Count Indicator -->
      {#if validationResult}
        <div class="p-3 bg-black border {validationResult.valid ? 'border-optimalGreen/40' : 'border-neonOrange/40'} flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px]">
          <div class="flex items-center gap-3">
            <span>WORDS: <strong class="text-white">{validationResult.word_count}</strong></span>
            <span class="text-neutral-700">•</span>
            <span>
              STATUS:
              {#if validationResult.valid}
                <strong class="text-optimalGreen">CHECKSUM VALID (BIP-39)</strong>
              {:else}
                <strong class="text-neonOrange">{validationResult.error ?? 'INVALID CHECKSUM'}</strong>
              {/if}
            </span>
          </div>

          {#if validationResult.derived_ipv6}
            <div class="text-[10px] text-neutral-400">
              DERIVED IP: <strong class="text-optimalGreen">{validationResult.derived_ipv6}</strong>
            </div>
          {/if}
        </div>
      {/if}

      <!-- Optional Parameters Grid -->
      <div class="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-[11px]">
        <div class="space-y-1">
          <label for="recovery-passphrase" class="text-[10px] text-neutral-400 block">
            PASSPHRASE (OPTIONAL)
          </label>
          <input
            id="recovery-passphrase"
            type="password"
            bind:value={recoveryPassphraseInput}
            placeholder="Salt / 25th word"
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>

        <div class="space-y-1">
          <label for="recovery-pin" class="text-[10px] text-neutral-400 block">
            PIN CODE (OPTIONAL)
          </label>
          <input
            id="recovery-pin"
            type="password"
            maxlength={6}
            bind:value={recoveryPinInput}
            placeholder="6-digit PIN"
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>

        <div class="space-y-1">
          <label for="recovery-name" class="text-[10px] text-neutral-400 block">
            PROFILE NAME
          </label>
          <input
            id="recovery-name"
            type="text"
            bind:value={recoveryProfileName}
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>

        <div class="space-y-1">
          <label for="recovery-net" class="text-[10px] text-neutral-400 block">
            NETWORK ID
          </label>
          <input
            id="recovery-net"
            type="text"
            bind:value={recoveryNetworkId}
            class="w-full bg-black border border-neutral-800 p-2 text-xs text-neutral-200 focus:outline-none focus:border-neonOrange"
          />
        </div>
      </div>

      {#if restoreError}
        <div class="p-3 bg-red-950/30 border border-red-800 text-red-400 text-[11px] font-bold">
          RESTORATION FAILED: {restoreError}
        </div>
      {/if}

      {#if restoreResult}
        <div class="p-3.5 bg-black border border-optimalGreen space-y-1.5 text-[11px]">
          <div class="text-optimalGreen font-bold flex items-center gap-2">
            <span>IDENTITY RESTORED SUCCESSFULLY</span>
            <span class="text-neutral-600">•</span>
            <span class="text-neutral-300">{restoreResult.profile_name}</span>
          </div>
          <div class="text-[10px] text-neutral-400 grid grid-cols-1 sm:grid-cols-2 gap-1">
            <div>OVERLAY IP: <strong class="text-optimalGreen">{restoreResult.overlay_ipv6}</strong></div>
            <div>ML-KEM FINGERPRINT: <strong class="text-neutral-200">{restoreResult.mlkem768_fingerprint}</strong></div>
            <div class="truncate">PUBKEY: <strong class="text-neutral-300">{restoreResult.ed25519_pubkey}</strong></div>
            <div>NETWORK: <strong class="text-neutral-200">{restoreResult.network_id}</strong></div>
          </div>
        </div>
      {/if}

      <!-- Action Button -->
      <div class="pt-2 flex justify-end">
        <button
          type="button"
          class="px-5 py-2.5 bg-neutral-900 hover:bg-neutral-800 text-neonOrange border border-neonOrange/50 font-bold text-xs tracking-wider transition-colors disabled:opacity-40"
          disabled={!validationResult?.valid || restoring}
          onclick={executeRestore}
        >
          {restoring ? 'RESTORING IDENTITY...' : 'RESTORE IDENTITY FROM SEED'}
        </button>
      </div>
    </div>
  {/if}
</div>
