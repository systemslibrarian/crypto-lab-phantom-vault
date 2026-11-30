import { estimateEntropyBits } from '../crypto/charset';
import { PBKDF2_SEED_BITS } from '../crypto/seed-size';

export interface OutputController {
  element: HTMLElement;
  setOutput: (
    password: string,
    charsetSize: number,
    length: number,
    passphraseEntropyBits: number | null,
  ) => void;
  setStatus: (message: string) => void;
  clear: () => void;
}

function requireNode<T extends Element>(parent: ParentNode, selector: string): T {
  const node = parent.querySelector<T>(selector);
  if (!node) {
    throw new Error(`Missing output node: ${selector}`);
  }
  return node;
}

/**
 * The band an UPPER BOUND puts a passphrase in — and, crucially, whether that
 * bound can carry the band as a verdict.
 *
 * `effectiveBits` is min(format ceiling, composition ceiling, seed width); these
 * are ceilings. A ceiling can prove a passphrase is weak; it can never prove one
 * is strong. Printing "Strength: Fair" off it put this page in flat
 * contradiction with its own Break-it panel: measured over the shipped default
 * wordlist, 5 of its 8 entries scored better than Weak — "password123", the
 * phrase behind this page's own "Try a weak passphrase" button, scored 56.9 bits
 * and read "Fair" while the attack below recovers it at guess 5 of 8 (249 ms
 * headless), and "correct horse battery staple" read "Very Strong, about 129
 * bits" while falling at guess 4.
 *
 * So: below the 40-bit line the bound is sound evidence of weakness and the
 * label stands. Above it the label is prefixed as a ceiling, because that is all
 * the number supports.
 */
function strengthLabel(bits: number): { label: string; level: number; sound: boolean } {
  if (bits < 40) {
    // An upper bound under 40 bits PROVES the passphrase is weak. This is the
    // one direction the estimate can carry.
    return { label: 'Weak', level: 25, sound: true };
  }
  if (bits < 70) {
    return { label: 'Fair', level: 50, sound: false };
  }
  if (bits < 100) {
    return { label: 'Strong', level: 75, sound: false };
  }
  return { label: 'Very Strong', level: 100, sound: false };
}

export function createOutput(): OutputController {
  const wrapper = document.createElement('section');
  wrapper.className = 'panel';

  wrapper.innerHTML = `
    <h2 class="panel-title">Password</h2>
    <div class="password-box">
      <input id="password-value" type="password" readonly autocomplete="off" aria-label="Derived password" />
      <button type="button" id="reveal-password" class="small-button">Reveal</button>
      <button type="button" id="copy-password" class="small-button">Copy</button>
    </div>
    <p id="copy-status" class="helper-text" role="status" aria-live="polite"></p>
    <div class="entropy-wrap">
      <p id="strength-label">Strength: n/a</p>
      <div
        class="strength-track"
        role="progressbar"
        aria-valuemin="0"
        aria-valuemax="100"
        aria-valuenow="0"
        aria-label="Estimated password strength"
        id="strength-track"
      >
        <div id="strength-bar" class="strength-bar"></div>
      </div>
      <dl class="entropy-breakdown">
        <div class="entropy-row">
          <dt id="entropy-effective-name">Combined upper bound</dt>
          <dd id="entropy-effective">n/a</dd>
        </div>
        <div class="entropy-row">
          <dt>Format ceiling</dt>
          <dd id="entropy-ceiling">n/a</dd>
        </div>
        <div class="entropy-row">
          <dt id="entropy-passphrase-name">Passphrase ASCII composition heuristic</dt>
          <dd id="entropy-passphrase">n/a</dd>
        </div>
      </dl>
      <p id="entropy-note" class="helper-text"></p>
    </div>
    <p id="output-live" class="sr-only" aria-live="polite"></p>
  `;

  const passwordInput = requireNode<HTMLInputElement>(wrapper, '#password-value');
  const copyButton = requireNode<HTMLButtonElement>(wrapper, '#copy-password');
  const revealButton = requireNode<HTMLButtonElement>(wrapper, '#reveal-password');
  const copyStatus = requireNode<HTMLElement>(wrapper, '#copy-status');
  const entropyEffective = requireNode<HTMLElement>(wrapper, '#entropy-effective');
  const entropyEffectiveName = requireNode<HTMLElement>(wrapper, '#entropy-effective-name');
  const entropyCeiling = requireNode<HTMLElement>(wrapper, '#entropy-ceiling');
  const entropyPassphrase = requireNode<HTMLElement>(wrapper, '#entropy-passphrase');
  const entropyNote = requireNode<HTMLElement>(wrapper, '#entropy-note');
  const strengthLabelNode = requireNode<HTMLElement>(wrapper, '#strength-label');
  const strengthTrack = requireNode<HTMLElement>(wrapper, '#strength-track');
  const strengthBar = requireNode<HTMLElement>(wrapper, '#strength-bar');
  const liveRegion = requireNode<HTMLElement>(wrapper, '#output-live');

  let clearClipboardTimer: number | null = null;

  revealButton.addEventListener('click', () => {
    const hidden = passwordInput.type === 'password';
    passwordInput.type = hidden ? 'text' : 'password';
    revealButton.textContent = hidden ? 'Hide' : 'Reveal';
  });

  copyButton.addEventListener('click', async () => {
    if (!passwordInput.value) {
      return;
    }

    if (!navigator.clipboard) {
      passwordInput.type = 'text';
      passwordInput.select();
      copyStatus.textContent = 'Clipboard API unavailable. Select password and copy manually.';
      return;
    }

    const copied = passwordInput.value;
    await navigator.clipboard.writeText(copied);
    copyStatus.textContent =
      'Copied! Auto-clear will run in 30 s — only if the clipboard still holds this password.';

    if (clearClipboardTimer !== null) {
      window.clearTimeout(clearClipboardTimer);
    }

    clearClipboardTimer = window.setTimeout(async () => {
      clearClipboardTimer = null;
      // Clear only what this page put there. The old timer overwrote the
      // clipboard unconditionally, destroying whatever the user had copied in
      // the 30 seconds since — and a clear outside a user gesture can be
      // refused anyway. Verify first; if the platform will not let us verify,
      // warn instead of blindly overwriting newer content.
      try {
        const current = await navigator.clipboard.readText();
        if (current !== copied) {
          copyStatus.textContent =
            'Clipboard has newer content — left untouched. The password is no longer on it.';
          return;
        }
        await navigator.clipboard.writeText('');
        copyStatus.textContent = 'Clipboard cleared.';
      } catch {
        copyStatus.textContent =
          'Could not verify the clipboard still holds the password — it was not overwritten. Clear it manually if needed.';
      }
    }, 30_000);
  });

  function setOutput(
    password: string,
    charsetSize: number,
    length: number,
    passphraseEntropyBits: number | null,
  ): void {
    passwordInput.value = password;
    passwordInput.type = 'password';
    revealButton.textContent = 'Reveal';

    // The output format can only ever hold this many bits...
    const ceilingBits = estimateEntropyBits(charsetSize, length);
    // ...but a deterministic deriver can never produce MORE entropy than the
    // secret it started from. The weakest link wins.
    const effectiveBits = passphraseEntropyBits === null
      ? Math.min(ceilingBits, PBKDF2_SEED_BITS)
      : Math.min(ceilingBits, passphraseEntropyBits, PBKDF2_SEED_BITS);
    const capped = passphraseEntropyBits !== null
      && passphraseEntropyBits < Math.min(ceilingBits, PBKDF2_SEED_BITS);
    const seedLimited = passphraseEntropyBits !== null
      && PBKDF2_SEED_BITS < Math.min(ceilingBits, passphraseEntropyBits);

    entropyEffectiveName.textContent = passphraseEntropyBits === null
      ? 'Format/seed reachable-support ceiling'
      : 'Combined upper bound (ASCII heuristic + seed)';

    entropyEffective.textContent = `${effectiveBits.toFixed(1)} bits`;
    entropyCeiling.textContent = `${ceilingBits.toFixed(1)} bits (${length} chars × log₂ ${charsetSize})`;
    entropyPassphrase.textContent = passphraseEntropyBits === null
      ? 'not shown — outside printable ASCII'
      : `${passphraseEntropyBits.toFixed(1)} bits`;
    if (passphraseEntropyBits === null) {
      entropyNote.textContent =
        `The passphrase is outside the printable-ASCII composition heuristic, so no passphrase entropy figure or strength band is shown. The ${ceilingBits.toFixed(1)}-bit format ceiling and ${PBKDF2_SEED_BITS}-bit seed ceiling only limit reachable output support; actual entropy and output probabilities remain unknown.`;
      strengthLabelNode.textContent = 'Strength: not estimated';
      strengthBar.style.width = '0%';
      strengthTrack.setAttribute('aria-valuenow', '0');
      strengthTrack.setAttribute(
        'aria-valuetext',
        'Strength not estimated; passphrase is outside the printable ASCII composition heuristic',
      );
      liveRegion.textContent =
        `Password derived. Strength not estimated for non-ASCII input. Format/seed reachable-support ceiling: ${effectiveBits.toFixed(0)} bits; actual passphrase entropy is unknown.`;
      return;
    }
    const strength = strengthLabel(effectiveBits);
    const bothCeilings =
      ` All numbers are upper bounds: the fixed-context pipeline is limited by its ${PBKDF2_SEED_BITS}-bit PBKDF2 seed. The actual entropy is not measured; the passphrase figure is length × log₂(apparent character pool), assuming uniform selection from that pool. A phrase in an attacker's dictionary remains guessable no matter what it scores here — try the Break-it panel below.`;
    entropyNote.textContent =
      (seedLimited
        ? `The ${PBKDF2_SEED_BITS}-bit PBKDF2 seed is the lower ceiling here. A longer format does not create additional secret seed states or prove a uniform output distribution.`
        : capped
        ? 'Your master passphrase — not the charset — is the limit here. Deterministic derivation cannot add entropy a weak passphrase never had.'
        : 'The output format is the lower ceiling here. That is not a verdict on the passphrase: raising length or enabling more character classes moves this bar, and moves nothing about how guessable the phrase is.') +
      bothCeilings;

    // A ceiling can prove weakness; it cannot certify strength. Only the "Weak"
    // band is stated as a verdict — everything above it is stated as a limit.
    const rendered = strength.sound ? strength.label : `at most ${strength.label}`;
    strengthLabelNode.textContent = `Strength: ${rendered}`;
    strengthBar.style.width = `${strength.level}%`;
    strengthTrack.setAttribute('aria-valuenow', String(strength.level));
    strengthTrack.setAttribute(
      'aria-valuetext',
      strength.sound
        ? `${strength.label}, about ${effectiveBits.toFixed(0)} bits`
        : `at most ${strength.label}, no more than ${effectiveBits.toFixed(0)} bits`,
    );
    liveRegion.textContent = strength.sound
      ? `Password derived. ${strength.label}: entropy upper bound no more than ${effectiveBits.toFixed(0)} bits. Actual entropy is not measured.`
      : `Password derived. Upper bound only: at most ${strength.label}, no more than ${effectiveBits.toFixed(0)} bits. The real figure depends on how the passphrase was chosen and can be far lower.`;
  }

  function setStatus(message: string): void {
    copyStatus.textContent = message;
  }

  function clear(): void {
    passwordInput.value = '';
    liveRegion.textContent = '';
    entropyEffectiveName.textContent = 'Combined upper bound';
    entropyEffective.textContent = 'n/a';
    entropyCeiling.textContent = 'n/a';
    entropyPassphrase.textContent = 'n/a';
    entropyNote.textContent = '';
    strengthLabelNode.textContent = 'Strength: n/a';
    strengthBar.style.width = '0%';
    strengthTrack.setAttribute('aria-valuenow', '0');
    strengthTrack.removeAttribute('aria-valuetext');
  }

  return {
    element: wrapper,
    setOutput,
    setStatus,
    clear,
  };
}
