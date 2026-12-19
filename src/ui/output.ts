import { buildCharset, estimateEntropyBits, validOutputBits } from '../crypto/charset';
import { PBKDF2_SEED_BITS } from '../crypto/seed-size';
import type { CharsetConfig } from '../types/vault';

export interface OutputController {
  element: HTMLElement;
  setOutput: (
    password: string,
    charset: CharsetConfig,
    length: number,
    passphraseEntropyBits: number | null,
  ) => void;
  setDerivationStatus: (message: string) => void;
  clear: () => void;
}

function requireNode<T extends Element>(parent: ParentNode, selector: string): T {
  const node = parent.querySelector<T>(selector);
  if (!node) {
    throw new Error(`Missing output node: ${selector}`);
  }
  return node;
}

export function createOutput(): OutputController {
  const wrapper = document.createElement('section');
  wrapper.className = 'panel';

  wrapper.innerHTML = `
    <h2 class="panel-title">Password</h2>
    <div class="password-box">
      <input id="password-value" type="password" readonly autocomplete="off" aria-label="Derived password" />
      <button type="button" id="reveal-password" class="small-button" disabled>Reveal</button>
      <button type="button" id="copy-password" class="small-button" disabled>Copy</button>
    </div>
    <p id="derivation-output-status" class="helper-text" role="status"></p>
    <p id="copy-status" class="helper-text" role="status"></p>
    <div class="entropy-wrap">
      <dl class="entropy-breakdown">
        <div class="entropy-row">
          <dt id="entropy-effective-name">Format/seed reachable-support ceiling</dt>
          <dd id="entropy-effective">n/a</dd>
        </div>
        <div class="entropy-row">
          <dt>Alphabet and length ceiling</dt>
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
  const derivationStatus = requireNode<HTMLElement>(wrapper, '#derivation-output-status');
  const copyStatus = requireNode<HTMLElement>(wrapper, '#copy-status');
  const entropyEffective = requireNode<HTMLElement>(wrapper, '#entropy-effective');
  const entropyCeiling = requireNode<HTMLElement>(wrapper, '#entropy-ceiling');
  const entropyPassphrase = requireNode<HTMLElement>(wrapper, '#entropy-passphrase');
  const entropyNote = requireNode<HTMLElement>(wrapper, '#entropy-note');
  const liveRegion = requireNode<HTMLElement>(wrapper, '#output-live');

  let copyPending = false;
  let outputRevision = 0;

  revealButton.addEventListener('click', () => {
    const hidden = passwordInput.type === 'password';
    passwordInput.type = hidden ? 'text' : 'password';
    revealButton.textContent = hidden ? 'Hide' : 'Reveal';
  });

  copyButton.addEventListener('click', async () => {
    if (!passwordInput.value || copyPending) return;

    const clipboard = navigator.clipboard;
    if (!clipboard) {
      copyStatus.textContent = 'Clipboard unavailable. Use Reveal if you want to copy manually.';
      return;
    }

    const copied = passwordInput.value;
    const copiedRevision = outputRevision;
    copyPending = true;
    copyButton.setAttribute('aria-disabled', 'true');
    copyStatus.textContent = 'Copying the classroom password…';
    try {
      await clipboard.writeText(copied);
    } catch {
      copyStatus.textContent = outputRevision === copiedRevision
        ? 'The browser blocked copying. The password was not copied.'
        : 'The earlier password was not copied. The browser blocked that request.';
      return;
    } finally {
      copyPending = false;
      copyButton.removeAttribute('aria-disabled');
    }
    copyStatus.textContent = outputRevision === copiedRevision
      ? 'Password copied. Replace or clear the clipboard when finished.'
      : 'An earlier password was copied. Replace or clear the clipboard when finished.';
  });

  function setOutput(
    password: string,
    charset: CharsetConfig,
    length: number,
    passphraseEntropyBits: number | null,
  ): void {
    outputRevision++;
    passwordInput.value = password;
    passwordInput.type = 'password';
    revealButton.textContent = 'Reveal';
    revealButton.disabled = false;
    copyButton.disabled = false;

    const charsetSize = buildCharset(charset).length;
    const ceilingBits = estimateEntropyBits(charsetSize, length);
    const effectiveBits = Math.min(validOutputBits(charset, length), PBKDF2_SEED_BITS);

    entropyEffective.textContent = `${effectiveBits.toFixed(1)} bits`;
    entropyCeiling.textContent = `${ceilingBits.toFixed(1)} bits (${length} chars × log₂ ${charsetSize})`;
    entropyPassphrase.textContent = passphraseEntropyBits === null
      ? 'not shown — outside printable ASCII'
      : `${passphraseEntropyBits.toFixed(1)} bits`;

    const explanation = passphraseEntropyBits === null
      ? 'This input is outside the printable-ASCII composition model.'
      : 'The composition score assumes independent, uniform draws from the character classes seen in the phrase.';
    entropyNote.textContent =
      `With public context fixed, a ${PBKDF2_SEED_BITS}-bit seed gives at most 2^${PBKDF2_SEED_BITS} distinct outputs. The format/seed ceiling also accounts for the requirement that every selected class appear. ${explanation} Actual entropy is not measured and depends on how the passphrase was chosen.`;
    liveRegion.textContent =
      `Password derived. Format and seed ceiling: about ${effectiveBits.toFixed(1)} bits of output support. Actual passphrase entropy is unknown.`;
  }

  function setDerivationStatus(message: string): void {
    derivationStatus.textContent = message;
  }

  function clear(): void {
    outputRevision++;
    if (!copyPending) copyStatus.textContent = '';
    passwordInput.value = '';
    passwordInput.type = 'password';
    revealButton.textContent = 'Reveal';
    revealButton.disabled = true;
    copyButton.disabled = true;
    liveRegion.textContent = '';
    entropyEffective.textContent = 'n/a';
    entropyCeiling.textContent = 'n/a';
    entropyPassphrase.textContent = 'n/a';
    entropyNote.textContent = '';
  }

  return {
    element: wrapper,
    setOutput,
    setDerivationStatus,
    clear,
  };
}
