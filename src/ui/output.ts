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
  const copyStatus = requireNode<HTMLElement>(wrapper, '#copy-status');
  const entropyEffective = requireNode<HTMLElement>(wrapper, '#entropy-effective');
  const entropyCeiling = requireNode<HTMLElement>(wrapper, '#entropy-ceiling');
  const entropyPassphrase = requireNode<HTMLElement>(wrapper, '#entropy-passphrase');
  const entropyNote = requireNode<HTMLElement>(wrapper, '#entropy-note');
  const liveRegion = requireNode<HTMLElement>(wrapper, '#output-live');

  let clearClipboardTimer: number | null = null;
  let copyPending = false;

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
    copyPending = true;
    try {
      await clipboard.writeText(copied);
    } catch {
      copyStatus.textContent = 'The browser blocked copying. The password was not copied.';
      return;
    } finally {
      copyPending = false;
    }
    copyStatus.textContent = passwordInput.value === copied
      ? 'Password copied. This page will check the clipboard in 30 seconds.'
      : 'An earlier password was copied. This page will check the clipboard in 30 seconds.';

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
        const current = await clipboard.readText();
        if (current !== copied) {
          copyStatus.textContent =
            'Clipboard contents differ from the copied password. This page left them untouched.';
          return;
        }
        await clipboard.writeText('');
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

    const ceilingBits = estimateEntropyBits(charsetSize, length);
    const effectiveBits = Math.min(ceilingBits, PBKDF2_SEED_BITS);

    entropyEffective.textContent = `${effectiveBits.toFixed(1)} bits`;
    entropyCeiling.textContent = `${ceilingBits.toFixed(1)} bits (${length} chars × log₂ ${charsetSize})`;
    entropyPassphrase.textContent = passphraseEntropyBits === null
      ? 'not shown — outside printable ASCII'
      : `${passphraseEntropyBits.toFixed(1)} bits`;

    const explanation = passphraseEntropyBits === null
      ? 'This input is outside the printable-ASCII composition model.'
      : 'The composition score assumes independent, uniform draws from the character classes seen in the phrase.';
    entropyNote.textContent =
      `With public context fixed, a ${PBKDF2_SEED_BITS}-bit seed gives at most 2^${PBKDF2_SEED_BITS} distinct outputs. Requirements such as including every selected class can further reduce the format count. ${explanation} Actual entropy is not measured and depends on how the passphrase was chosen.`;
    liveRegion.textContent =
      `Password derived. Format and seed ceiling: about ${effectiveBits.toFixed(1)} bits of output support. Actual passphrase entropy is unknown.`;
  }

  function setStatus(message: string): void {
    copyStatus.textContent = message;
  }

  function clear(): void {
    passwordInput.value = '';
    liveRegion.textContent = '';
    entropyEffective.textContent = 'n/a';
    entropyCeiling.textContent = 'n/a';
    entropyPassphrase.textContent = 'n/a';
    entropyNote.textContent = '';
  }

  return {
    element: wrapper,
    setOutput,
    setStatus,
    clear,
  };
}
