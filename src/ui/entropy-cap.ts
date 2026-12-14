import {
  buildCharset,
  estimateEntropyBits,
  estimatePassphraseEntropyBits,
  hasPrintableAsciiCompositionModel,
  validOutputBits,
} from '../crypto/charset';
import type { CharsetConfig, VaultInputs } from '../types/vault';
import { isSupportedLength, MAX_LENGTH, MIN_LENGTH } from '../derive/length';
import { PBKDF2_SEED_BITS } from '../crypto/seed-size';

export interface EntropyCapController {
  element: HTMLElement;
  /** Recompute both bars from the current form inputs (call on every edit). */
  update: (inputs: Pick<VaultInputs, 'masterPassphrase' | 'length' | 'charset'>) => void;
  /** Freeze the preset with the other inputs during a derivation. */
  setBusy: (busy: boolean) => void;
  /** Register the click handler for the "Try a weak passphrase" preset button. */
  onWeakPreset: (handler: () => void) => void;
}

/** A fixed input for comparing the composition model with the format ceilings. */
export const WEAK_PRESET = {
  masterPassphrase: 'password123',
  length: 64,
  charset: { lowercase: true, uppercase: true, digits: true, symbols: true } as CharsetConfig,
};

// 64 characters from a printable ASCII alphabet fit on this shared scale.
const AXIS_MAX_BITS = MAX_LENGTH * Math.log2(95);

function requireNode<T extends Element>(parent: ParentNode, selector: string): T {
  const node = parent.querySelector<T>(selector);
  if (!node) {
    throw new Error(`Missing entropy-cap node: ${selector}`);
  }
  return node;
}

function pct(bits: number): number {
  return Math.max(0, Math.min(100, (bits / AXIS_MAX_BITS) * 100));
}

function charsetSize(config: CharsetConfig): number {
  try {
    return buildCharset(config).length;
  } catch {
    return 0;
  }
}

export function createEntropyCap(): EntropyCapController {
  const wrapper = document.createElement('section');
  wrapper.className = 'panel';

  wrapper.innerHTML = `
    <h2 class="panel-title">The entropy cap — the central lesson</h2>
    <p class="helper-text">
      With public context fixed, deterministic derivation preserves the limits of its inputs.
      The first bar counts all strings of the chosen length from the alphabet.
      The second includes the rule that every selected class must appear, then applies the seed limit.
      The fixed ${PBKDF2_SEED_BITS}-bit seed also limits how many outputs can be reached.
    </p>
    <p class="helper-text">
      The printable-ASCII composition score assumes independent, uniform draws from the
      character classes seen in the phrase. Actual entropy depends on how the phrase was chosen.
    </p>

    <div class="cap-chart" role="group" aria-label="Output support ceilings from the alphabet and seed width">
      <div class="cap-row">
        <span class="cap-name" id="cap-ceiling-name">Alphabet and length ceiling</span>
        <div class="cap-track">
          <div class="cap-bar cap-bar-ceiling" id="cap-ceiling-bar"></div>
          <div class="cap-line" id="cap-line" aria-hidden="true"></div>
        </div>
        <span class="cap-value" id="cap-ceiling-value">0 bits</span>
      </div>
      <div class="cap-row">
        <span class="cap-name" id="cap-effective-name">Format/seed reachable-support ceiling</span>
        <div class="cap-track">
          <div class="cap-bar cap-bar-effective" id="cap-effective-bar"></div>
          <div class="cap-line" id="cap-line-2" aria-hidden="true"></div>
        </div>
        <span class="cap-value" id="cap-effective-value">0 bits</span>
      </div>
      <p class="cap-caption" id="cap-caption">
        The dashed line marks the fixed seed ceiling.
      </p>
    </div>

    <div class="cap-actions">
      <button type="button" class="ghost-button" id="cap-weak-preset">
        Try a weak passphrase (password123)
      </button>
    </div>
    <p class="cap-verdict" id="cap-verdict" role="status" aria-live="polite"></p>
  `;

  const ceilingBar = requireNode<HTMLElement>(wrapper, '#cap-ceiling-bar');
  const effectiveBar = requireNode<HTMLElement>(wrapper, '#cap-effective-bar');
  const ceilingValue = requireNode<HTMLElement>(wrapper, '#cap-ceiling-value');
  const effectiveValue = requireNode<HTMLElement>(wrapper, '#cap-effective-value');
  const line1 = requireNode<HTMLElement>(wrapper, '#cap-line');
  const line2 = requireNode<HTMLElement>(wrapper, '#cap-line-2');
  const caption = requireNode<HTMLElement>(wrapper, '#cap-caption');
  const verdict = requireNode<HTMLElement>(wrapper, '#cap-verdict');
  const weakButton = requireNode<HTMLButtonElement>(wrapper, '#cap-weak-preset');

  let presetHandler: (() => void) | null = null;
  weakButton.addEventListener('click', () => presetHandler?.());

  function update(
    inputs: Pick<VaultInputs, 'masterPassphrase' | 'length' | 'charset'>,
  ): void {
    const size = charsetSize(inputs.charset);
    const validLength = isSupportedLength(inputs.length);
    const ceilingBits = validLength ? estimateEntropyBits(size, inputs.length) : 0;
    const formatBits = validLength ? validOutputBits(inputs.charset, inputs.length) : 0;
    const effectiveBits = Math.min(formatBits, PBKDF2_SEED_BITS);

    ceilingBar.style.width = `${pct(ceilingBits)}%`;
    effectiveBar.style.width = `${pct(effectiveBits)}%`;
    ceilingValue.textContent = validLength ? `${ceilingBits.toFixed(0)} bits` : 'Unavailable';
    effectiveValue.textContent = validLength ? `${effectiveBits.toFixed(0)} bits` : 'Unavailable';

    const linePct = `${pct(PBKDF2_SEED_BITS)}%`;
    line1.style.left = linePct;
    line2.style.left = linePct;
    effectiveBar.dataset.capped = String(PBKDF2_SEED_BITS < formatBits);

    const hasPassphrase = inputs.masterPassphrase.length > 0;
    const isWhitespaceOnly = hasPassphrase && !inputs.masterPassphrase.trim();
    if (!hasPassphrase) {
      caption.textContent = 'Type a master passphrase above to see the composition score.';
    } else if (isWhitespaceOnly) {
      caption.textContent = 'Composition score unavailable for a whitespace-only passphrase. The dashed line marks the fixed seed ceiling.';
    } else if (hasPrintableAsciiCompositionModel(inputs.masterPassphrase)) {
      const passphraseBits = estimatePassphraseEntropyBits(inputs.masterPassphrase);
      caption.textContent = `Printable-ASCII composition heuristic: ${passphraseBits.toFixed(0)} bits. The dashed line marks the fixed seed ceiling. Actual entropy is not measured.`;
    } else {
      caption.textContent = 'Passphrase estimate withheld: this input is outside the printable-ASCII composition heuristic. The dashed line marks the fixed seed ceiling.';
    }
    if (!validLength) {
      verdict.textContent = `Enter a whole-number length from ${MIN_LENGTH} to ${MAX_LENGTH}.`;
      return;
    }
    if (!hasPassphrase) {
      verdict.textContent = '';
      return;
    }
    if (isWhitespaceOnly) {
      verdict.textContent = 'Enter a passphrase with at least one non-whitespace character to derive a password.';
      return;
    }
    verdict.textContent = PBKDF2_SEED_BITS < formatBits
      ? `The ${PBKDF2_SEED_BITS}-bit seed restricts reachable output support even when the alphabet and length allow more strings.`
      : `The required classes and length limit the output support to about ${formatBits.toFixed(1)} bits at most.`;
  }

  function onWeakPreset(handler: () => void): void {
    presetHandler = handler;
  }

  return {
    element: wrapper,
    update,
    setBusy: (busy) => { weakButton.disabled = busy; },
    onWeakPreset,
  };
}
