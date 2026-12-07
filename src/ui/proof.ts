import { derivePassword } from '../derive/pipeline';
import { MAX_VERSION, nextSupportedVersion } from '../derive/version';
import type { VaultInputs } from '../types/vault';

export interface ProofController {
  element: HTMLElement;
  runProof: (inputs: VaultInputs) => Promise<void>;
  setBusy: (busy: boolean) => void;
  /** Retire the four rows — they compare derivations of inputs now edited. */
  reset: () => void;
}

function requireNode<T extends Element>(parent: ParentNode, selector: string): T {
  const node = parent.querySelector<T>(selector);
  if (!node) {
    throw new Error(`Missing proof node: ${selector}`);
  }
  return node;
}

export function createProof(): ProofController {
  const wrapper = document.createElement('section');
  wrapper.className = 'panel';

  wrapper.innerHTML = `
    <h2 class="panel-title">Compare It</h2>
    <p class="helper-text">
      The construction is deterministic: identical inputs reproduce the same password.
      The other rows are <strong>run observations</strong>: changing a version or context often
      changes the output, but a finite password space permits collisions. A few comparisons
      cannot prove that every distinct input has a distinct output.
    </p>
    <table class="proof-table">
      <caption class="sr-only">Comparison of deterministic reproduction and observed rotation and context outputs</caption>
      <thead>
        <tr>
          <th scope="col">Run</th>
          <th scope="col">Inputs</th>
          <th scope="col">Password</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <th scope="row">1</th>
          <td id="proof-label1">same inputs</td>
          <td><span class="proof-pw" id="proof-run1">—</span></td>
        </tr>
        <tr>
          <th scope="row">2</th>
          <td id="proof-label2">same inputs again</td>
          <td><span class="proof-pw" id="proof-run2">—</span></td>
        </tr>
        <tr>
          <th scope="row">3</th>
          <td id="proof-label3">version + 1</td>
          <td><span class="proof-pw" id="proof-run3">—</span></td>
        </tr>
        <tr>
          <th scope="row">4</th>
          <td id="proof-label4">different service</td>
          <td><span class="proof-pw" id="proof-run4">—</span></td>
        </tr>
      </tbody>
    </table>
    <button type="button" id="proof-reveal" class="small-button" aria-pressed="false" disabled>Show comparison passwords</button>
    <p id="proof-result" class="proof-result" aria-live="polite" role="status">Run the comparison to check deterministic reproduction and observe two changed-input outputs.</p>
  `;

  const run1 = requireNode<HTMLElement>(wrapper, '#proof-run1');
  const run2 = requireNode<HTMLElement>(wrapper, '#proof-run2');
  const run3 = requireNode<HTMLElement>(wrapper, '#proof-run3');
  const run4 = requireNode<HTMLElement>(wrapper, '#proof-run4');
  const label3 = requireNode<HTMLElement>(wrapper, '#proof-label3');
  const label4 = requireNode<HTMLElement>(wrapper, '#proof-label4');
  const result = requireNode<HTMLElement>(wrapper, '#proof-result');
  const reveal = requireNode<HTMLButtonElement>(wrapper, '#proof-reveal');
  const rows = [run1, run2, run3, run4];
  let passwords: Array<string | null> = [];

  function renderPasswords(): void {
    const visible = reveal.getAttribute('aria-pressed') === 'true';
    rows.forEach((row, index) => {
      const password = passwords[index];
      row.textContent = password === undefined ? '—'
        : password === null ? 'not run'
        : visible ? password : 'Hidden';
    });
  }

  reveal.addEventListener('click', () => {
    reveal.setAttribute('aria-pressed', String(reveal.getAttribute('aria-pressed') !== 'true'));
    renderPasswords();
  });

  // `running` is an internal reentrancy guard so a proof cannot overlap itself.
  // It is intentionally SEPARATE from the external setBusy() flag: main.ts marks
  // the whole derivation busy (to disable buttons) and *then* calls runProof, so
  // keying the guard off that external flag would make the proof always early-
  // return — leaving every row blank. Only concurrent runProof calls are blocked.
  let running = false;

  function setBusy(_next: boolean): void {
    // Retained for controller-API compatibility; button disabling lives in main.
  }

  async function runProof(inputs: VaultInputs): Promise<void> {
    if (running) {
      return;
    }
    running = true;
    try {

    const silent = (): void => {
      // Progress in proof is intentionally hidden to keep the panel concise.
    };

    reset();
    result.textContent = 'Checking determinism and observing changed-input outputs…';
    run1.textContent = '…';
    run2.textContent = '…';
    run3.textContent = '…';
    run4.textContent = '…';

    const first = await derivePassword(inputs, silent);
    const second = await derivePassword(inputs, silent);

    const rotatedVersion = nextSupportedVersion(inputs.version);
    let third: Awaited<ReturnType<typeof derivePassword>> | null = null;
    if (rotatedVersion === null) {
      label3.textContent = `rotation not run (maximum version ${MAX_VERSION})`;
    } else {
      const rotated: VaultInputs = { ...inputs, version: rotatedVersion };
      label3.textContent = `version ${rotated.version}`;
      third = await derivePassword(rotated, silent);
    }

    // Change only the context (service/username), keeping the passphrase, to
    // show that context separation holds. Pick a service guaranteed to differ.
    const altService = inputs.service === 'example.org' ? 'example.net' : 'example.org';
    const separated: VaultInputs = { ...inputs, service: altService };
    label4.textContent = `service "${altService}"`;
    const fourth = await derivePassword(separated, silent);

    passwords = [first.password, second.password, third?.password ?? null, fourth.password];
    reveal.disabled = false;
    renderPasswords();

    const deterministic = first.password === second.password;
    const rotates = third === null ? null : third.password !== first.password;
    const separates = fourth.password !== first.password;

    if (deterministic && rotates === true && separates) {
      result.textContent =
        '✅ Determinism holds (Run 1 = Run 2). This run observed different outputs for the changed version and service; those observations are not a no-collision proof.';
    } else if (deterministic && rotates === null && separates) {
      result.textContent =
        `✅ Determinism holds and this run observed a different service output. Rotation was not run because ${MAX_VERSION} is the maximum supported version; choose ${MAX_VERSION - 1} or lower to compare the next version.`;
    } else if (!deterministic) {
      result.textContent = '❌ Determinism broken: identical inputs produced different passwords.';
    } else if (rotates === false) {
      result.textContent =
        '⚠️ Output collision observed for the next version. Distinct inputs can share a finite output; choose another version and verify the site accepts the resulting credential.';
    } else {
      result.textContent =
        '⚠️ Output collision observed for the alternate service. Context is part of the deterministic input, but a finite password space cannot guarantee distinct outputs.';
    }
    } finally {
      running = false;
    }
  }

  function reset(): void {
    passwords = [];
    reveal.disabled = true;
    reveal.setAttribute('aria-pressed', 'false');
    renderPasswords();
    label3.textContent = 'version + 1';
    label4.textContent = 'different service';
    result.textContent = 'Run the comparison to check deterministic reproduction and observe two changed-input outputs.';
  }

  return {
    element: wrapper,
    runProof,
    setBusy,
    reset,
  };
}
