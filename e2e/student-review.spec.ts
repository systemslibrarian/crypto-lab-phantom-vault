import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the capacity chart withholds a score for a rejected whitespace-only passphrase', async ({ page }) => {
  await page.goto('./');
  const field = page.locator('#master-passphrase');
  await field.fill('            ');
  await expect(page.locator('#cap-caption')).toContainText('Composition score unavailable');
  await expect(page.locator('#cap-verdict')).toContainText('at least one non-whitespace character');
  await expect(page.locator('#cap-effective-value')).toHaveText(/\d+ bits/);
  await page.locator('#derive-button').press('Enter');
  await expect(page.locator('#form-error')).toContainText('whitespace-only');
  await expect(page.locator('#password-value')).toHaveValue('');
  await field.fill('    A    ');
  await expect(page.locator('#cap-caption')).toContainText('Printable-ASCII composition heuristic');
  await expect(page.locator('#cap-verdict')).toContainText('limit the output support');
});

test('the format ceiling counts required character classes before applying the seed limit', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 850 });
  await page.goto('./');
  await page.locator('#master-passphrase').fill('Example classroom phrase 7');
  await page.locator('#length').fill('8');
  await page.locator('#service').fill('example.test');
  await page.locator('#username').fill('student');

  // Count each class-mask state independently of the production inclusion-exclusion sum.
  const sizes = [26n, 26n, 10n, 27n];
  let counts = [1n, ...Array<bigint>(15).fill(0n)];
  for (let position = 0; position < 8; position++) {
    const next = Array<bigint>(16).fill(0n);
    for (let mask = 0; mask < counts.length; mask++) {
      sizes.forEach((size, group) => { next[mask | (1 << group)] += counts[mask] * size; });
    }
    counts = next;
  }
  const exactBits = Math.log2(Number(counts[15]));
  const alphabetBits = Math.log2(89 ** 8);
  await expect(page.locator('#cap-ceiling-value')).toHaveText(`${alphabetBits.toFixed(0)} bits`);
  await expect(page.locator('#cap-effective-value')).toHaveText(`${exactBits.toFixed(0)} bits`);
  await page.locator('#derive-button').press('Enter');
  await expect(page.locator('#entropy-effective')).toHaveText(`${exactBits.toFixed(1)} bits`);
  await expect(page.locator('#entropy-ceiling')).toContainText(`${alphabetBits.toFixed(1)} bits`);
  const result = await new AxeBuilder({ page }).include('.cap-chart').include('.entropy-wrap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('the passphrase label stays separate from the visibility button', async ({ page }) => {
  await page.goto('./');
  const passphrase = page.locator('#master-passphrase');
  await expect(passphrase).toHaveAccessibleName('Master Passphrase');
  await page.getByRole('button', { name: /^Show: toggle passphrase/ }).press('Enter');
  await expect(passphrase).toHaveAttribute('type', 'text');
  await expect(passphrase).toHaveAccessibleName('Master Passphrase');
  await page.getByRole('button', { name: /^Hide: toggle passphrase/ }).press('Enter');
  await expect(passphrase).toHaveAttribute('type', 'password');
  const scan = await new AxeBuilder({ page }).include('.field-grid')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('retry with the cleared passphrase retires the previous result and comparison', async ({ page }) => {
  await page.goto('./');
  await page.locator('#master-passphrase').fill('fictional library example');
  await page.locator('#service').fill('library.example');
  await page.locator('#username').fill('reader');
  await page.locator('#proof-button').click();
  await expect(page.locator('#proof-result')).toContainText('Determinism holds');
  await expect(page.locator('#master-passphrase')).toHaveValue('');
  await expect(page.locator('#password-value')).not.toHaveValue('');

  await page.locator('#derive-button').click();
  await expect(page.locator('#form-error')).toContainText('Master passphrase cannot be empty');
  await expect(page.locator('#password-value')).toHaveValue('');
  await expect(page.locator('#proof-run1')).toHaveText('—');
  await expect(page.locator('#proof-result')).not.toContainText('Determinism holds');
  await expect(page.locator('#output-live')).toBeEmpty();
});

test('classroom boundaries and current evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.locator('#intro-panel')).toContainText('Use fictional credentials in this lab');
  await expect(page.locator('.crack-scale')).toContainText('measures this tab and configuration only');
  await page.locator('#master-passphrase').fill('Classroom-é📚');
  await page.locator('#service').fill('example.com');
  await page.locator('#username').fill('reader');
  await expect(page.locator('#cap-caption')).toContainText('outside the printable-ASCII composition heuristic');
  await page.locator('#version').fill('1000');
  await page.locator('#derive-button').click();
  await expect(page.locator('#form-error')).toContainText('1 through 999');
  await page.locator('#version').fill('999');
  await page.locator('#proof-button').click();
  await expect(page.locator('#proof-result')).toContainText('maximum supported version');
  await expect(page.locator('#proof-run3')).toHaveText('not run');
  const compareReveal = page.getByRole('button', { name: 'Show comparison passwords' });
  await expect(page.locator('#proof-run1')).toHaveText('Hidden');
  await expect(compareReveal).toHaveAttribute('aria-pressed', 'false');
  await compareReveal.press('Enter');
  await expect(compareReveal).toHaveAttribute('aria-pressed', 'true');
  const first = await page.locator('#proof-run1').innerText();
  expect(first).toBe('AI&NP?pO-WQ{jGa!DZ94');
  await expect(page.locator('#proof-run2')).toHaveText(first);
  await compareReveal.press('Enter');
  await expect(page.locator('#proof-run1')).toHaveText('Hidden');
  await page.locator('#reveal-password').press('Enter');
  await expect(page.locator('#password-value')).toHaveAttribute('type', 'text');
  await expect(page.locator('#output-live')).toContainText('Password derived');
  await page.locator('#service').fill('changed.example');
  await expect(page.locator('#proof-run1')).toHaveText('—');
  await expect(compareReveal).toBeDisabled();
  await expect(page.locator('#copy-password')).toBeDisabled();
  await expect(page.locator('#reveal-password')).toBeDisabled();
  await expect(page.locator('#password-value')).toHaveAttribute('type', 'password');
  await expect(page.locator('#password-value')).toHaveValue('');
  await expect(page.locator('#output-live')).toBeEmpty();
  const scan = await new AxeBuilder({ page }).include('#intro-panel').include('#mount-proof').include('#mount-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('weak-passphrase preset waits for the derivation and retires older evidence', async ({ page }) => {
  let unblock = () => {};
  const hold = new Promise<void>(resolve => { unblock = resolve; });
  await page.route('**/assets/pbkdf2.worker-*.js', async route => {
    await hold;
    await route.continue();
  });
  await page.goto('./');
  await expect(page.locator('#step-list')).toContainText('600,000 HMAC-SHA-256 iterations');
  await page.locator('#master-passphrase').fill('fictional classroom example');
  await page.locator('#service').fill('library.example');
  await page.locator('#username').fill('reader');
  await page.locator('#derive-button').click();
  const preset = page.locator('#cap-weak-preset');
  try {
    await expect(page.locator('#pipeline-status')).toHaveAttribute('data-state', 'running');
    await expect(preset).toBeDisabled();
    await expect(page.locator('#length')).toHaveValue('20');
  } finally {
    unblock();
  }

  await expect(preset).toBeEnabled();
  expect(await page.locator('#password-value').inputValue()).toHaveLength(20);
  await preset.click();
  await expect(page.locator('#length')).toHaveValue('64');
  await expect(page.locator('#password-value')).toHaveValue('');
  await expect(page.locator('#pipeline-status')).toHaveAttribute('data-state', 'ready');

  const scan = await new AxeBuilder({ page }).include('#mount-entropy-cap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the capacity chart only describes lengths the derivation accepts', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const length = page.locator('#length');
  const ceiling = page.locator('#cap-ceiling-value');
  const support = page.locator('#cap-effective-value');

  await expect(ceiling).toHaveText('130 bits');
  for (const value of ['20.5', '65', '']) {
    await length.fill(value);
    await expect.soft(ceiling).toHaveText('Unavailable', { timeout: 700 });
    await expect.soft(support).toHaveText('Unavailable', { timeout: 700 });
    await expect.soft(page.locator('#cap-verdict')).toContainText('Enter a whole-number length from 8 to 64.', { timeout: 700 });
  }

  const choices = page.getByRole('group', { name: 'Character Set' });
  await expect(choices).toHaveAccessibleDescription(/Each selected class must appear/);
  await expect(choices).toHaveAccessibleDescription(/before clearing the last one/);
  await length.fill('20');
  for (const id of ['lower', 'upper', 'symbols']) {
    await page.locator(`#charset-${id}`).uncheck();
  }
  const digits = page.locator('#charset-digits');
  await expect(digits).toBeChecked();
  await expect(digits).toBeDisabled();
  await expect(ceiling).toHaveText('66 bits');
  await page.locator('#charset-lower').check();
  await expect(digits).toBeEnabled();
  for (const id of ['upper', 'symbols']) {
    await page.locator(`#charset-${id}`).check();
  }

  const scan = await new AxeBuilder({ page }).include('#mount-entropy-cap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await length.fill('64');
  await expect(ceiling).toHaveText('414 bits');
  await expect(support).toHaveText('256 bits');
});

test('digit-only output distinguishes exact byte counts from the generated sample', async ({ page }) => {
  await page.goto('./');
  await page.locator('#master-passphrase').fill('fictional classroom digits');
  await page.locator('#service').fill('library.example');
  await page.locator('#username').fill('reader');
  await page.locator('#charset-lower').uncheck();
  await page.locator('#charset-upper').uncheck();
  await page.locator('#charset-symbols').uncheck();
  await page.locator('#derive-button').click();
  await expect(page.locator('#password-value')).toHaveValue(/^\d{20}$/);
  await expect(page.locator('.dist-cap-flat')).toContainText('equal mapping counts');
  await expect(page.locator('.dist-note').last()).toContainText('25 of 250');
  await expect(page.locator('.dist-summary')).toContainText('6 low positions');
  await expect(page.locator('.dist-summary')).toContainText('Run observation (not a statistical proof)');
  const state = page.locator('#mount-state');
  await state.getByText('HMAC-DRBG State Machine', { exact: true }).click();
  await state.getByText('Why are bytes rejected?', { exact: true }).click();
  await expect(state).toContainText('With uniformly distributed input bytes', { timeout: 3000 });
  await expect(state).toContainText('equal numbers of accepted byte values');
  await expect(state.locator('.ratchet-caption')).toContainText('same sequence of request lengths');
  await expect(state.locator('.state-summary')).toContainText('Unused generated bytes can still fall in the rejected range.');
  const report = await new AxeBuilder({ page }).include('#mount-state')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});

test('the symbols control names the complete output alphabet', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const alphabet = '!@#$%^&*()_+-=[]{}|;:,./<>?';
  const symbols = page.getByRole('checkbox', { name: 'Symbols', exact: true });
  await expect(symbols).toHaveAccessibleDescription(`27 allowed symbols: ${alphabet}`);
  await expect(page.locator('#symbol-alphabet code')).toHaveText(alphabet);
  for (const name of ['Lowercase letters', 'Uppercase letters', 'Digits']) {
    await page.getByRole('checkbox', { name, exact: true }).uncheck();
  }
  await page.getByLabel('Master Passphrase', { exact: true }).fill('Fictional symbols classroom example');
  await page.getByLabel('Service', { exact: true }).fill('library.example');
  await page.getByLabel('Username', { exact: true }).fill('reader');
  await page.locator('#version').fill('999');
  await page.getByRole('button', { name: 'Run Comparison', exact: true }).click();
  // Calculated separately with Python hashlib and hmac for this classroom input.
  await expect(page.getByLabel('Derived password', { exact: true })).toHaveValue('|[}[+,<%]+}-/}/+|?,=');
  await expect(page.locator('#proof-label3')).toContainText('rotation not run (maximum version 999)');
  await expect(page.locator('.dist-note').last()).toContainText('9 of 243');
  await expect(page.locator('.dist-summary')).toContainText('13 low positions');
  const report = await new AxeBuilder({ page }).include('.charset-fieldset').include('#symbol-alphabet')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});

test('copy refusal keeps the password masked and a late copy identifies earlier output', async ({ page }) => {
  await page.addInitScript(() => {
    const blocked = () => Promise.reject(new DOMException('Denied', 'NotAllowedError'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: blocked, readText: blocked },
      configurable: true
    });
  });
  await page.goto('./');
  await page.locator('#master-passphrase').fill('fictional library example');
  const service = page.locator('#service');
  await service.fill('library.example');
  await page.locator('#username').fill('reader');
  await page.locator('#derive-button').click();
  const password = page.locator('#password-value');
  await expect(password).not.toHaveValue('');
  const copy = page.locator('#copy-password');
  const status = page.locator('#copy-status');
  await copy.press('Enter');
  await expect(status).toContainText('The password was not copied.');
  await expect(password).toHaveAttribute('type', 'password');
  await expect(copy).toBeFocused();
  await expect(copy).toHaveText('Copy');

  await page.evaluate(() => {
    navigator.clipboard.writeText = () => new Promise<void>(resolve => {
      document.addEventListener('finish-classroom-copy', () => resolve(), { once: true });
    });
  });
  await copy.press('Enter');
  await service.fill('other.example');
  await expect(password).toHaveValue('');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-classroom-copy')));
  await expect(status).toContainText('An earlier password was copied.');
});

test('late clipboard refusal leaves the current derivation guidance intact', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: () => new Promise<void>((_resolve, reject) => {
          document.addEventListener('reject-classroom-copy', () => {
            reject(new DOMException('Clipboard denied', 'NotAllowedError'));
          }, { once: true });
        }),
      },
    });
  });
  await page.goto('./');
  await page.locator('#master-passphrase').fill('fictional library clipboard');
  const service = page.locator('#service');
  await service.fill('library.example');
  await page.locator('#username').fill('classroom');
  await page.locator('#derive-button').click();
  const password = page.locator('#password-value');
  await expect(password).not.toHaveValue('');
  const copy = page.locator('#copy-password');
  const status = page.locator('#copy-status');
  const derivation = page.locator('#derivation-output-status');
  await copy.press('Enter');
  await expect(copy).toBeFocused();
  await expect(copy).toHaveAttribute('aria-disabled', 'true');
  await expect(status).toHaveText('Copying the classroom password…');
  await service.fill('other.example');
  await expect(password).toHaveValue('');
  await page.evaluate(() => document.dispatchEvent(new Event('reject-classroom-copy')));
  await expect(status).toContainText('The earlier password was not copied.');
  await expect(derivation).toHaveText('Inputs changed — derive again.');
  await expect(password).toHaveAttribute('type', 'password');
  await expect(copy).not.toHaveAttribute('aria-disabled', 'true');
  const scan = await new AxeBuilder({ page }).include('#mount-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('copy leaves later clipboard contents alone', async ({ page }) => {
  await page.clock.install();
  await page.addInitScript(() => {
    let contents = '';
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        async writeText(value: string) { contents = value; },
        async readText() {
          const snapshot = contents;
          // Another app copies a classroom note while the read is in flight.
          contents = 'Library bookmark';
          return snapshot;
        },
      },
    });
    document.addEventListener('copy-library-bookmark', () => { contents = 'Library bookmark'; });
    document.addEventListener('show-library-clipboard', () => {
      document.body.dataset.classroomClipboard = contents;
    });
  });
  await page.goto('./');
  await page.locator('#master-passphrase').fill('fictional clipboard example');
  await page.locator('#derive-button').click();
  await expect(page.locator('#password-value')).not.toHaveValue('');
  await page.locator('#copy-password').press('Enter');
  await expect(page.locator('#copy-status')).toContainText('Password copied.');
  await page.clock.fastForward(31_000);
  await page.evaluate(() => document.dispatchEvent(new Event('show-library-clipboard')));
  await expect(page.locator('body')).not.toHaveAttribute('data-classroom-clipboard', '', { timeout: 2000 });
  await expect(page.locator('#copy-status')).toContainText('Replace or clear the clipboard when finished.');
  await page.evaluate(() => document.dispatchEvent(new Event('copy-library-bookmark')));
  await page.clock.fastForward(31_000);
  await page.evaluate(() => document.dispatchEvent(new Event('show-library-clipboard')));
  await expect(page.locator('body')).toHaveAttribute('data-classroom-clipboard', 'Library bookmark');
});

test('the input form explains byte-sensitive passphrases and trimmed context', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const passphrase = page.locator('#master-passphrase');
  await expect(passphrase).toHaveAccessibleDescription(/including spaces, without Unicode normalization/);
  await expect(passphrase).toHaveAccessibleDescription(/at least one non-whitespace character/);
  await passphrase.fill('   ');
  await page.locator('#derive-button').click();
  await expect(page.locator('#form-error')).toHaveText('Master passphrase cannot be empty or whitespace-only.');
  await expect(page.locator('#password-value')).toHaveValue('');

  await expect(page.locator('#service')).toHaveAccessibleDescription(/surrounding whitespace trimmed/);
  await expect(page.locator('#username')).toHaveAccessibleDescription(/letter case still matters/);
  const flow = page.getByRole('group', { name: 'Derivation pipeline' });
  await expect(flow).toContainText('Master passphrase + service + username + version');
  await expect(flow).toContainText('Rejection sampling + format rules');
  await expect(page.locator('#step-list')).toContainText('a public salt derived from service, username and version');

  await page.locator('#charset-lower').uncheck();
  await page.locator('#charset-upper').uncheck();
  await page.locator('#charset-symbols').uncheck();
  await page.locator('#username').fill(' reader ');
  for (const [entered, service, expected] of [
    ['classroom café', ' library.example ', '09773294452422474602'],
    ['classroom café', 'library.example', '09773294452422474602'],
    ['classroom cafe\u0301', 'library.example', '17299550487956217114'],
    ['classroom café ', 'library.example', '03643651658910338915'],
  ]) {
    await passphrase.fill(entered);
    await page.locator('#service').fill(service);
    await expect(page.locator('#password-value')).toHaveValue('');
    await page.locator('#derive-button').click();
    await expect(page.locator('#password-value')).toHaveValue(expected);
  }
  await page.locator('#username').fill('Reader');
  await passphrase.fill('classroom café');
  await page.locator('#derive-button').click();
  await expect(page.locator('#password-value')).toHaveValue('60892872121017395498');
  const scan = await new AxeBuilder({ page }).include('.panel-form')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('derivation preserves both input warnings when the worker falls back', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, 'Worker', {
      configurable: true,
      value: class {
        constructor() { throw new Error('Classroom worker unavailable'); }
      },
    });
  });
  await page.goto('./');
  await page.locator('#master-passphrase').fill('fictional lesson example');
  await page.locator('#charset-lower').uncheck();
  await page.locator('#charset-upper').uncheck();
  await page.locator('#charset-symbols').uncheck();
  await page.locator('#derive-button').click();
  await expect(page.locator('#password-value')).toHaveValue(/^\d{20}$/);
  const warning = page.locator('#form-warning');
  await expect(warning).toContainText('Only one character class selected');
  await expect(warning).toContainText('Service or username is blank');
  await expect(warning).toContainText('derivation ran on the main thread');
  const scan = await new AxeBuilder({ page }).include('#form-warning')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.locator('#service').fill('library.example');
  await expect(warning).toBeHidden();
  await expect(page.locator('#password-value')).toHaveValue('');
});

test('the derivation keeps keyboard focus and ignores repeat activation while working', async ({ page }) => {
  await page.goto('./');
  const button = page.locator('#derive-button');
  const passphrase = page.locator('#master-passphrase');
  await passphrase.fill('fictional classroom example');

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      const count = Number(document.body.dataset.derivationDigests ?? 0) + 1;
      document.body.dataset.derivationDigests = String(count);
      if (count === 1) {
        await new Promise<void>(resolve => {
          document.addEventListener('complete-classroom-digest', () => resolve(), { once: true });
        });
      }
      return digest(...args);
    };
  });
  await button.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-derivation-digests', '1');
  await expect(button).toBeFocused({ timeout: 1200 });
  await expect(button).toHaveAccessibleName('Derive Password');
  await expect(button).toHaveAttribute('aria-busy', 'true');
  await expect(passphrase).toBeDisabled();
  await page.keyboard.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-derivation-digests', '1');
  await expect(page.locator('#password-value')).toHaveValue('');
  await page.evaluate(() => document.dispatchEvent(new Event('complete-classroom-digest')));
  await expect(page.locator('#password-value')).toHaveValue(/^.{20}$/);
  await expect(button).toBeFocused();
  await expect(button).toHaveAttribute('aria-busy', 'false');
  await expect(passphrase).toHaveValue('');
});
