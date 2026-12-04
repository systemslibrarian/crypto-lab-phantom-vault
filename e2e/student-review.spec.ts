import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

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
  const first = await page.locator('#proof-run1').innerText();
  expect(first).toHaveLength(20);
  await expect(page.locator('#proof-run2')).toHaveText(first);
  await expect(page.locator('#output-live')).toContainText('Password derived');
  await page.locator('#service').fill('changed.example');
  await expect(page.locator('#proof-run1')).toHaveText('—');
  await expect(page.locator('#password-value')).toHaveValue('');
  await expect(page.locator('#output-live')).toBeEmpty();
  const scan = await new AxeBuilder({ page }).include('#intro-panel')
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
