import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('a failed comparison retires its provisional output and allows a new run', async ({ page }) => {
  await page.addInitScript(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let calls = 0;
    crypto.subtle.digest = (...args) => {
      calls += 1;
      if (calls === 2) {
        document.documentElement.dataset.comparisonPending = 'true';
        return new Promise((_resolve, reject) => {
          window.addEventListener('release-comparison-test', () => {
            reject(new Error('Comparison digest unavailable'));
          }, { once: true });
        });
      }
      return digest(...args);
    };
  });
  await page.goto('./');
  const passphrase = page.locator('#master-passphrase');
  const password = page.locator('#password-value');
  const copy = page.locator('#copy-password');
  const disclosure = page.locator('#proof-reveal');
  const pipeline = page.locator('#pipeline-status');
  const alert = page.locator('#form-error');
  await passphrase.fill('Fictional classroom phrase Café');
  await page.locator('#toggle-passphrase').click();
  await page.locator('#service').fill('library.example');
  await page.locator('#proof-button').click();

  await expect(page.locator('html')).toHaveAttribute('data-comparison-pending', 'true');
  await expect(pipeline).toHaveText('Working…');
  await expect(password).toHaveValue('');
  await expect(copy).toBeDisabled();
  await page.evaluate(() => window.dispatchEvent(new Event('release-comparison-test')));
  await expect(alert).toHaveText('Comparison digest unavailable');
  await expect(pipeline).toHaveText('Error');
  await expect(password).toHaveValue('');
  await expect(copy).toBeDisabled();
  await expect(disclosure).toBeDisabled();
  await expect(page.locator('#crack-run')).toBeDisabled();
  await expect(passphrase).toHaveValue('');
  await expect(passphrase).toHaveAttribute('type', 'password');
  const scan = await new AxeBuilder({ page }).include('#form-error')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await passphrase.fill('Fictional classroom phrase Café');
  await page.locator('#proof-button').click();
  await expect(disclosure).toBeEnabled();
  await expect(pipeline).toHaveText('Complete');
  await expect(alert).toBeEmpty();
  await expect(copy).toBeEnabled();
  await expect(password).toHaveValue(/.{20}/);
  await disclosure.click();
  await expect(page.locator('#proof-run1')).toHaveText(await password.inputValue());
  await expect(page.locator('#proof-run2')).toHaveText(await password.inputValue());
});
