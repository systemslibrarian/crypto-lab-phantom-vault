import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('derivation validation focuses the current field and clears corrected errors', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const passphrase = page.getByLabel('Master Passphrase', { exact: true });
  const version = page.getByRole('spinbutton', { name: /Version/ });
  const length = page.getByRole('spinbutton', { name: /Length/ });
  const service = page.getByRole('textbox', { name: 'Service', exact: true });
  const submit = page.getByRole('button', { name: 'Derive Password', exact: true });
  const error = page.locator('#form-error');
  for (const [field, incorrect, correct, message] of [
    [passphrase, '   ', 'classroom example phrase', 'Master passphrase cannot be empty or whitespace-only.'],
    [version, '1000', '1', 'Version must be a whole number from 1 through 999.'],
    [length, '7', '8', 'Length must be a whole number between 8 and 64.'],
  ] as const) {
    await field.fill(incorrect);
    const originalDescription = await field.getAttribute('aria-describedby');
    await submit.press('Enter');
    await expect(field).toBeFocused();
    await expect(field).toHaveAttribute('aria-invalid', 'true');
    await expect(field).toHaveAccessibleDescription(new RegExp(message.replace('.', '\\.')));
    await expect(error).toHaveText(message);
    await service.fill(`classroom-${incorrect.length}.example`);
    await expect(field).toHaveAttribute('aria-invalid', 'true');
    await expect(error).toHaveText(message);
    await field.fill(correct);
    await expect(field).not.toHaveAttribute('aria-invalid', 'true');
    if (originalDescription) await expect(field).toHaveAttribute('aria-describedby', originalDescription);
    else await expect(field).not.toHaveAttribute('aria-describedby');
    await expect(error).toBeEmpty();
  }
  await version.fill('1.5');
  await submit.press('Enter');
  await version.fill('1001');
  await expect(version).toHaveAttribute('aria-invalid', 'true');
  await expect(error).toHaveText('Version must be a whole number from 1 through 999.');
  const scan = await new AxeBuilder({ page }).include('#version').include('#form-error')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await version.fill('1');
  await submit.press('Enter');
  await expect(page.locator('#pipeline-status')).toHaveText('Complete');
  await expect(passphrase).toHaveValue('');
  await expect(error).toBeEmpty();
});

test('all invalid derivation fields stay identified until individually corrected', async ({ page }) => {
  await page.goto('./');
  const passphrase = page.getByLabel('Master Passphrase', { exact: true });
  const version = page.getByRole('spinbutton', { name: /Version/ });
  const length = page.getByRole('spinbutton', { name: /Length/ });
  const submit = page.getByRole('button', { name: 'Derive Password', exact: true });
  const error = page.locator('#form-error');

  await passphrase.fill('   ');
  await version.fill('1000');
  await length.fill('7');
  await submit.press('Enter');

  await expect(passphrase).toBeFocused();
  for (const [field, description] of [
    [passphrase, /Master passphrase cannot be empty/],
    [version, /Version must be a whole number from 1 through 999/],
    [length, /Length must be a whole number between 8 and 64/],
  ] as const) {
    await expect(field).toHaveAttribute('aria-invalid', 'true');
    await expect(field).toHaveAccessibleDescription(description);
    await expect(error).toContainText(description);
  }
  const scan = await new AxeBuilder({ page }).include('.panel-form')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await passphrase.fill('classroom example phrase');
  await expect(passphrase).not.toHaveAttribute('aria-invalid', 'true');
  await expect(error).not.toContainText('Master passphrase');
  await expect(version).toHaveAttribute('aria-invalid', 'true');
  await expect(length).toHaveAttribute('aria-invalid', 'true');

  await version.fill('999');
  await expect(version).not.toHaveAttribute('aria-invalid', 'true');
  await expect(error).not.toContainText('Version must');
  await expect(length).toHaveAttribute('aria-invalid', 'true');
  await expect(error).toContainText('Length must');

  await length.fill('8');
  await expect(length).not.toHaveAttribute('aria-invalid', 'true');
  await expect(error).toBeEmpty();
  await submit.press('Enter');
  await expect(page.locator('#pipeline-status')).toHaveText('Complete');
  await expect(passphrase).toHaveValue('');
});
