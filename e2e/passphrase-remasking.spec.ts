import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('auto-clearing a displayed passphrase masks the next entry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');

  const passphrase = page.getByLabel('Master Passphrase', { exact: true });
  await passphrase.fill('Classroom-é📚');
  await page.getByLabel('Service', { exact: true }).fill('example.com');
  await page.getByLabel('Username', { exact: true }).fill('reader');
  await page.locator('#version').fill('999');
  await page.getByRole('button', { name: /^Show: toggle passphrase/ }).press('Enter');
  await expect(passphrase).toHaveAttribute('type', 'text');
  await page.getByRole('button', { name: 'Derive Password', exact: true }).press('Enter');

  await expect(passphrase).toHaveValue('');
  await expect(passphrase).toHaveAttribute('type', 'password');
  await expect(page.getByRole('button', { name: /^Show: toggle passphrase/ })).toBeVisible();
  await expect(page.locator('#password-value')).toHaveValue('AI&NP?pO-WQ{jGa!DZ94');
  await passphrase.fill('Second fictional entry');
  await expect(passphrase).toHaveAttribute('type', 'password');
  await expect(page.locator('#password-value')).toHaveValue('');

  const scan = await new AxeBuilder({ page }).include('.field-grid')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
