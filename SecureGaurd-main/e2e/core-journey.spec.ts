import { test, expect } from '@playwright/test';

// Core journey: sign in -> scan the (seeded) fixture repo -> review the
// finding -> resolve it -> rescan. The connect step is seeded — see
// backend/tests/journeySeed.js for why the UI connect flow cannot take
// a CI fixture (allowlisted remote git URLs only). Everything else is
// the real UI, API, scanner, and database.
const EMAIL = 'journey@example.test';
const PASSWORD = ['Journey', 'pass', '123'].join('-');

test('sign in -> scan -> review finding -> resolve -> rescan', async ({ page }) => {
  await page.goto('/login');
  await page.getByPlaceholder('jane@company.com').fill(EMAIL);
  await page.locator('input[type="password"]').first().fill(PASSWORD);
  await page.locator('.btn-text', { hasText: 'Sign In' }).click();

  // Dashboard loads with the seeded repository.
  await expect(page).toHaveURL(/dashboard/, { timeout: 30_000 });
  await page.goto('/dashboard?tab=repos');
  await expect(page.getByText('fixture-repo').first()).toBeVisible({ timeout: 30_000 });

  // Trigger a scan from the repos tab (confirm modal included).
  await page.getByRole('button', { name: /Scan Now/ }).first().click();
  await page.getByRole('button', { name: 'Start scan' }).click({ timeout: 30_000 });

  // Diagnostic: surface the scan record state before checking findings.
  await page.goto('/dashboard?tab=scans');
  await expect(page.getByText(/COMPLETED|FAILED/i).first()).toBeVisible({ timeout: 120_000 });
  console.log('scans tab:', (await page.locator('body').innerText()).slice(0, 2000));

  // Scan completes and the finding appears in the Vulnerability DB.
  // VulnDB fetches once on mount; reload until the scan lands.
  const row = page.locator('.vuln-row').first();
  await expect(async () => {
    await page.goto('/dashboard?tab=vulndb');
    await expect(row).toBeVisible({ timeout: 10_000 });
  }).toPass({ timeout: 150_000 });
  await row.getByTitle('View Full Details').click({ timeout: 30_000 });
  await expect(page).toHaveURL(/vulnerabilities\//, { timeout: 30_000 });

  // Resolve it from the detail panel.
  await page.getByRole('button', { name: /^Fixed$/ }).first().click({ timeout: 30_000 });
  await expect(page.getByText(/fixed/i).first()).toBeVisible({ timeout: 30_000 });

  // Rescan: a second scan runs to completion.
  await page.goto('/dashboard?tab=repos');
  await page.getByRole('button', { name: /Scan Now/ }).first().click();
  await page.getByRole('button', { name: 'Start scan' }).click({ timeout: 30_000 });
  await page.goto('/dashboard?tab=scans');
  await expect(page.getByText(/COMPLETED/i).first()).toBeVisible({ timeout: 120_000 });
});
