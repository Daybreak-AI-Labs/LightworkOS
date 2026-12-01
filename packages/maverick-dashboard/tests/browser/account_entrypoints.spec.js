const { test, expect } = require('@playwright/test');

test('personal keys open a compact role-scoped form and review exact choices on a phone', async ({ page, context, baseURL }) => {
  await context.setExtraHTTPHeaders({ Origin: baseURL, 'X-Browser-Principal': 'browser-colleague' });
  await page.setViewportSize({ width: 320, height: 667 });
  await page.goto('/account/api-keys');

  const create = page.getByRole('button', { name: 'Create key', exact: true });
  await expect(create).toBeEnabled();
  await expect(create).toBeInViewport({ ratio: 1 });
  await expect(page.getByText('No keys yet.', { exact: true })).toHaveCount(1);
  await expect(page.locator('#ak-admin')).toBeHidden();
  await expect(page.locator('#ak-new')).toBeHidden();
  await create.press('Enter');
  const name = page.locator('#ak-label');
  await expect(name).toBeFocused();
  await expect(create).toHaveAttribute('aria-expanded', 'true');

  await name.fill('Fixture invoice viewer');
  await page.getByLabel('Permission preset').selectOption('run');
  await page.getByText('Customize permissions', { exact: true }).click();
  await expect(page.locator('#ak-scope-boxes input[value="tasks:write"]')).toBeChecked();
  await expect(page.locator('#ak-scope-boxes input[value="admin"]')).toHaveCount(0);
  await page.locator('#ak-scope-boxes input[value="tasks:write"]').uncheck();
  await expect(page.getByLabel('Permission preset')).toHaveValue('read');
  await page.getByLabel('Expires in days').fill('21');
  await page.getByRole('button', { name: 'Review new key' }).click();

  const review = page.locator('#akr-review');
  await expect(review.getByRole('heading', { name: 'Review this key change' })).toBeVisible();
  await expect(review).toContainText('Fixture invoice viewer');
  await expect(review).toContainText('Read work');
  await expect(review).toContainText('21');
  await expect(review.getByRole('button', { name: 'Issue reviewed key' })).toBeDisabled();
  await review.getByRole('button', { name: 'Cancel this review' }).click();
  await expect(name).toHaveValue('Fixture invoice viewer');
  await expect(page.locator('#ak-secret')).toBeHidden();
});

test('Connections puts the scoped account inventory and setup choices first on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 667 });
  await page.goto('/connections');
  const add = page.getByRole('link', { name: 'Add connection', exact: true });
  await expect(add).toBeInViewport({ ratio: 1 });
  const row = page.locator('#account-inventory-list > li').first();
  await expect(row).toContainText('browser-discovery');
  expect(await row.evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBeTruthy();

  await row.getByText('Details and account actions', { exact: true }).press('Enter');
  await expect(row.getByRole('link', { name: 'Review or repair this account' })).toBeVisible();
  expect(await row.evaluate(node => node.scrollWidth <= node.clientWidth + 1)).toBeTruthy();
  await add.click();
  const methods = page.getByRole('navigation', { name: 'Connection methods' });
  await expect(methods.getByRole('link', { name: 'Sign in to an account' })).toBeInViewport();
  await methods.getByRole('link', { name: 'Use a service key' }).click();
  await expect(page.getByRole('heading', { name: 'Use a service key' })).toBeInViewport();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test('Help starts with common tasks and keeps installation checks opt-in', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/help');
  const topics = page.getByRole('navigation', { name: 'Help topics' });
  await expect(topics.getByRole('link', { name: 'Common tasks' })).toBeInViewport();
  await expect(page.getByRole('heading', { name: 'How to do common tasks' })).toBeInViewport();
  await topics.getByRole('link', { name: 'Diagnostics', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Installation diagnostics' })).toBeInViewport();
  await expect(page.getByRole('button', { name: 'Run health check' })).toBeDisabled();
});
