const {test, expect} = require('@playwright/test');

test.use({viewport: {width: 320, height: 667}});

test('Tasks keeps the search and controls above the work list on a phone', async ({page}) => {
  await page.goto('/chat');
  await page.locator('#cs-menu').click();
  await page.getByRole('searchbox', {name: 'Filter recent chat titles'}).fill('Evidence limitations');
  await page.getByRole('link', {name: 'Find older chats and task contents', exact: true}).click();
  const search = page.getByRole('searchbox', {name: 'Search tasks by title, request or saved result'});
  await expect(search).toHaveValue('Evidence limitations');
  await expect(search).toBeInViewport();
  const results = page.getByRole('tabpanel');
  const task = results.getByRole('link', {name: 'Browser captured result', exact: true});
  await expect(task).toBeInViewport();
  const row = task.locator('xpath=ancestor::div[contains(@class,"g-row ") or @class="g-row"][1]');
  await expect(row.getByRole('link', {name: 'Steps'})).toBeHidden();
  await row.locator('summary').click();
  await expect(row.getByRole('link', {name: 'Steps'})).toBeVisible();
  expect(new URL(page.url()).searchParams.get('q')).toBe('Evidence limitations');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test('Recent activity stays reachable from the top of a busy phone inbox', async ({page, request}) => {
  const answer = await request.get('/api/v1/notifications/personal');
  expect(answer.ok()).toBeTruthy();
  const state = await answer.json();
  const completion = {
    id: 'recent', title: 'Finished portable report', label: 'Finished', category: 'completed',
    href: '/chat/goal/1#answer-panel', reason: 'You started this task',
    action: 'Review the result', no_due: 'Nothing is due', created_at: state.checked_at,
  };
  const waiting = Array.from({length: 20}, (_, i) => ({
    ...completion,
    id: 'attention-' + i, title: 'Task waiting ' + i, label: 'Needs your answer',
    category: 'needs-decision', href: '/chat/goal/1#question-' + (i + 1),
    action: 'Answer the question', no_due: 'The task waits until you answer',
  }));
  await page.route('**/api/v1/notifications/personal', route =>
    route.fulfill({json: {...state, items: [...waiting, completion]}}));
  await page.goto('/notifications');
  const recent = page.getByRole('link', {name: 'Recent activity', exact: true});
  await expect(recent).toBeInViewport();
  await recent.click();
  await expect(page).toHaveURL(/#notifications-recent$/);
  await expect(page.getByRole('link', {name: completion.title})).toBeInViewport();
  await expect(page.locator('#notification-preferences')).not.toBeVisible();
});

test('Settings opens on search, categories, and clear appearance state', async ({page}) => {
  await page.goto('/settings');
  await expect(page.getByRole('searchbox', {name: 'Find a setting'})).toBeInViewport();
  await expect(page.getByRole('tab', {name: 'General', exact: true})).toHaveAttribute('aria-selected', 'true');
  const appearance = page.locator('.settings-appearance-form');
  await appearance.getByLabel('Theme').selectOption('light');
  await expect(appearance.getByRole('status')).toHaveText('Unsaved changes.');
  await expect(appearance.getByRole('button', {name: 'Save appearance'})).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});
