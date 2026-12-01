const {test, expect} = require('@playwright/test');

test.use({viewport: {width: 320, height: 667}});

test('Tasks keeps the search and controls above the work list on a phone', async ({page, request}) => {
  const seeded = await request.post('/__browser_fixture/worklist-task');
  expect(seeded.ok()).toBe(true);
  const saved = await seeded.json();
  const degraded = '/__browser_fixture/worklist-connections';
  try {
    expect((await request.post(degraded)).ok()).toBe(true);
    await page.goto('/chat');
    const context = await page.locator('meta[name="lightwork-preference-context"]').getAttribute('content');
    for (const [key, value] of [['theme', 'hicontrast'], ['font', 'dyslexic']]) {
      const preference = await page.request.post('/api/v1/preferences/display', {
        data: {key, value, context, device_only: true},
      });
      expect(preference.ok()).toBe(true);
    }
    await page.locator('#cs-menu').click();
    await page.getByRole('searchbox', {name: 'Filter recent chat titles'}).fill(saved.result_query);
    await page.getByRole('link', {name: 'Find older chats and task contents', exact: true}).click();
    const search = page.getByRole('searchbox', {name: 'Search tasks by title, request or saved result'});
    await expect(page.locator('body')).toHaveClass(/\btheme-hicontrast\b/);
    await expect(page.locator('body')).toHaveClass(/\bfont-dyslexic\b/);
    await expect(search).toHaveValue(saved.result_query);
    await expect(search).toBeInViewport();
    await expect(page.getByRole('tablist', {name: 'Show tasks'})).toBeInViewport({ratio: 1});
    await expect(page.locator('#run-search-status')).toContainText('1 matching task found');
    const results = page.getByRole('tabpanel');
    const task = results.getByRole('link', {name: saved.title, exact: true});
    await expect(task).toBeInViewport();

    const notice = page.locator('#service-status-banner-connector');
    const alertDetails = notice.locator('summary');
    await expect(alertDetails).toContainText("can't be used right now");
    await expect(alertDetails).toBeInViewport();
    const review = notice.getByRole('link', {name: 'Review in Connections', exact: true});
    await expect(review).toBeInViewport();
    await expect(review).toHaveAttribute('href', '/connections');
    const explanation = notice.getByText('everything else keeps working', {exact: false});
    await expect(explanation).toBeHidden();
    await alertDetails.press('Enter');
    await expect(explanation).toBeVisible();
    await alertDetails.press('Enter');

    const row = task.locator('xpath=ancestor::div[contains(@class,"g-row ") or @class="g-row"][1]');
    await expect(row.getByRole('link', {name: 'Steps'})).toBeHidden();
    await row.locator('summary').click();
    await expect(row.getByRole('link', {name: 'Steps'})).toBeVisible();
    expect(new URL(page.url()).searchParams.get('q')).toBe(saved.result_query);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  } finally {
    expect((await request.delete(degraded)).ok()).toBe(true);
  }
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
