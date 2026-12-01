const {readFile} = require('node:fs/promises');
const {test, expect} = require('@playwright/test');

test('a mobile completion notification opens the verified file and downloads its saved bytes', async ({page, request}) => {
  const created = await request.post('/__task_file_fixture/finished-download');
  expect(created.ok()).toBe(true);
  const {goal_id, corrected_href} = await created.json();
  await page.setViewportSize({width: 390, height: 844});
  await page.goto('/chat');
  await page.locator('#personal-notification-link').click();
  const alert = page.locator('.personal-alert').filter({has: page.getByText('Finished', {exact: true})});
  const target = `/chat/goal/${goal_id}#answer-panel`;
  const openResult = alert.getByRole('link', {name: 'Prepare the presentation workbook', exact: true})
    .and(page.locator(`a[href="${target}"]`));
  await expect(openResult).toBeVisible();
  await openResult.click();
  await expect(page).toHaveURL(new RegExp(`/chat/goal/${goal_id}#answer-panel$`));

  const files = page.locator('#task-files');
  const downloads = files.getByRole('link');
  await expect(downloads).toHaveCount(2);
  await expect(downloads.first()).toHaveAccessibleName('Download file workbook-verified.csv');
  await expect(downloads.first()).toHaveAttribute('href', corrected_href);
  await expect(downloads.first()).toBeInViewport({ratio: 1});
  await expect(downloads.last()).toHaveAccessibleName('Download file workbook-draft.csv');
  await expect(files.getByText('Final file', {exact: true})).toBeVisible();

  const [download] = await Promise.all([page.waitForEvent('download'), downloads.first().click()]);
  expect(download.suggestedFilename()).toBe('workbook-verified.csv');
  expect(await readFile(await download.path(), 'utf8')).toBe('line,amount\nverified,100\n');
  const panel = await request.get(`/chat/goal/${goal_id}/answer-panel`);
  expect(panel.ok()).toBe(true);
  expect(await panel.text()).toContain(`href="${corrected_href}"`);
});
