const {test, expect} = require('@playwright/test');

test('one header Copilot keeps current task context and focus through a resize', async ({page, request}) => {
  const {review_goal: goalId} = await (await request.get('/__browser_fixture')).json();
  const launcher = page.locator('.shell-header #mv-copilot-fab');
  const panel = page.getByRole('dialog', {name: 'Copilot'});
  const input = page.locator('#mv-copilot-input');

  await page.goto('/chat');
  await expect(page.locator('#mv-copilot-fab')).toHaveCount(1);
  await expect(launcher).toHaveAccessibleName('Open Lightwork Copilot');
  await launcher.click();
  await expect(panel).toBeVisible();
  await expect(page.locator('#mv-copilot-current')).toContainText('Describe the work you want Lightwork to do');
  await expect(input).toBeFocused();
  await page.getByRole('button', {name: 'Close Copilot'}).click();
  await expect(launcher).toBeFocused();

  await page.goto(`/chat/goal/${goalId}`);
  await expect(launcher).toHaveAccessibleName('Open Copilot for this conversation');
  await launcher.click();
  await expect(page.locator('#mv-copilot-current')).toContainText('Browser captured result');
  await expect(page.locator('#mv-copilot-current')).toContainText('complete');
  await expect(launcher).toHaveAttribute('aria-expanded', 'true');
  await page.setViewportSize({width: 390, height: 844});
  const bounds = await panel.boundingBox();
  expect(bounds.x).toBeGreaterThanOrEqual(0);
  expect(bounds.x + bounds.width).toBeLessThanOrEqual(390);
  await page.keyboard.press('Escape');
  await expect(launcher).toBeFocused();
  await expect(panel).toBeHidden();
});

test('both shells fit the same compact control row at 320 pixels', async ({page, request}) => {
  await page.setViewportSize({width: 320, height: 667});
  const {goal_id: fileGoal} = await (await request.post('/__task_file_fixture/finished-download')).json();
  for (const path of [`/chat/goal/${fileGoal}#answer-panel`, '/notifications', '/account/api-keys']) {
    await page.goto(path);
    const header = page.locator('header.shell-header');
    const box = await header.boundingBox();
    expect(box.x).toBe(0);
    expect(box.width).toBe(320);
    expect(box.height).toBeLessThanOrEqual(72);
    for (const selector of ['#personal-notification-link', '#mv-copilot-fab', '#halt-pill', '#shell-more > summary']) {
      await expect(header.locator(selector)).toBeVisible();
      const control = await header.locator(selector).boundingBox();
      expect(control.x).toBeGreaterThanOrEqual(0);
      expect(control.x + control.width).toBeLessThanOrEqual(320);
      expect(control.width).toBeGreaterThanOrEqual(44);
      expect(control.height).toBeGreaterThanOrEqual(44);
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
    await header.locator('#shell-more > summary').click();
    await expect(header.getByRole('link', {name: 'Your account'})).toBeVisible();
    await header.locator('#help-menu > summary').press('Enter');
    await header.locator('#help-menu a').first().focus();
    await page.keyboard.press('Escape');
    await expect(header.locator('#help-menu > summary')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(header.locator('#shell-more > summary')).toBeFocused();
    await page.evaluate(() => window.scrollBy(0, 500));
    await expect(header.locator('#halt-pill')).toBeInViewport();
  }
});

test('everyday pages show specific Copilot guidance in the real interface', async ({page}) => {
  for (const [path, intro, question] of [
    ['/settings', 'I can explain Settings,', 'Choose the AI model'],
    ['/goals', 'I can explain Tasks,', 'Show tasks that failed'],
    ['/help', 'I can explain Help and diagnostics,', 'How do I report a failed task?'],
  ]) {
    await page.goto(path);
    await page.getByRole('button', {name: 'Open Lightwork Copilot'}).click();
    await expect(page.locator('#mv-copilot-hello')).toContainText(intro);
    await expect(page.locator('#mv-copilot-prompts')).toContainText(question);
  }
});
