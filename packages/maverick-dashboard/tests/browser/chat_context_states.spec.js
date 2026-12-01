const {test, expect} = require('@playwright/test');

async function newChat(request) {
  const response = await request.post('/__browser_fixture/chat');
  expect(response.ok()).toBe(true);
  return response.json();
}

test('a question link selects its exact pending question and retains composer focus', async ({page, request}) => {
  const {goal_id: goal} = await newChat(request);
  const seeded = await request.post(`/__browser_fixture/chat/${goal}/question-pair`);
  expect(seeded.ok()).toBe(true);
  const {second} = await seeded.json();
  await page.goto(`/chat/goal/${goal}#question-${second}`);
  await expect(page.locator('#question-text')).toHaveText('Which source file?');
  await expect(page.locator('#answer-input')).toBeFocused();
  await expect(page.locator('#status')).toHaveText('Waiting for your answer');
});

test('a late decision reaches the open chat and hides the generic restart', async ({page, request}) => {
  const {goal_id: goal} = await newChat(request);
  await page.goto(`/chat/goal/${goal}`);
  await expect(page.locator('#decision-requests')).toBeHidden();
  const seeded = await request.post(`/__browser_fixture/chat/${goal}/decision`);
  expect(seeded.ok()).toBe(true);
  const {decision_id: decision} = await seeded.json();
  const card = page.locator(`#decision-${decision}`);
  await expect(card).toContainText('Deliver the finance workbook today?');
  await expect(card).toBeVisible();
  await expect(page.locator('#halt-resume')).toBeHidden();
  await expect(page.locator('#status')).toHaveText('Waiting for your decision');
  await page.goto(`/chat/goal/${goal}#decision-${decision}`);
  await expect(card).toBeFocused();
});

test('history links open and focus the exact saved request or answer', async ({page, request}) => {
  const response = await request.post('/__browser_fixture/long-chat');
  expect(response.ok()).toBe(true);
  const {goal_id: goal} = await response.json();
  for (const text of ['Earlier request 1', 'Earlier answer 1']) {
    await page.goto(`/chat/goal/${goal}`);
    const load = page.locator('#history-load');
    await load.focus();
    await load.press('Enter');
    const turn = page.locator('#history-turns article').filter({hasText: new RegExp(`^${text.startsWith('Earlier request') ? 'You' : 'Lightwork'}${text}Open this turn`)});
    await expect(turn).toHaveCount(1);
    const link = turn.getByRole('link', {name: 'Open this turn'});
    const href = await link.getAttribute('href');
    expect(href).toMatch(/\?turn=(\d+)#turn-\1$/);
    await link.click();
    const destination = page.locator(href.slice(href.indexOf('#')));
    await expect(destination).toBeFocused();
    await expect(destination).toContainText(text);
  }
});

test('Stop suppresses a question response that arrives while the request is pending', async ({page, request}) => {
  const {goal_id: goal} = await newChat(request);
  let releaseQuestion, releaseStop;
  let signalQuestion, signalStop;
  const questionRequested = new Promise(resolve => { signalQuestion = resolve; });
  const stopRequested = new Promise(resolve => { signalStop = resolve; });
  const questionGate = new Promise(resolve => { releaseQuestion = resolve; });
  const stopGate = new Promise(resolve => { releaseStop = resolve; });
  await page.route(`**/api/v1/goals/${goal}/open_questions`, async route => {
    signalQuestion();
    await questionGate;
    await route.fulfill({json: {open_questions: [{id: 100, version: 'waiting-test', question: 'Which late detail?'}]}});
  });
  await page.route(`**/api/v1/goals/${goal}/cancel`, async route => {
    signalStop();
    await stopGate;
    await route.continue();
  });
  try {
    await page.goto(`/chat/goal/${goal}`);
    const editor = page.locator('#answer-input');
    await editor.fill('Keep this text while stopping.');
    await questionRequested;
    await page.locator('#cancel-btn').click();
    await stopRequested;
    await expect(page.locator('#answer-send')).toBeDisabled();
    const questionResponse = page.waitForResponse(`**/api/v1/goals/${goal}/open_questions`);
    releaseQuestion();
    await questionResponse;
    await expect(page.locator('#question-panel')).toBeHidden();
    await expect(editor).toHaveValue('Keep this text while stopping.');
    releaseStop();
    await expect(page.locator('#status')).toHaveAttribute('data-status', 'cancelled');
    await expect(page.locator('#question-panel')).toBeHidden();
    await expect(editor).toHaveValue('Keep this text while stopping.');
  } finally {
    releaseQuestion();
    releaseStop();
  }
});

test('a task role downgrade preserves the draft and prevents submission', async ({page, request}) => {
  const {goal_id: goal} = await newChat(request);
  let sent = 0;
  page.on('request', captured => {
    if (captured.method() === 'POST' && new URL(captured.url()).pathname === `/chat/goal/${goal}/reply`) sent++;
  });
  await page.goto(`/chat/goal/${goal}`);
  const editor = page.locator('#answer-input');
  await editor.fill('Leave this draft readable after my role changes.');
  await page.route(`**/api/v1/chat/goal/${goal}/permissions`, route => route.fulfill({
    json: {can_operate: false, reason: 'Your role changed to view only.'},
  }));
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(editor).toHaveJSProperty('readOnly', true);
  await expect(editor).toHaveValue('Leave this draft readable after my role changes.');
  await expect(page.locator('#answer-send')).toBeDisabled();
  await editor.press('Enter');
  expect(sent).toBe(0);
});
