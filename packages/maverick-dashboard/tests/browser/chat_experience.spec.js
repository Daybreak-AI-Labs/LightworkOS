const {test, expect} = require('@playwright/test');

test('the mobile composer keeps Send on screen and lets people remove one file', async ({page}) => {
  for (const width of [320, 390]) {
    await page.setViewportSize({width, height: 667});
    await page.goto('/chat');
    await expect(page.locator('#composer-title')).toBeInViewport();
    await expect(page.locator('#send-btn')).toBeInViewport({ratio: 1});
    await expect(page.locator('#send-btn')).toHaveText('Start task');
    await expect(page.locator('.composer__options')).not.toHaveAttribute('open');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
  }

  // Enable the fieldset to exercise the real attachment picker with the
  // synthetic installation, which intentionally has no inference service.
  await page.locator('.composer__controls').evaluate(fieldset => {fieldset.disabled = false;});
  await page.locator('#attach-input').setInputFiles([
    {name: 'keep.txt', mimeType: 'text/plain', buffer: Buffer.from('keep')},
    {name: 'remove-this-sensitive-invoice.txt', mimeType: 'text/plain', buffer: Buffer.from('remove')},
  ]);
  const remove = page.getByRole('button', {name: 'Remove remove-this-sensitive-invoice.txt'});
  await expect(remove).toBeInViewport();
  await remove.focus();
  await page.keyboard.press('Enter');
  await expect(remove).toHaveCount(0);
  expect(await page.locator('#attach-input').evaluate(input => [...input.files].map(file => file.name))).toEqual(['keep.txt']);
});

test('a queued chat stays honest and requires a fresh Enter after Send becomes enabled', async ({page, request}) => {
  const {goal_id} = await (await request.post('/__browser_fixture/chat')).json();
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/queue`)).ok()).toBeTruthy();
  await page.route(`**/api/v1/conversation-inbox/${goal_id}`, route => route.fulfill({status: 403, json: {detail: 'Background messages are unavailable.'}}));
  await page.setViewportSize({width: 320, height: 667});
  await page.goto(`/chat/goal/${goal_id}`);
  await expect(page.locator('#status')).toHaveText('Queued');
  await expect(page.locator('#work-now')).toHaveText('Waiting to start');
  await expect(page.locator('#work-spin')).toBeHidden();
  const field = page.locator('#answer-input');
  expect((await field.boundingBox()).width).toBeGreaterThan(200);
  await expect(page.locator('#composer-run-note')).toContainText('Queued');
  await page.locator('#work-activity > summary').click();
  await field.fill('Draft while waiting');
  await expect(page.locator('#answer-send')).toBeDisabled();
  await field.focus();
  await page.keyboard.down('Enter');
  await expect(field).toHaveValue('Draft while waiting\n');
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/restart`)).ok()).toBeTruthy();
  await expect(page.locator('#chat-run-announcement')).toContainText('Working');
  await expect(page.locator('#work-activity')).toHaveAttribute('open', '');
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/finish`)).ok()).toBeTruthy();
  await expect(page.locator('#answer-send')).toBeEnabled();
  let submissions = 0;
  await page.route(`**/chat/goal/${goal_id}/reply`, route => {
    submissions++;
    return route.fulfill({status: 422, json: {detail: 'Synthetic hold.'}});
  });
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  await field.dispatchEvent('keydown', {key: 'Enter', keyCode: 229, isComposing: false});
  await expect(field).toHaveValue('Draft while waiting\n');
  expect(submissions).toBe(0);
  await field.press('Enter');
  await expect.poll(() => submissions).toBe(1);
  await expect(page.locator('#composer-hint')).toContainText('Synthetic hold.');
});

for (const followup of [false, true]) test(`multiple native pickers append exact files to a ${followup ? 'follow-up' : 'new task'}`, async ({page, request}) => {
  const {goal_id} = await (await request.post('/__browser_fixture/chat')).json();
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/finish`)).ok()).toBeTruthy();
  const action = followup ? `/chat/goal/${goal_id}/reply` : '/chat/send';
  const field = page.locator(followup ? '#answer-input' : '#composer-title');
  const send = page.locator(followup ? '#answer-send' : '#send-btn');
  const status = page.locator(followup ? '#composer-hint' : '#goal-error');
  const open = page.getByRole('button', {name:'Attach files', exact:true});
  await page.setViewportSize({width: 390, height: 667});
  const bodies = [];
  await page.route('**' + action, route => {
    bodies.push(route.request().postDataBuffer());
    return route.fulfill({status: 422, json:{detail:'The fixture kept these files.'}});
  });
  await page.goto(followup ? `/chat/goal/${goal_id}` : '/chat');
  if (!followup) await page.locator('.composer__controls').evaluate(node => {node.disabled=false;});
  await field.fill('Review the staged source documents.');
  async function choose(name, values) {
    const chooser = page.waitForEvent('filechooser');
    await open.click();
    await (await chooser).setFiles({name,mimeType:'text/plain',buffer:Buffer.from(values)});
  }
  await choose('first.txt', [65, 0, 66, 255]);
  await choose('remove.txt', [67, 0, 68, 255]);
  await page.getByRole('button', {name:'Remove remove.txt', exact:true}).click();
  await choose('second.txt', [69, 0, 70, 255]);
  await send.click();
  await expect(status).toContainText('The fixture kept these files.');
  expect(bodies).toHaveLength(1);
  const body = bodies[0];
  expect(body.includes(Buffer.from('filename="first.txt"'))).toBe(true);
  expect(body.includes(Buffer.from('filename="second.txt"'))).toBe(true);
  expect(body.includes(Buffer.from('filename="remove.txt"'))).toBe(false);
  expect(body.includes(Buffer.from([65, 0, 66, 255]))).toBe(true);
  expect(body.includes(Buffer.from([69, 0, 70, 255]))).toBe(true);
});

test('finished answer links land at the answer instead of the top of chat', async ({page, request}) => {
  const {goal_id} = await (await request.post('/__browser_fixture/long-chat')).json();
  await page.setViewportSize({width: 390, height: 844});
  await page.goto(`/chat/goal/${goal_id}#answer-panel`);
  await expect(page.locator('#answer-panel')).toBeInViewport();
  await expect(page.locator('#answer-panel')).toContainText('Current answer');
  await expect(page.locator('#answer-panel')).toBeInViewport();
});
