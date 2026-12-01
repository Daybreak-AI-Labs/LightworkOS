const {test, expect} = require('@playwright/test');

test('chat follow-up serializes text and files and retains both for a readable retry', async ({page, request, context, baseURL}) => {
  const origin = new URL(baseURL).origin;
  await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const fixture = await (await request.get('/__browser_fixture')).json();
  const goal = fixture.goal_id;
  // Deterministic terminal status and reply failures exercise native browser
  // serialization/retry. HTTP/storage admission is covered by pytest separately.
  // The page shows a server reason only when it is a plain sentence
  // (mvPlainDetail), so the synthetic reasons end with a full stop.
  await page.route(`**/api/goal/${goal}/events/stream?*`, route => route.fulfill({
    contentType: 'text/event-stream',
    body: 'event: terminal\ndata: {"status":"done","terminal":true,"events":[]}\n\n',
  }));
  const bodies = [];
  await page.route(`**/chat/goal/${goal}/reply`, route => {
    bodies.push(route.request().postData());
    return route.fulfill({status: 422, json: {detail: [{loc: ['body', 'message'], msg: bodies.length === 1 ? 'Please review this message.' : 'Retry received.'}]}});
  });
  try {
    await page.goto(`/chat/goal/${goal}`);
    await expect(page.locator('#answer-send')).toBeEnabled();
    await page.locator('#answer-input').fill('Preserve the full follow-up and original attachment.');
    await page.locator('#reply-files').setInputFiles({name: 'source.txt', mimeType: 'text/plain', buffer: Buffer.from('Original source')});
    await page.locator('#answer-send').click();
    await expect(page.locator('#composer-hint')).toHaveText('Please review this message.');
    await expect(page.locator('#answer-input')).toHaveValue('Preserve the full follow-up and original attachment.');
    expect(await page.locator('#reply-files').evaluate(node => Array.from(node.files).map(file => file.name))).toEqual(['source.txt']);
    await page.locator('#answer-input').press('Enter');
    await expect(page.locator('#composer-hint')).toHaveText('Retry received.');
    expect(bodies).toHaveLength(2);
    for (const body of bodies) {
      expect(body).toContain('name="message"');
      expect(body).toContain('Preserve the full follow-up and original attachment.');
      expect(body).toContain('filename="source.txt"');
      expect(body).toContain('Original source');
      expect(body).toContain('name="submission_key"');
    }
    expect(errors).toEqual([]);
  } finally {
    await context.unrouteAll({behavior: 'ignoreErrors'});
  }
});

for (const hasFile of [false, true]) test(`an uncertain follow-up ${hasFile ? 'with a file' : 'with only text'} opens its accepted receipt without sending again`, async ({page, request}) => {
  const {goal_id, root_id} = await (await request.post('/__browser_fixture/chat')).json();
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/finish`)).ok()).toBeTruthy();
  let sends = 0;
  await page.route(`**/chat/goal/${goal_id}/reply`, route => {
    sends++;
    return route.abort('failed');
  });
  await page.goto(`/chat/goal/${goal_id}`);
  const key = await page.locator('#answer-form [name="submission_key"]').inputValue();
  await page.route('**/api/v1/goal-submissions/receipt?kind=chat', route => {
    expect(route.request().headers()['idempotency-key']).toBe(key);
    return route.fulfill({json: {state: 'accepted', goal: {id: root_id}}});
  });
  await page.locator('#answer-input').fill('Prepare the verified workbook.');
  if (hasFile) await page.locator('#reply-files').setInputFiles({
    name: 'source.txt', mimeType: 'text/plain', buffer: Buffer.from('Source evidence'),
  });
  await page.locator('#answer-send').click();
  await expect(page.locator('#composer-hint')).toContainText('could not be confirmed');
  if (hasFile) expect(await page.locator('#reply-files').evaluate(input => input.files[0].name)).toBe('source.txt');
  await page.getByRole('button', {name: 'Check whether it was sent'}).click();
  await expect(page).toHaveURL(new RegExp('/chat/goal/' + root_id + '#current-request$'));
  expect(sends).toBe(1);
});

test('a lost reply response survives reload and recovers the durable task without sending again', async ({page, request}) => {
  const {goal_id} = await (await request.post('/__browser_fixture/chat')).json();
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/finish`)).ok()).toBeTruthy();
  let sends = 0, accepted;
  const text = 'Create the report once, even when the page reloads.';
  await page.route(`**/chat/goal/${goal_id}/reply`, async route => {
    sends++;
    const result = await route.fetch({url: new URL(`/__browser_fixture/chat/${goal_id}/accept-reply`, route.request().url()).href});
    expect(result.ok()).toBeTruthy();
    accepted = await result.json();
    return route.abort('failed');
  });
  page.on('dialog', dialog => dialog.accept());
  await page.goto(`/chat/goal/${goal_id}`);
  const originalKey = await page.locator('#answer-form [name="submission_key"]').inputValue();
  const savedDraft = page.waitForResponse(response => response.request().method() === 'PUT' && response.url().includes('/api/v1/drafts/'));
  await page.locator('#answer-input').fill(text);
  expect((await savedDraft).ok()).toBeTruthy();
  await page.locator('#answer-send').click();
  await expect(page.locator('#composer-hint')).toContainText('could not be confirmed');
  expect(accepted.created).toBeTruthy();
  await page.reload();
  await expect(page.getByRole('button', {name:'Check whether it was sent'})).toBeVisible();
  await page.getByText('Recovery copy needs review', {exact:true}).click();
  await page.getByRole('button', {name:'Restore recovery copy', exact:true}).click();
  const confirm = page.getByRole('dialog').getByRole('button', {name:'Restore recovery copy', exact:true});
  if (await confirm.count()) await confirm.click();
  await expect(page.locator('#answer-input')).toHaveValue(text);
  const receipt = page.waitForResponse(response => response.url().includes('/goal-submissions/receipt?kind=chat'));
  // Even pressing Send on the restored text reads the original receipt first.
  await page.locator('#answer-send').click();
  const recovered = await receipt;
  expect(recovered.request().headers()['idempotency-key']).toBe(originalKey);
  expect((await recovered.json()).goal.id).toBe(accepted.goal_id);
  await expect(page).toHaveURL(new RegExp('/chat/goal/' + accepted.goal_id + '#current-request$'));
  expect(sends).toBe(1);
});

test('receipt confirmation keeps newer text and replacement file bytes during delayed recovery storage', async ({page, request}) => {
  const {goal_id, root_id} = await (await request.post('/__browser_fixture/chat')).json();
  expect((await request.post(`/__browser_fixture/chat/${goal_id}/finish`)).ok()).toBeTruthy();
  await page.route(`**/chat/goal/${goal_id}/reply`, route => route.abort('failed'));
  await page.route('**/api/v1/goal-submissions/receipt?kind=chat', route =>
    route.fulfill({json:{state:'accepted', goal:{id:root_id}}}));
  let releaseClear;
  const allowClear = new Promise(resolve => { releaseClear=resolve; });
  let signalClear;
  const clearStarted = new Promise(resolve => { signalClear=resolve; });
  await page.route('**/api/v1/drafts/*', async route => {
    if (route.request().method() === 'PUT' && route.request().postDataJSON().payload === null) {
      signalClear();
      await allowClear;
    }
    return route.continue();
  });
  await page.goto(`/chat/goal/${goal_id}`);
  const input = page.locator('#answer-input'), files = page.locator('#reply-files');
  const savedDraft = page.waitForResponse(response => response.request().method() === 'PUT' && response.url().includes('/api/v1/drafts/'));
  await input.fill('Original message sent with evidence.');
  await files.setInputFiles({name:'source.txt',mimeType:'text/plain',buffer:Buffer.from('old')});
  expect((await savedDraft).ok()).toBeTruthy();
  await page.locator('#answer-send').click();
  await expect(page.locator('#composer-hint')).toContainText('could not be confirmed');
  await page.getByRole('button', {name:'Check whether it was sent'}).click();
  await clearStarted;
  try {
    await input.fill('Keep this newer draft here.');
    await files.evaluate(node => {
      const transfer = new DataTransfer(), prior = node.files[0];
      transfer.items.add(new File(['new'], prior.name, {type:prior.type,lastModified:prior.lastModified}));
      node.files = transfer.files;
      node.dispatchEvent(new Event('change',{bubbles:true}));
    });
  } finally {releaseClear();}
  await expect(page.locator('#composer-hint')).toContainText('Your current draft is kept here.');
  await expect(input).toHaveValue('Keep this newer draft here.');
  expect(await files.evaluate(node => node.files[0].text())).toBe('new');
  await expect(page.getByRole('link', {name:'Open the saved message'})).toHaveAttribute('href', '/chat/goal/' + root_id + '#current-request');
});
