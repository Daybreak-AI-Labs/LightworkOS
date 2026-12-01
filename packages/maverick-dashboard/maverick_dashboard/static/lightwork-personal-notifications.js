(function () {
  'use strict';
  const form = document.getElementById('notification-preferences');
  if (!form) return;
  const status = document.getElementById('personal-notification-status');
  const error = document.getElementById('personal-notification-error');
  const items = document.getElementById('personal-notification-items');
  const saveStatus = document.getElementById('personal-notification-save-status');
  const refresh = document.getElementById('personal-notification-refresh');
  const taskSelect = document.getElementById('notification-mute-task');
  const muteStatus = document.getElementById('personal-notification-mute-status');
  const preferencesPanel = document.getElementById('notification-preferences-panel');
  const jumpAttention = document.getElementById('notification-jump-attention');
  const jumpRecent = document.getElementById('notification-jump-recent');
  const unread = document.getElementById('notification-unread-summary');
  let snapshot = null, editSnapshot = null, dirty = false, busy = false, mutes = {}, agentMutes = {}, timer = null, controller = null;
  const scalar = ['mode','timezone','digest_time','quiet_start','quiet_end'];
  const checks = ['quiet_enabled','critical_exceptions','watch_all_projects','mentions'];
  const attention = new Set(['needs-decision', 'deadline', 'blocked', 'failed']);
  const badgeStyles = new Map([
    ['needs-decision', 'awaiting'], ['deadline', 'warning'], ['blocked', 'blocked'],
    ['failed', 'failed'], ['completed', 'completed'],
  ]);
  function clearPrivate() {
    document.dispatchEvent(new CustomEvent('lightwork:personal-notifications-cleared'));
    items.replaceChildren(); form.reset(); form.hidden = true;
    ['notification-project-watches','notification-mutes','personal-external-links','personal-delivery-receipts'].forEach(function (id) { document.getElementById(id).replaceChildren(); });
    taskSelect.replaceChildren(); snapshot = null; editSnapshot = null; mutes = {}; agentMutes = {}; dirty = false;
    if (preferencesPanel) preferencesPanel.open = false;
    if (jumpAttention) jumpAttention.hidden = true;
    if (jumpRecent) jumpRecent.hidden = true;
    if (unread) unread.textContent = '';
    if (muteStatus) muteStatus.replaceChildren();
    document.getElementById('personal-background-status').textContent = '';
    document.getElementById('personal-external-status').textContent = '';
    status.textContent = 'Private notification information was cleared. Reload after signing in to the intended account and workspace.';
  }
  function when(value) { return window.mvTimeAbsolute ? window.mvTimeAbsolute(value) : new Date(value * 1000).toLocaleString(); }
  function renderMutes() {
    const container = document.getElementById('notification-mutes'); container.replaceChildren();
    Object.entries(mutes).forEach(function ([id, until]) {
      const row = document.createElement('p');
      const task = (snapshot.tasks || []).find(function (item) { return String(item.id) === id; });
      const label = document.createElement('span'); label.textContent = (task ? task.title : 'Unavailable task') + ': muted until ' + when(until) + ' ';
      const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'btn btn--ghost'; remove.textContent = 'Remove mute';
      remove.addEventListener('click', function () { delete mutes[id]; dirty = true; renderMutes(); });
      row.append(label, remove); container.append(row);
    });
    // Alerts muted by agent from the alert itself; removing one here undoes it.
    Object.entries(agentMutes).forEach(function ([agent, until]) {
      const row = document.createElement('p');
      const label = document.createElement('span'); label.textContent = 'Alerts from the ' + agent.replace(/[_-]/g, ' ') + ' agent: muted until ' + when(until) + ' ';
      const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'btn btn--ghost'; remove.textContent = 'Remove mute';
      remove.addEventListener('click', function () { delete agentMutes[agent]; dirty = true; renderMutes(); });
      row.append(label, remove); container.append(row);
    });
  }
  // Why, what is needed and by when (NOT-1). A question has no deadline: its task waits.
  function dueText(item) {
    if (typeof item.due_at === 'number') {
      const relative = window.mvTimeRelative ? window.mvTimeRelative(item.due_at) : '';
      return item.due_label + ' ' + when(item.due_at) + (relative ? ' (' + relative + ')' : '');
    }
    const asked = typeof item.waiting_since === 'number' && window.mvTimeRelative ? window.mvTimeRelative(item.waiting_since) : '';
    return item.no_due + (asked ? '. Asked ' + asked : '');
  }
  function muteButton(item, scope, text) {
    const button = document.createElement('button'); button.type = 'button'; button.className = 'btn btn--ghost';
    button.textContent = text; button.setAttribute('aria-label', text + ': ' + item.title);
    button.dataset.alertId = item.id + '-mute-' + scope;
    button.addEventListener('click', function () { request('/api/v1/notifications/personal/mute', {context:snapshot.context, item_id:item.id, scope:scope}); });
    return button;
  }
  // A task waiting on your answer can be stopped from its alert in one action.
  function stopButton(item) {
    const button = document.createElement('button'); button.type = 'button'; button.className = 'btn btn--danger btn--ghost';
    button.textContent = 'Stop task'; button.setAttribute('aria-label', 'Stop task: ' + item.title);
    button.dataset.alertId = item.id + '-stop';
    button.addEventListener('click', async function () {
      if (busy) return;
      button.disabled = true;
      try {
        const response = await fetch('/api/v1/goals/' + Number(item.goal_id) + '/cancel', {method:'POST', credentials:'same-origin'});
        if (!response.ok) throw response;
        if (muteStatus) muteStatus.textContent = 'Task stopped. Open it to see what was done and to resume or try again.';
        request('/api/v1/notifications/personal');
      } catch (failure) {
        button.disabled = false;
        error.textContent = window.mvErrorText ? window.mvErrorText(failure, 'stop the task') : 'Could not stop the task. Try again.';
        error.hidden = false;
      }
    });
    return button;
  }
  function showMuted(muted) {
    if (!muteStatus) return;
    muteStatus.replaceChildren();
    const what = muted.scope === 'agent' ? 'alerts from the ' + muted.label + ' agent' : 'alerts for ' + muted.label;
    const text = document.createElement('span'); text.textContent = 'Muted ' + what + ' until ' + when(muted.until) + '. ';
    const undo = document.createElement('button'); undo.type = 'button'; undo.className = 'btn btn--ghost'; undo.textContent = 'Undo';
    undo.addEventListener('click', function () {
      muteStatus.replaceChildren();
      request('/api/v1/notifications/personal/unmute', {context:snapshot.context, scope:muted.scope, key:muted.key});
    });
    muteStatus.append(text, undo); undo.focus({preventScroll:true});
  }
  function alertRow(item) {
    const row = document.createElement('article');
    row.className = 'personal-alert';
    const content = document.createElement('div');
    const heading = document.createElement('h3');
    const link = document.createElement('a');
    link.href = item.href;
    const title = document.createElement('bdi');
    title.textContent = item.title;
    link.append(title);
    link.dataset.alertId = item.id + '-link';
    heading.append(link);

    const overview = document.createElement('p');
    overview.className = 'personal-alert__status';
    const label = document.createElement('span');
    label.className = 'badge ' + (badgeStyles.get(item.category) || 'idle');
    label.textContent = item.label;
    overview.append(label);
    if (!item.seen_at) {
      const dot = document.createElement('span');
      dot.className = 'personal-alert__unread-dot';
      dot.setAttribute('aria-hidden', 'true');
      const seenState = document.createElement('span');
      seenState.className = 'sr-only';
      seenState.textContent = 'Unread';
      overview.append(dot, seenState);
    }
    const at = item.occurred_at ?? item.created_at;
    const timestamp = new Date(at * 1000);
    if (typeof at === 'number' && Number.isFinite(timestamp.getTime())) {
      const time = document.createElement('time');
      time.dateTime = timestamp.toISOString();
      time.title = when(at);
      time.textContent = window.mvTimeRelative ? window.mvTimeRelative(at) : time.title;
      overview.append(time);
    }
    const next = document.createElement('p');
    next.className = 'personal-alert__next';
    next.textContent = item.action + '. ' + dueText(item) + '.';
    const why = document.createElement('p');
    why.className = 'personal-alert__why';
    why.textContent = item.reason;
    content.append(heading, overview);
    const urgent = attention.has(item.category) || typeof item.due_at === 'number';
    if (urgent) content.append(next);
    row.append(content);
    const menu = document.createElement('details');
    menu.className = 'personal-alert__menu';
    menu.dataset.alertMenu = item.id;
    const summary = document.createElement('summary');
    summary.textContent = 'Options';
    summary.setAttribute('aria-label', 'Options for ' + item.title);
    summary.dataset.alertId = item.id + '-options';
    const actions = document.createElement('div');
    actions.className = 'personal-alert__actions';
    if (!urgent) actions.append(next);
    actions.append(why);
    if (!item.seen_at) {
      const seen = document.createElement('button');
      seen.type = 'button';
      seen.className = 'btn btn--ghost';
      seen.textContent = 'Mark seen';
      seen.setAttribute('aria-label', 'Mark seen: ' + item.title);
      seen.dataset.alertId = item.id;
      seen.addEventListener('click', function () {
        request('/api/v1/notifications/personal/seen', {context: snapshot.context, item_id: item.id});
      });
      actions.append(seen);
    }
    if (item.goal_id && item.category === 'needs-decision' && item.can_stop !== false) actions.append(stopButton(item));
    if (item.goal_id) actions.append(muteButton(item, 'task', 'Mute this task'));
    if (item.agent) actions.append(muteButton(item, 'agent', 'Mute alerts from this agent'));
    menu.append(summary, actions);
    row.append(menu);
    return row;
  }
  function renderAlerts(alerts) {
    const restoreId = document.activeElement?.dataset?.alertId;
    const opened = new Set(Array.from(items.querySelectorAll('[data-alert-menu][open]'), menu => menu.dataset.alertMenu));
    const waiting = alerts.filter(item => attention.has(item.category));
    const recent = alerts.filter(item => !attention.has(item.category));
    const unseen = alerts.filter(item => !item.seen_at).length;
    if (jumpAttention) jumpAttention.hidden = !waiting.length;
    if (jumpRecent) jumpRecent.hidden = !recent.length;
    if (unread) unread.textContent = unseen ? unseen + ' unread' : '';
    items.replaceChildren();
    if (!alerts.length) {
      const empty = document.createElement('p');
      empty.textContent = 'No notifications yet. Task updates appear here when work needs your attention or finishes.';
      items.append(empty);
      return;
    }
    const groups = [
      ['notifications-attention', 'Needs attention', waiting],
      ['notifications-recent', 'Recent activity', recent],
    ];
    groups.forEach(function ([id, title, rows]) {
      if (!rows.length) return;
      const group = document.createElement('section');
      group.className = 'notification-inbox__group';
      const heading = document.createElement('h2');
      heading.id = id;
      heading.tabIndex = -1;
      heading.dataset.alertId = id;
      heading.textContent = title;
      group.append(heading, ...rows.map(alertRow));
      items.append(group);
    });
    items.querySelectorAll('[data-alert-menu]').forEach(function (menu) {
      if (opened.has(menu.dataset.alertMenu)) menu.open = true;
    });
    if (restoreId) {
      const target = Array.from(items.querySelectorAll('[data-alert-id]')).find(function (element) {
        return element.dataset.alertId === restoreId || element.dataset.alertId === restoreId + '-link';
      });
      if (target) target.focus({preventScroll: true});
    }
  }
  function render(state, reset) {
    if (snapshot && snapshot.context !== state.context) {
      clearPrivate();
      throw new Error('Your account or workspace changed. Reload this page before continuing.');
    }
    snapshot = state;
    document.dispatchEvent(new CustomEvent('lightwork:personal-notifications-state', {detail: state}));
    const openPreferences = form.hidden && location.hash === '#notification-preferences';
    form.hidden = false;
    const delivery = state.private_delivery || {note:'Private delivery is unavailable. Refresh the page and try again.', channels:[]};
    document.getElementById('personal-external-status').textContent = delivery.note + ' Service acceptance does not mean a message was seen.';
    const selected = dirty && !reset ? Array.from(form.querySelectorAll('[name="external_link"]:checked')).map(function (node) { return node.value; }) : (state.preferences.external_links || []);
    const destinations = document.getElementById('personal-external-links'), receipts = document.getElementById('personal-delivery-receipts');
    destinations.replaceChildren(); receipts.replaceChildren();
    delivery.channels.forEach(function (channel) {
      const label = document.createElement('label'), input = document.createElement('input');
      input.type = 'checkbox'; input.name = 'external_link'; input.value = channel.id; input.checked = selected.includes(channel.id);
      // Keep an existing choice removable even while organization policy is off.
      input.disabled = !channel.available && !input.checked;
      label.append(input, document.createTextNode(' ' + channel.channel + ' — ' + channel.sender_id + (channel.reason ? ': ' + channel.reason : '')));
      destinations.append(label);
      (channel.receipts || []).forEach(function (receipt) {
        const row = document.createElement('p'); row.textContent = channel.channel + ': ' + receipt.message + ' (' + (window.mvTimeAbsolute ? window.mvTimeAbsolute(receipt.at) : new Date(receipt.at * 1000).toLocaleString()) + ')'; receipts.append(row);
      });
    });
    if (!delivery.channels.length) { const note = document.createElement('p'); note.textContent = 'No verified private channel is available. You can keep using this inbox.'; destinations.append(note); }
    const observed = state.background && state.background.last_observed_at;
    document.getElementById('personal-background-status').textContent = state.background_enabled
      ? 'Background observation is enabled while the dashboard runs. ' + (observed ? 'Last completed observation: ' + (window.mvTimeAbsolute ? window.mvTimeAbsolute(observed) : new Date(observed * 1000).toLocaleString()) + '.' : 'No completed background observation yet.')
      : 'Background observation is disabled. This inbox observes changes while its page is open and catches up when you return.';
    status.textContent = state.delivery_note + (state.partial ? ' Some sources could not be checked completely. Refresh your inbox.' : '') + ' Last checked ' + (window.mvTimeAbsolute ? window.mvTimeAbsolute(state.checked_at) : new Date(state.checked_at * 1000).toLocaleTimeString());
    renderAlerts(state.items);
    if (!dirty || reset) {
      dirty = false; editSnapshot = state;
      scalar.forEach(function (name) { form.elements[name].value = state.preferences[name]; });
      checks.forEach(function (name) { form.elements[name].checked = state.preferences[name]; });
      form.querySelectorAll('[name="event"]').forEach(function (element) { element.checked = state.preferences.events.includes(element.value); });
      const watches = document.getElementById('notification-project-watches'); watches.replaceChildren();
      state.projects.forEach(function (project) { const label = document.createElement('label'); const input = document.createElement('input'); input.type = 'checkbox'; input.name = 'project'; input.value = project.id; input.checked = state.preferences.projects.includes(project.id); label.append(input, document.createTextNode(' ' + project.name)); watches.append(label); });
      taskSelect.replaceChildren();
      state.tasks.forEach(function (task) { const option = document.createElement('option'); option.value = task.id; option.textContent = task.title; taskSelect.append(option); });
      mutes = Object.assign({}, state.preferences.muted_tasks); agentMutes = Object.assign({}, state.preferences.muted_agents || {}); renderMutes();
    }
    document.getElementById('personal-critical-policy').textContent = state.critical_allowed ? 'Organization policy permits this exception if you select it.' : 'Organization policy currently prevents personal alerts from bypassing quiet hours or digests.';
    if (openPreferences) focusPreferences();
  }
  function focusPreferences() {
    if (form.hidden) return;
    if (preferencesPanel) preferencesPanel.open = true;
    form.focus();
  }
  function setInboxBusy(value) {
    busy = value;
    refresh.disabled = value;
    form.querySelector('[type="submit"]').disabled = value;
    items.querySelectorAll('button').forEach(function (button) {
      if (value) button.setAttribute('aria-disabled', 'true');
      else button.removeAttribute('aria-disabled');
    });
  }
  async function request(url, body, reset) {
    if (busy) return;
    setInboxBusy(true);
    controller = new AbortController(); error.hidden = true;
    if (reset === true) saveStatus.textContent = 'Saving…';
    const timeout = setTimeout(function () { if (controller) controller.abort(); }, 20000);
    try {
      const response = await fetch(url, {method:body ? 'POST':'GET', credentials:'same-origin', signal:controller.signal, headers:body ? {'Content-Type':'application/json'}:{}, body:body ? JSON.stringify(body):undefined});
      let value; try { value = await response.json(); } catch (_) { throw new Error('Your inbox could not be read. Try refreshing.'); }
      if (!response.ok) {
        if (response.status === 401 || response.status === 403) clearPrivate();
        throw new Error(typeof value.detail === 'string' ? value.detail : 'Your inbox is unavailable. Refresh before trying again.');
      }
      render(value, reset); if (reset) saveStatus.textContent = reset === true ? 'Your personal notification preferences were saved.' : 'Saved preferences reloaded.';
      if (value.muted) showMuted(value.muted);
      if (value.unmuted && muteStatus) muteStatus.textContent = 'The mute was removed. Those alerts show again.';
    } catch (failure) {
      // Never leave an earlier "saved" beside the button after a failed save.
      if (reset === true) saveStatus.textContent = form.hidden ? 'Your preferences were not saved.' : 'Your preferences were not saved. Your changes are still here; try again.';
      if (failure.name !== 'AbortError' || !document.hidden) { error.textContent = failure.name === 'AbortError' ? 'The inbox request was interrupted. Refresh to check the latest state before saving again.' : failure.message; error.hidden = false; } }
    finally { clearTimeout(timeout); controller = null; setInboxBusy(false); }
  }
  form.addEventListener('input', function () { dirty = true; });
  form.addEventListener('change', function () { dirty = true; });
  form.addEventListener('submit', function (event) {
    event.preventDefault(); if (!editSnapshot || busy) return;
    const preferences = {muted_tasks:mutes, muted_agents:agentMutes, events:[], projects:[], external_links:[]};
    scalar.forEach(function (name) { preferences[name] = form.elements[name].value; });
    checks.forEach(function (name) { preferences[name] = form.elements[name].checked; });
    form.querySelectorAll('[name="event"]:checked').forEach(function (element) { preferences.events.push(element.value); });
    form.querySelectorAll('[name="project"]:checked').forEach(function (element) { preferences.projects.push(Number(element.value)); });
    form.querySelectorAll('[name="external_link"]:checked').forEach(function (element) { preferences.external_links.push(element.value); });
    request('/api/v1/notifications/personal/preferences', {context:editSnapshot.context, expected_revision:editSnapshot.revision, preferences:preferences}, true);
  });
  document.getElementById('notification-add-mute').addEventListener('click', function () {
    if (!taskSelect.value || !snapshot) return; mutes[taskSelect.value] = Date.now() / 1000 + Number(document.getElementById('notification-mute-duration').value); dirty = true; renderMutes();
  });
  refresh.addEventListener('click', function () { request('/api/v1/notifications/personal'); });
  document.querySelector('.notification-inbox__menu a[href="#notification-preferences"]')?.addEventListener('click', function (event) {
    event.currentTarget.closest('details').open = false;
    focusPreferences();
  });
  window.addEventListener('hashchange', function () {
    if (location.hash === '#notification-preferences') focusPreferences();
  });
  document.getElementById('notification-reload-preferences').addEventListener('click', async function () {
    if (busy) return;
    if (dirty && (!window.mvConfirm || !await window.mvConfirm('Discard this notification preference draft and reload the saved values?', {okText:'Discard draft and reload'}))) return;
    request('/api/v1/notifications/personal', null, 'reload');
  });
  function schedule() { clearInterval(timer); if (!document.hidden) { request('/api/v1/notifications/personal'); timer = setInterval(function () { request('/api/v1/notifications/personal'); }, 30000); } else if (controller) controller.abort(); }
  document.addEventListener('visibilitychange', schedule);
  window.addEventListener('pagehide', function () { clearInterval(timer); if (controller) controller.abort(); });
  window.addEventListener('pageshow', function (event) { if (event.persisted) schedule(); });
  schedule();
})();
