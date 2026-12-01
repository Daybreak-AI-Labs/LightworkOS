// Decisions a run is waiting for, on the Approvals page. Each card shows the
// question, the options with what each one does, and the run's
// recommendation. Choosing an option sends it; the run then continues.
(function () {
  'use strict';
  var root = document.getElementById('decision-requests');
  if (!root || typeof window.mvFetchJSON !== 'function') return;
  var list = root.querySelector('[data-decision-list]');
  var goal = Number(root.dataset.goal) || null;
  var url = '/api/v1/decisions' + (goal ? '?goal_id=' + goal : '');
  var cards = new Map(), pending = false, paused = false, mayOperate = true, lastLoad = 0, reading = 0;
  var ended = false;
  var target = location.hash;
  var stateBox = document.getElementById('approvals-current-state');
  function count(n) { if (stateBox) stateBox.dataset.decisionCount = String(Math.max(0, n)); }
  var status = root.querySelector('[data-decision-status]');

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (text != null) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }

  function when(seconds) {
    try { return new Date(seconds * 1000).toLocaleString(); } catch (_) { return ''; }
  }

  function card(d) {
    var item = el('article', 'approval-item', null);
    item.id = 'decision-' + d.id;
    var head = el('div', 'approval-item__head', null);
    var title = el('h3', 'approval-item__title', d.question);
    title.id = 'decision-title-' + d.id;
    item.setAttribute('aria-labelledby', title.id);
    head.appendChild(title);
    head.appendChild(el('span', 'badge pending', d.area_label));
    item.appendChild(head);
    item.appendChild(el('p', null, 'Lightwork recommends option ' + d.recommended + '. ' + d.reason));
    item.appendChild(el('p', 'muted', 'Decide by ' + when(d.expires_at) + '. With no answer by then, the run stops without choosing.'));
    var form = el('form');
    var set = el('fieldset');
    set.appendChild(el('legend', null, 'Options'));
    d.options.forEach(function (o) {
      var row = el('div', 'decision-option', null);
      var input = el('input');
      input.type = 'radio'; input.name = 'decision-' + d.id; input.value = String(o.number);
      input.id = 'decision-' + d.id + '-option-' + o.number;
      input.required = true;
      if (!d.can_answer) input.disabled = true;
      var label = el('label');
      label.htmlFor = input.id;
      label.appendChild(el('strong', null, o.number + '. ' + o.label + (o.number === d.recommended ? ' (recommended)' : '')));
      label.appendChild(el('span', null, ' ' + o.effect));
      row.appendChild(input); row.appendChild(label);
      set.appendChild(row);
    });
    form.appendChild(set);
    var noteId = 'decision-' + d.id + '-note';
    var noteField = el('div', 'field decision-note', null);
    var noteLabel = el('label', null, 'Note for the run (optional)');
    noteLabel.htmlFor = noteId;
    var note = el('textarea', 'textarea', null);
    note.id = noteId; note.maxLength = 2000; note.rows = 3;
    if (!d.can_answer) note.disabled = true;
    noteField.appendChild(noteLabel); noteField.appendChild(note);
    form.appendChild(noteField);
    var actions = el('div', 'approval-actions', null);
    var send = el('button', 'btn btn--primary', 'Send my choice');
    send.type = 'submit';
    if (!d.can_answer) send.disabled = true;
    actions.appendChild(send);
    var copilot = el('button', 'btn btn--ghost', 'Review with Copilot');
    copilot.type = 'button';
    copilot.addEventListener('click', function () {
      document.dispatchEvent(new CustomEvent('lightwork:copilot-selection', {detail: {selection: {kind: 'decision', id: d.id}}}));
      var panel = document.getElementById('mv-copilot');
      var opener = document.getElementById('mv-copilot-fab');
      if (panel && panel.hidden && opener) opener.click();
      said.textContent = 'Copilot is reviewing this decision. Your choice still needs your confirmation.';
    });
    actions.appendChild(copilot);
    form.appendChild(actions);
    if (!d.can_answer && d.why_not) form.appendChild(el('p', 'muted', d.why_not));
    if (d.restart_note) form.appendChild(el('p', 'muted', d.restart_note));
    var said = el('p'); said.setAttribute('role', 'status');
    form.appendChild(said);
    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      if (paused || !mayOperate || send.disabled) return;
      var picked = form.querySelector('input[type=radio]:checked');
      if (!picked) { said.textContent = 'Choose one option first.'; return; }
      send.disabled = true;
      try {
        var result = await window.mvFetchJSON('/api/v1/decisions/' + d.id + '/answer', {
          method: 'POST', body: {option: Number(picked.value), note: note.value}, serverDetail: '',
          timeout: 15000}, 'send your choice');
        said.textContent = result.message;
        item.dataset.answered = '1';
        set.disabled = true; note.disabled = true;
        if (stateBox) count((parseInt(stateBox.dataset.decisionCount, 10) || 1) - 1);
        if (goal) {
          document.dispatchEvent(new CustomEvent('lightwork:task-decision-saved', {detail: {resumed: result.resumed === true}}));
        }
      } catch (error) {
        said.textContent = error.message;
        send.disabled = false;
      }
    });
    item.appendChild(form);
    return item;
  }

  function notify(waiting) {
    if (goal) document.dispatchEvent(new CustomEvent('lightwork:task-decisions', {detail: {waiting: waiting}}));
  }

  function clearCards() {
    reading++;
    cards.clear();
    list.replaceChildren();
    root.hidden = true;
    notify(false);
  }

  function focusTarget() {
    if (root.hidden || !/^#decision-[1-9][0-9]{0,14}$/.test(target)) return;
    var item = document.getElementById(target.slice(1));
    if (!item || !root.contains(item)) return;
    item.tabIndex = -1;
    item.scrollIntoView({block: 'center'});
    item.focus({preventScroll: true});
    target = '';
  }

  function syncCards(rows) {
    var visible = new Set();
    rows.forEach(function (d) {
      visible.add(d.id);
      var record = cards.get(d.id);
      var signature = JSON.stringify(d);
      if (record && record.signature === signature) return;
      var next = card(d);
      if (record) {
        var previous = record.element;
        var active = document.activeElement;
        var resumeFocus = previous.contains(active) ? active.id : '';
        // Keep typed notes and a choice only when the question and option text match.
        if (d.question === record.data.question && JSON.stringify(d.options) === JSON.stringify(record.data.options)) {
          next.querySelector('textarea').value = previous.querySelector('textarea').value;
          var picked = previous.querySelector('input[type=radio]:checked');
          next.querySelectorAll('input[type=radio]').forEach(function (option) {
            option.checked = !!picked && option.value === picked.value;
          });
        }
        previous.replaceWith(next);
        if (resumeFocus) document.getElementById(resumeFocus)?.focus({preventScroll: true});
      } else {
        list.appendChild(next);
      }
      cards.set(d.id, {element: next, signature: signature, data: d});
    });
    cards.forEach(function (record, id) {
      if (!visible.has(id)) {
        record.element.remove();
        cards.delete(id);
      }
    });
    root.hidden = paused || !rows.length;
    count(rows.length);
    notify(!!rows.length);
    focusTarget();
  }

  async function load(force) {
    if (pending || paused || ended || !mayOperate || (!force && Date.now() - lastLoad < 2000)) return;
    pending = true;
    lastLoad = Date.now();
    var ticket = reading;
    try {
      var data = await window.mvFetchJSON(url, {cache: 'no-store', timeout: 15000,
        onAccess: clearCards, accessStatuses: [401, 403, 404]}, 'load decisions');
      if (ticket !== reading || paused || !mayOperate) return;
      var rows = (data?.decisions || []).filter(function (d) { return goal === null || d.goal_id === goal; });
      status.textContent = '';
      syncCards(rows);
    } catch (error) {
      if (ticket === reading && !paused && mayOperate) {
        root.hidden = !!goal && !cards.size;
        status.textContent = 'Could not refresh decisions. Check Approvals or wait for the next update.';
      }
    } finally { pending = false; }
  }
  window.addEventListener('hashchange', function () { target = location.hash; focusTarget(); });
  if (goal) {
    document.addEventListener('lightwork:task-projection', function (event) {
      ended = ['done', 'completed', 'cancelled', 'failed', 'error'].includes(event.detail.status);
      if (ended && (cards.size || pending)) clearCards();
      else if (!ended && !document.hidden) load();
    });
    document.addEventListener('lightwork:task-stop-pending', function (event) {
      paused = event.detail.pending;
      if (paused) reading++;
      root.hidden = true;
      if (!paused) load(true);
    });
    document.addEventListener('lightwork:task-access-lost', function () { mayOperate = false; clearCards(); });
    document.addEventListener('lightwork:task-authority', function (event) {
      if (mayOperate === event.detail.canOperate) return;
      mayOperate = event.detail.canOperate;
      if (mayOperate) load(true);
      else clearCards();
    });
    document.addEventListener('visibilitychange', function () { if (!document.hidden) load(true); });
    window.addEventListener('pagehide', function () { reading++; });
    window.addEventListener('pageshow', function (event) { if (event.persisted) load(true); });
    setInterval(function () { if (!document.hidden) load(); }, 5000);
  }
  load(true);
})();
