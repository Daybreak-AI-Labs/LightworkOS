// Review and remove selected files without clearing the rest of a draft.
(function () {
  'use strict';
  function text(source, values) { return window.LightworkI18n ? window.LightworkI18n.text(source, values) : source.replace(/\{(\w+)\}/g, function (_, key) { return (values || {})[key] === undefined ? '{' + key + '}' : values[key]; }); }
  function copy(node, source, values) { if (window.LightworkI18n) window.LightworkI18n.set(node, source, values); else node.textContent = text(source, values); }
  function product(source, values) { var node = document.createElement('span'); copy(node, source, values); return node; }
  function user(value) { var node = document.createElement('bdi'); node.lang = 'und'; node.dir = 'auto'; node.dataset.userContent = ''; node.textContent = value; return node; }
  [['attach-input', 'attach-btn'], ['reply-files', 'reply-attach']].forEach(function ([id, triggerId]) {
    var input = document.getElementById(id);
    var form = input && input.form;
    if (!form) return;

    var host = form.querySelector('[data-selected-files]');
    if (!host) {
      host = document.createElement('div');
      input.before(host);
    }
    host.classList.add('file-selection');
    var list = document.createElement('ul');
    list.className = 'file-selection__list';
    list.setAttribute('aria-label', text('Files selected for this message'));
    list.lang = window.LightworkI18n ? window.LightworkI18n.languageFor('Files selected for this message') : 'en';
    var status = document.createElement('p');
    status.className = 'file-selection__status';
    status.setAttribute('role', 'status');
    var clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'btn btn--ghost file-selection__clear';
    copy(clear, 'Remove all selected files');
    host.append(list, clear, status);
    var trigger = document.getElementById(triggerId);
    var picker = input.cloneNode(false);
    picker.removeAttribute('name');
    picker.removeAttribute('id');
    picker.setAttribute('aria-hidden', 'true');
    picker.hidden = true;
    input.after(picker);

    function notify() { input.dispatchEvent(new Event('change', {bubbles: true})); }

    function append(files) {
      if (input.matches(':disabled') || !files.length) return;
      try {
        var transfer = new DataTransfer();
        Array.from(input.files).concat(Array.from(files)).forEach(function (file) { transfer.items.add(file); });
        input.files = transfer.files;
        notify();
      } catch (_) {
        copy(status, 'This browser could not add those files. To add more, remove the current selection and choose the files together.');
      }
    }

    if (trigger) trigger.addEventListener('click', function () {
      if (input.matches(':disabled')) return;
      if (!input.files.length) input.click();
      else {
        picker.disabled = false;
        picker.click();
      }
    });
    picker.addEventListener('change', function () {
      append(picker.files);
      picker.value = '';
    });
    ['dragover', 'dragenter'].forEach(function (type) {
      form.addEventListener(type, function (event) {
        if (!input.matches(':disabled') && event.dataTransfer && Array.from(event.dataTransfer.types).includes('Files')) {
          event.preventDefault();
          form.classList.add('chat-file-drop');
        }
      });
    });
    form.addEventListener('dragleave', function () { form.classList.remove('chat-file-drop'); });
    form.addEventListener('drop', function (event) {
      form.classList.remove('chat-file-drop');
      if (!event.dataTransfer || !event.dataTransfer.files.length) return;
      event.preventDefault();
      append(event.dataTransfer.files);
    });
    form.addEventListener('paste', function (event) {
      if (event.clipboardData) append(event.clipboardData.files);
    });

    function selectionChanged(index) {
      notify();
      var remaining = list.querySelectorAll('button');
      var next = remaining[Math.min(index, remaining.length - 1)] || trigger;
      if (next) next.focus();
    }

    function remove(index) {
      if (input.matches(':disabled')) return;
      try {
        if (input.files.length === 1) {
          input.value = '';
        } else {
          var transfer = new DataTransfer();
          Array.from(input.files).forEach(function (file, i) { if (i !== index) transfer.items.add(file); });
          input.files = transfer.files;
        }
      } catch (_) {
        copy(status, 'This browser cannot remove one file. Choose Remove all selected files, then select the files to keep.');
        return;
      }
      selectionChanged(index);
    }

    function render() {
      list.replaceChildren();
      status.textContent = '';
      host.hidden = !input.files.length;
      clear.hidden = input.files.length < 2;
      var seen = new Set();
      Array.from(input.files).forEach(function (file, index) {
        var row = document.createElement('li');
        row.className = 'file-selection__item';
        var key = file.name + ':' + file.size + ':' + file.lastModified;
        var size = window.LightworkI18n ? window.LightworkI18n.number(Math.ceil(file.size / 1024), {style: 'unit', unit: 'kilobyte', unitDisplay: 'short'}) : Math.ceil(file.size / 1024) + ' KB';
        var name = user(file.name);
        name.className = 'file-selection__name';
        var meta = document.createElement('span');
        meta.className = 'file-selection__meta';
        meta.append(file.type ? user(file.type) : product('Unknown type'), ' · ', size);
        if (seen.has(key)) meta.append(' · ', product('Possible duplicate'));
        seen.add(key);
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn--ghost file-selection__remove';
        copy(button, 'Remove');
        button.setAttribute('aria-label', text('Remove {file}', {file: file.name}));
        button.addEventListener('click', function () { remove(index); });
        row.append(name, meta, button);
        list.append(row);
      });
      if (input.files.length > 128) copy(status, 'Choose at most 128 files. The server checks file type, size and workspace limits before admission.');
    }

    clear.addEventListener('click', function () {
      if (input.matches(':disabled')) return;
      input.value = '';
      selectionChanged(0);
    });
    input.addEventListener('change', render);
    form.addEventListener('reset', function () { window.setTimeout(render, 0); });
    window.addEventListener('lightwork:composer-sent', function (event) {
      if (!event.detail || !event.detail.form || event.detail.form === form) render();
    });
    render();
  });
}());
