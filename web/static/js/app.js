// hsadmin: the few behaviours htmx does not cover. Loaded as a file
// because the Content-Security-Policy forbids inline scripts.
(function () {
  'use strict';

  // <button data-copy="id"> copies the value of the element with that id.
  document.addEventListener('click', function (ev) {
    var btn = ev.target.closest('[data-copy]');
    if (!btn) return;
    var el = document.getElementById(btn.getAttribute('data-copy'));
    if (!el) return;
    var text = 'value' in el ? el.value : el.textContent;
    var label = btn.textContent;
    var root = document.documentElement;
    var done = function (msg) {
      btn.textContent = msg;
      setTimeout(function () { btn.textContent = label; }, 2000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(root.getAttribute('data-copied')); }, function () {
        if (el.select) el.select();
        done(root.getAttribute('data-select-copy'));
      });
    } else if (el.select) {
      el.select();
      done(root.getAttribute('data-select-copy'));
    }
  });

  // Suggestion buttons (.suggest button[data-value]) add their value as a
  // new line to the list field of the same .tab-field. A field with
  // data-single takes one value: it is replaced.
  document.addEventListener('click', function (ev) {
    var btn = ev.target.closest('.suggest button[data-value]');
    if (!btn) return;
    var field = btn.closest('.tab-field');
    var ta = field && field.querySelector('textarea, input.form-control');
    if (!ta) return;
    var value = btn.getAttribute('data-value');
    if (ta.hasAttribute('data-single')) {
      ta.value = value;
      ta.focus();
      return;
    }
    // A textarea holds one entry per line, an input entries separated by spaces.
    var multi = ta.tagName === 'TEXTAREA';
    var items = ta.value.split(multi ? '\n' : /\s+/).map(function (l) { return l.trim(); }).filter(Boolean);
    if (items.indexOf(value) < 0) items.push(value);
    ta.value = multi ? items.join('\n') + '\n' : items.join(' ');
    ta.focus();
    ta.setSelectionRange(ta.value.length, ta.value.length);
  });

  // <textarea data-editor="hujson"> becomes a CodeMirror editor. The
  // textarea stays the form field: every change is copied back into it, so
  // htmx sends the current text. data-error-line marks a syntax error.
  function initEditors(root) {
    if (typeof CodeMirror === 'undefined') return;
    var areas = root.querySelectorAll ? root.querySelectorAll('textarea[data-editor="hujson"]') : [];
    Array.prototype.forEach.call(areas, function (ta) {
      if (ta.hasAttribute('data-editor-ready')) return;
      ta.setAttribute('data-editor-ready', '');
      var cm = CodeMirror.fromTextArea(ta, {
        mode: { name: 'javascript', json: true },
        lineNumbers: true,
        matchBrackets: true,
        indentUnit: 2,
        tabSize: 2,
        indentWithTabs: false,
        // Tab indents; Esc then Tab leaves the editor (keyboard users).
        extraKeys: { Esc: function (c) { c.getInputField().blur(); } }
      });
      cm.on('change', function () { cm.save(); ta.form && ta.form.setAttribute('data-dirty', ''); });
      if (ta.classList.contains('is-invalid')) cm.getWrapperElement().classList.add('is-invalid');
      var line = parseInt(ta.getAttribute('data-error-line'), 10);
      if (line > 0 && line <= cm.lineCount()) {
        cm.addLineClass(line - 1, 'background', 'cm-error-line');
        cm.setCursor({ line: line - 1, ch: 0 });
        cm.scrollIntoView({ line: line - 1, ch: 0 }, 120);
      }
    });
  }
  // Before a swap htmx clones the page for its history cache (even with
  // historyCacheSize 0). Cloning copies the style attributes CodeMirror set
  // through the CSSOM, which the CSP then reports as inline styles. The page
  // is about to be replaced anyway: turn the editors back into textareas.
  document.addEventListener('htmx:beforeHistorySave', function (ev) {
    var root = (ev.detail && ev.detail.historyElt) || document.body;
    Array.prototype.forEach.call(root.querySelectorAll('.CodeMirror'), function (w) {
      if (w.CodeMirror) w.CodeMirror.toTextArea();
    });
    Array.prototype.forEach.call(root.querySelectorAll('[style]'), function (el) {
      el.removeAttribute('style');
    });
  });

  if (window.htmx) {
    htmx.onLoad(initEditors);
  } else {
    document.addEventListener('DOMContentLoaded', function () { initEditors(document); });
  }

  // Without a connection to headscale nothing can be changed: lock the
  // forms and buttons of live pages, and unlock them when it is back. The
  // server sends the state with the header status (data-conn), on every
  // page and over SSE. What was typed stays. Settings are never locked.
  var lastConn = '';
  function syncConn() {
    var mark = document.querySelector('#status [data-conn]');
    var main = document.querySelector('main[data-live]');
    if (!mark || !main) return;
    var conn = mark.getAttribute('data-conn');
    var back = conn === 'up' && lastConn && lastConn !== 'up';
    lastConn = conn;
    if (back && main.hasAttribute('data-retry')) {
      window.location.reload(); // the page has no data yet
      return;
    }
    var locked = conn !== 'up';
    var banner = document.getElementById('conn-banner');
    if (banner) banner.hidden = conn !== 'down';
    var each = function (sel, fn) { Array.prototype.forEach.call(main.querySelectorAll(sel), fn); };
    if (locked) {
      each('form[method="post"] :is(button, input, select, textarea), .suggest button', function (el) {
        if (el.disabled) return;
        el.disabled = true;
        el.setAttribute('data-conn-locked', '');
      });
      each('a.btn:not(.disabled)', function (el) {
        el.classList.add('disabled');
        el.setAttribute('aria-disabled', 'true');
        el.setAttribute('tabindex', '-1');
        el.setAttribute('data-conn-locked', '');
      });
    } else {
      each('[data-conn-locked]', function (el) {
        el.removeAttribute('data-conn-locked');
        if (el.tagName === 'A') {
          el.classList.remove('disabled');
          el.removeAttribute('aria-disabled');
          el.removeAttribute('tabindex');
        } else {
          el.disabled = false;
        }
      });
    }
    each('.CodeMirror', function (w) {
      if (!w.CodeMirror) return;
      w.CodeMirror.setOption('readOnly', locked);
      w.classList.toggle('is-locked', locked);
    });
  }
  if (window.htmx) {
    htmx.onLoad(syncConn); // after initEditors; also runs for SSE swaps
    // htmx enables a form's buttons again when its request ends.
    document.addEventListener('htmx:afterRequest', function () { setTimeout(syncConn, 0); });
  }

  // The placeholder page (loading.html) could not load the page, e.g.
  // because hsadmin itself is not reachable: load it as a whole instead of
  // leaving the grey boxes.
  var loadFailed = function (ev) {
    var elt = ev.detail && ev.detail.elt;
    if (elt && elt.id === 'page-load') window.location.reload();
  };
  document.addEventListener('htmx:sendError', loadFailed);
  document.addEventListener('htmx:responseError', loadFailed);

  // Leaving the text editor with unsaved edits asks first: for links and
  // boosted navigation (htmx), and for closing or reloading the tab. Sending
  // the form itself is not leaving.
  function dirtyForm() {
    var f = document.getElementById('policy-form');
    return f && f.hasAttribute('data-dirty') ? f : null;
  }
  var leaving = false;
  document.addEventListener('submit', function (ev) {
    if (ev.target.id === 'policy-form') leaving = true;
  }, true);
  document.addEventListener('htmx:confirm', function (ev) {
    var elt = ev.detail && ev.detail.elt;
    if (!dirtyForm() || leaving || (elt && elt.closest && elt.closest('#policy-form'))) return;
    if (!window.confirm(document.documentElement.getAttribute('data-leave-unsaved'))) {
      ev.preventDefault();
    }
  });
  document.addEventListener('htmx:afterSettle', function () { leaving = false; });
  window.addEventListener('beforeunload', function (ev) {
    if (dirtyForm() && !leaving) {
      ev.preventDefault();
      ev.returnValue = '';
    }
  });

  // Read-only fields with class select-all select their text on focus.
  document.addEventListener('focusin', function (ev) {
    if (ev.target.classList && ev.target.classList.contains('select-all') && ev.target.select) {
      ev.target.select();
    }
  });
})();
