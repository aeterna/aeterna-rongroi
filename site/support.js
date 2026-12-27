// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The support page. It does nothing while the shop is closed, and contacts Tebex only after a buy button is pressed.
(function () {
  'use strict';
  var main = document.getElementById('support');
  if (!main) return;
  var PAGE = location.origin + location.pathname;
  var STORE_KEY = 'aeterna-support:' + location.pathname;
  var closed = main.querySelector('[data-support-closed]');
  var done = document.getElementById('support-done');
  var mode = new URLSearchParams(location.search || '').get('support');
  function clearStore() { try { sessionStorage.removeItem(STORE_KEY); } catch (e) {} }
  if (mode === 'done') {
    history.replaceState(null, '', PAGE);
    clearStore();
    if (closed) closed.hidden = true;
    if (done) {
      done.hidden = false;
      done.scrollIntoView({ block: 'center' });
      done.focus({ preventScroll: true });
    }
    return;
  }
  if (main.getAttribute('data-support-open') !== 'true') return;
  var API = 'https://headless.tebex.io/api/accounts/' + encodeURIComponent(main.getAttribute('data-token') || '');
  var BASKETS = 'https://headless.tebex.io/api/baskets/';
  var SOURCE = main.getAttribute('data-source') || '';
  var MSG_WAIT = main.getAttribute('data-msg-wait') || '';
  var MSG_FAIL = main.getAttribute('data-msg-fail') || '';
  var IDENT_RE = /^[a-z0-9]+-[a-f0-9]{40}$/;
  var PACK_RE = /^\d+$/;
  var status = document.getElementById('support-status');
  var buttons = Array.prototype.slice.call(main.querySelectorAll('button[data-pack]'));
  var packs = {};
  buttons.forEach(function (btn) { packs[btn.getAttribute('data-pack')] = true; });
  function setButtons(disabled) { buttons.forEach(function (btn) { btn.disabled = disabled; }); }
  function showStatus(text) {
    if (!status) return;
    status.textContent = text;
  }
  function store(ident, pack) {
    try {
      sessionStorage.setItem(STORE_KEY, JSON.stringify({ ident: ident, pack: pack }));
      return true;
    } catch (e) { return false; }
  }
  function loadStore() {
    try {
      var value = JSON.parse(sessionStorage.getItem(STORE_KEY) || 'null');
      if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
      if (typeof value.ident !== 'string' || !IDENT_RE.test(value.ident)) return null;
      if (typeof value.pack !== 'string' || !PACK_RE.test(value.pack)) return null;
      return Object.prototype.hasOwnProperty.call(packs, value.pack) ? value : null;
    } catch (e) { return null; }
  }
  function fail() {
    showStatus(MSG_FAIL);
    if (status) status.scrollIntoView({ block: 'center' });
    setButtons(false);
    clearStore();
  }
  function request(url, options) {
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, 15000);
    var opts = options || {};
    opts.signal = ctrl.signal;
    return Promise.resolve().then(function () { return fetch(url, opts); }).then(function (res) {
      if (!res || !res.ok) throw new Error('http');
      return res.json();
    }).then(function (body) { clearTimeout(timer); return body; }, function (err) {
      clearTimeout(timer);
      throw err;
    });
  }
  function allowedHost(host) {
    return ['tebex.io', 'cfx.re', 'fivem.net'].some(function (domain) {
      return host === domain || host.slice(-(domain.length + 1)) === '.' + domain;
    });
  }
  function safeRedirect(value) {
    if (typeof value !== 'string' || !value) return null;
    try {
      var url = new URL(value);
      if (url.protocol !== 'https:' || !allowedHost(url.hostname.toLowerCase())) return null;
      return url.href;
    } catch (e) { return null; }
  }
  function checkoutUrl(answer) {
    var url = answer && answer.data && answer.data.links && answer.data.links.checkout;
    return typeof url === 'string' && url ? url : '';
  }
  function finish(ident, pack) {
    var encoded = encodeURIComponent(ident);
    var url = API + '/baskets/' + encoded;
    return request(url, { method: 'GET' }).then(function (answer) {
      var data = answer && answer.data;
      if (!data || !Array.isArray(data.packages)) throw new Error('basket');
      if (data.packages.length === 0) {
        return request(BASKETS + encoded + '/packages', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ package_id: Number(pack), quantity: 1 })
        }).then(function (posted) {
          var checkout = checkoutUrl(posted);
          if (checkout) return checkout;
          return request(url, { method: 'GET' }).then(function (again) { return checkoutUrl(again); });
        });
      }
      data.packages.forEach(function (entry) {
        if (!entry || (typeof entry.id !== 'string' && typeof entry.id !== 'number')) throw new Error('package');
        if (String(entry.id) !== pack) throw new Error('package');
      });
      return checkoutUrl(answer);
    }).then(function (checkout) {
      var target = safeRedirect(checkout);
      if (!target) throw new Error('redirect');
      clearStore();
      location.replace(target);
    });
  }
  function start(pack) {
    if (typeof pack !== 'string' || !PACK_RE.test(pack)) { fail(); return; }
    setButtons(true);
    showStatus(MSG_WAIT);
    request(API + '/baskets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        complete_url: PAGE + '?support=done',
        cancel_url: PAGE,
        complete_auto_redirect: true,
        custom: { source: SOURCE }
      })
    }).then(function (json) {
      var ident = json && json.data && json.data.ident;
      if (typeof ident !== 'string' || !IDENT_RE.test(ident)) throw new Error('ident');
      if (!store(ident, pack)) throw new Error('store');
      var authUrl = API + '/baskets/' + encodeURIComponent(ident) + '/auth?returnUrl=' +
        encodeURIComponent(PAGE + '?support=return');
      return request(authUrl, { method: 'GET' }).then(function (auth) {
        var list = Array.isArray(auth) ? auth : (auth && Array.isArray(auth.data) ? auth.data : null);
        if (!list) throw new Error('auth');
        if (list.length === 0) return finish(ident, pack);
        var target = safeRedirect(list[0] && list[0].url);
        if (!target) throw new Error('redirect');
        location.assign(target);
      });
    }).catch(function () { fail(); });
  }

  if (closed) closed.hidden = true;
  setButtons(false);
  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () { start(btn.getAttribute('data-pack')); });
  });
  function onReturn() {
    history.replaceState(null, '', PAGE);
    var saved = loadStore();
    if (!saved) { fail(); return; }
    setButtons(true);
    showStatus(MSG_WAIT);
    if (status) status.scrollIntoView({ block: 'center' });
    finish(saved.ident, saved.pack).catch(function () { fail(); });
  }
  if (mode === 'return') onReturn();
  addEventListener('pageshow', function (event) {
    if (event && event.persisted) {
      setButtons(false);
      showStatus('');
    }
  });
})();
