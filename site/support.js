// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The support page. It does nothing while the shop is closed, and contacts Tebex only after a buy button is pressed.
(function () {
  'use strict';
  var main = document.getElementById('support');
  if (!main) return;
  var PATH = location.pathname.replace(/index\.html$/, '');
  var PAGE = location.origin + PATH;
  var STORE_KEY = 'aeterna-support:' + PATH;
  var LOGIN_KEY = STORE_KEY + ':login';
  var DONE_KEY = STORE_KEY + ':done';
  var IDENT_RE = /^[a-z0-9]+-[a-f0-9]{40}$/;
  var PACK_RE = /^\d+$/;
  var CLAIM_RE = /^s1\.\d{15,22}\.\d{10}\.[A-Za-z0-9_-]{43}$/;
  var closed = main.querySelector('[data-support-closed]');
  var done = document.getElementById('support-done');
  var hash = location.hash || '';
  var loginParams = hash.indexOf('#support=') === 0 ? new URLSearchParams(hash.slice(1)) : null;
  if (loginParams) history.replaceState(null, '', PAGE);
  var mode = new URLSearchParams(location.search || '').get('support');
  var buttons = Array.prototype.slice.call(main.querySelectorAll('button[data-pack]'));
  var packs = {};
  buttons.forEach(function (btn) { packs[btn.getAttribute('data-pack')] = true; });
  function clearStore() { try { sessionStorage.removeItem(STORE_KEY); } catch (e) {} }
  function takeDone() {
    var value = null;
    try { value = sessionStorage.getItem(DONE_KEY); } catch (e) {}
    try { sessionStorage.removeItem(DONE_KEY); } catch (e) {}
    return typeof value === 'string' ? value : null;
  }
  function saveDone(name) { try { sessionStorage.setItem(DONE_KEY, name); } catch (e) {} }
  if (mode === 'done') {
    history.replaceState(null, '', PAGE);
    var doneDiscord = takeDone();
    clearStore();
    if (closed) closed.hidden = true;
    if (done) {
      done.hidden = false;
      var doneRole = done.querySelector('[data-done-role]');
      var donePlain = done.querySelector('[data-done-plain]');
      var doneName = done.querySelector('[data-done-name]');
      if (doneDiscord !== null) {
        if (doneName) doneName.textContent = doneDiscord;
        if (doneRole) doneRole.hidden = false;
        if (donePlain) donePlain.hidden = true;
      } else {
        if (doneRole) doneRole.hidden = true;
        if (donePlain) donePlain.hidden = false;
      }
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
  var MSG_ROLE = main.getAttribute('data-msg-role') || '';
  var MSG_CANCEL = main.getAttribute('data-msg-cancel') || '';
  var MSG_LOGIN_FAIL = main.getAttribute('data-msg-login-fail') || '';
  var MSG_LOST = main.getAttribute('data-msg-lost') || '';
  var LOGIN = main.getAttribute('data-login') || '';
  var PAGE_ID = main.getAttribute('data-page') || '';
  var status = document.getElementById('support-status');
  var dialog = document.getElementById('support-ask');
  var listingBox = dialog && dialog.querySelector('[data-ask-listing]');
  var linkBox = dialog && dialog.querySelector('[data-ask-link]');
  var nameInput = dialog && dialog.querySelector('[name="listing-name"]');
  var linkInput = dialog && dialog.querySelector('[name="listing-link"]');
  var linkError = dialog && dialog.querySelector('[data-ask-link-error]');
  var ask = null;
  function setButtons(disabled) { buttons.forEach(function (btn) { btn.disabled = disabled; }); }
  function showStatus(text) {
    if (!status) return;
    status.textContent = text;
  }
  function store(ident, pack, discord) {
    try {
      var entry = { ident: ident, pack: pack };
      if (typeof discord === 'string') entry.discord = discord;
      sessionStorage.setItem(STORE_KEY, JSON.stringify(entry));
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
  function showMessage(text) {
    showStatus(text);
    if (status) status.scrollIntoView({ block: 'center' });
  }
  function fail() {
    showMessage(MSG_FAIL);
    setButtons(false);
    clearStore();
  }
  function cleanLink(value) {
    var text = typeof value === 'string' ? value.trim() : '';
    if (!text) return '';
    try {
      var url = new URL(text);
      if (url.protocol !== 'https:' || !url.hostname) return '';
      return text;
    } catch (e) { return ''; }
  }
  function clearLinkError() {
    if (linkError) linkError.hidden = true;
    if (linkInput) {
      linkInput.removeAttribute('aria-invalid');
      linkInput.removeAttribute('aria-describedby');
    }
  }
  function showLinkError() {
    if (linkError) linkError.hidden = false;
    if (linkInput) {
      linkInput.setAttribute('aria-invalid', 'true');
      linkInput.setAttribute('aria-describedby', 'listing-link-error');
      linkInput.focus();
    }
  }
  function askLinkValue() {
    if (!askLink() || !linkInput) return { ok: true, link: '' };
    var raw = typeof linkInput.value === 'string' ? linkInput.value.trim() : '';
    if (!raw) return { ok: true, link: '' };
    var link = cleanLink(raw);
    return { ok: link !== '', link: link };
  }
  function cleanName(value) {
    return typeof value === 'string' ? value.trim() : '';
  }
  function randomToken() {
    var bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    var out = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += chars[b0 >> 2] + chars[((b0 & 3) << 4) | (b1 >> 4)];
      if (i + 1 < bytes.length) out += chars[((b1 & 15) << 2) | (b2 >> 6)];
      if (i + 2 < bytes.length) out += chars[b2 & 63];
    }
    return out;
  }
  function loginBase() {
    if (!LOGIN) return '';
    try {
      var url = new URL(LOGIN);
      return url.protocol === 'https:' && url.hostname ? LOGIN : '';
    } catch (e) { return ''; }
  }
  function loadLogin() {
    try {
      var value = JSON.parse(sessionStorage.getItem(LOGIN_KEY) || 'null');
      if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
      if (typeof value.n !== 'string' || !value.n) return null;
      if (typeof value.pack !== 'string' || !PACK_RE.test(value.pack)) return null;
      if (!Object.prototype.hasOwnProperty.call(packs, value.pack)) return null;
      if (typeof value.name !== 'string' || typeof value.link !== 'string') return null;
      return value;
    } catch (e) { return null; }
  }
  function askListing() { return ask && (ask.listing === 'name' || ask.listing === 'server'); }
  function askLink() { return ask && ask.listing === 'server'; }
  function closeAsk() {
    if (dialog && typeof dialog.close === 'function') dialog.close();
  }
  function openAsk(btn) {
    var listing = btn.getAttribute('data-listing') || '';
    ask = { pack: btn.getAttribute('data-pack'), listing: listing };
    if (listingBox) listingBox.hidden = !(listing === 'name' || listing === 'server');
    if (linkBox) linkBox.hidden = listing !== 'server';
    if (nameInput) nameInput.value = '';
    if (linkInput) linkInput.value = '';
    clearLinkError();
    if (dialog && typeof dialog.showModal === 'function') dialog.showModal();
  }
  function pay() {
    if (!ask) return;
    var link = askLinkValue();
    if (!link.ok) { showLinkError(); return; }
    var name = askListing() && nameInput ? cleanName(nameInput.value) : '';
    var pack = ask.pack;
    closeAsk();
    start(pack, { name: name, link: link.link });
  }
  function startLogin() {
    if (!ask) return;
    var link = askLinkValue();
    if (!link.ok) { showLinkError(); return; }
    var name = askListing() && nameInput ? cleanName(nameInput.value) : '';
    var pack = ask.pack;
    closeAsk();
    var base = loginBase();
    if (!base) { showMessage(MSG_LOGIN_FAIL); return; }
    var n;
    try {
      n = randomToken();
      sessionStorage.setItem(LOGIN_KEY, JSON.stringify({ n: n, pack: pack, name: name, link: link.link }));
    } catch (e) { showMessage(MSG_LOGIN_FAIL); return; }
    location.assign(base + '?page=' + PAGE_ID + '&n=' + n);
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
  function finish(ident, pack, discord) {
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
      if (typeof discord === 'string') saveDone(discord);
      clearStore();
      location.replace(target);
    });
  }
  function start(pack, details) {
    try { sessionStorage.removeItem(DONE_KEY); } catch (e) {}
    if (typeof pack !== 'string' || !PACK_RE.test(pack)) { fail(); return; }
    var extra = details || {};
    var custom = { source: SOURCE };
    if (extra.claim) custom.claim = extra.claim;
    if (extra.name) custom.name = extra.name;
    if (extra.link) custom.link = extra.link;
    setButtons(true);
    showStatus(extra.wait || MSG_WAIT);
    request(API + '/baskets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        complete_url: PAGE + '?support=done',
        cancel_url: PAGE,
        complete_auto_redirect: true,
        custom: custom
      })
    }).then(function (json) {
      var ident = json && json.data && json.data.ident;
      if (typeof ident !== 'string' || !IDENT_RE.test(ident)) throw new Error('ident');
      if (!store(ident, pack, extra.discord)) throw new Error('store');
      var authUrl = API + '/baskets/' + encodeURIComponent(ident) + '/auth?returnUrl=' +
        encodeURIComponent(PAGE + '?support=return');
      return request(authUrl, { method: 'GET' }).then(function (auth) {
        var list = Array.isArray(auth) ? auth : (auth && Array.isArray(auth.data) ? auth.data : null);
        if (!list) throw new Error('auth');
        if (list.length === 0) return finish(ident, pack, extra.discord);
        var target = safeRedirect(list[0] && list[0].url);
        if (!target) throw new Error('redirect');
        location.assign(target);
      });
    }).catch(function () { fail(); });
  }

  function processLogin() {
    if (!loginParams) return;
    var result = loginParams.get('support') || '';
    var saved = loadLogin();
    try { sessionStorage.removeItem(LOGIN_KEY); } catch (e) {}
    if (result === 'cancel') { showMessage(MSG_CANCEL); return; }
    if (result !== 'ok') { showMessage(MSG_LOGIN_FAIL); return; }
    if (!saved || loginParams.get('n') !== saved.n) { showMessage(MSG_LOST); return; }
    var claim = loginParams.get('claim') || '';
    if (!CLAIM_RE.test(claim)) { showMessage(MSG_LOGIN_FAIL); return; }
    var discord = Array.from(loginParams.get('name') || '').slice(0, 60).join('');
    start(saved.pack, {
      claim: claim,
      name: cleanName(saved.name),
      link: cleanLink(saved.link),
      discord: discord,
      wait: MSG_ROLE.split('{name}').join(discord)
    });
  }
  if (closed) closed.hidden = true;
  setButtons(false);
  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () { openAsk(btn); });
  });
  if (dialog) {
    var roleBtn = dialog.querySelector('[data-ask-role]');
    var payBtn = dialog.querySelector('[data-ask-pay]');
    var closeBtn = dialog.querySelector('[data-ask-close]');
    if (roleBtn) roleBtn.addEventListener('click', startLogin);
    if (payBtn) payBtn.addEventListener('click', pay);
    if (closeBtn) closeBtn.addEventListener('click', closeAsk);
    if (linkInput) linkInput.addEventListener('input', clearLinkError);
  }
  function onReturn() {
    history.replaceState(null, '', PAGE);
    var saved = loadStore();
    if (!saved) { fail(); return; }
    setButtons(true);
    showStatus(MSG_WAIT);
    if (status) status.scrollIntoView({ block: 'center' });
    finish(saved.ident, saved.pack, saved.discord).catch(function () { fail(); });
  }
  if (loginParams) processLogin();
  if (mode === 'return') onReturn();
  addEventListener('pageshow', function (event) {
    if (event && event.persisted) {
      setButtons(false);
      showStatus('');
    }
  });
})();
