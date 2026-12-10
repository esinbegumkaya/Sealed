// Sealed web client: talks to the Python relay over WebSocket and runs the Sealed protocol end to end.
// The Ed25519 identity is a non-extractable CryptoKey kept in IndexedDB: script on this page
// can sign with it but cannot read it.
import * as P from './protocol.js';

const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const STR = {
  en: { tagline: 'end-to-end encrypted', lab: 'Security Lab', signIn: 'Sign in', loginText: 'Pick a username. A new identity key is created in this browser and never leaves it.',
    user: 'Username', badUser: 'Use 3–20 characters: a–z, 0–9 and _.', connecting: 'connecting…', connected: 'connected to relay', disconnected: 'reconnecting…',
    empty: 'Pick a contact on the left. Everything you send is encrypted on this device.', noContacts: 'Nobody else has signed in to this relay yet.',
    write: 'Write a message…', send: 'Send', session: sid => `Encrypted session · ${sid}`, noSession: 'The first message starts the key exchange.',
    verify: 'Safety number', verified: 'verified', snText: 'Compare this number with your contact on a call or in person. If it matches, nobody is in the middle.',
    mark: 'Mark as verified', close: 'Close', online: 'online', offline: 'offline · messages are queued',
    changed: name => `${name}'s identity key changed. This can mean a reinstall or an attack. Messages are blocked until you verify the new safety number.`,
    rejected: m => `Rejected: ${m}`, queued: 'queued for delivery' },
  tr: { tagline: 'uçtan uca şifreli', lab: 'Güvenlik Laboratuvarı', signIn: 'Giriş yap', loginText: 'Bir kullanıcı adı seç. Bu tarayıcıda yeni bir kimlik anahtarı oluşturulur ve buradan hiç çıkmaz.',
    user: 'Kullanıcı adı', badUser: '3–20 karakter kullan: a–z, 0–9 ve _.', connecting: 'bağlanıyor…', connected: "relay'e bağlı", disconnected: 'yeniden bağlanıyor…',
    empty: 'Soldan bir kişi seç. Gönderdiğin her şey bu cihazda şifrelenir.', noContacts: "Bu relay'e henüz başka kimse giriş yapmadı.",
    write: 'Mesaj yaz…', send: 'Gönder', session: sid => `Şifreli oturum · ${sid}`, noSession: 'İlk mesaj anahtar değişimini başlatır.',
    verify: 'Güvenlik numarası', verified: 'doğrulandı', snText: 'Bu numarayı kişiyle telefonda ya da yüz yüze karşılaştır. Aynıysa arada kimse yok.',
    mark: 'Doğrulandı olarak işaretle', close: 'Kapat', online: 'çevrimiçi', offline: 'çevrimdışı · mesajlar kuyrukta bekler',
    changed: name => `${name} kişisinin kimlik anahtarı değişti. Bu yeniden kurulum ya da bir saldırı olabilir. Yeni güvenlik numarasını doğrulayana kadar mesajlaşma kapalı.`,
    rejected: m => `Reddedildi: ${m}`, queued: 'teslim için kuyrukta' }
};
let lang = (() => {
  const q = new URLSearchParams(location.search).get('lang');
  if (q === 'tr' || q === 'en') return q;
  try { const s = localStorage.getItem('sealed-lang'); if (s === 'tr' || s === 'en') return s; } catch { /* unavailable */ }
  return (navigator.language || '').toLowerCase().startsWith('tr') ? 'tr' : 'en';
})();
const L = () => STR[lang];

// ── IndexedDB: identities and trust pins ──
function db() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('sealed', 1);
    req.onupgradeneeded = () => { req.result.createObjectStore('identities'); req.result.createObjectStore('pins'); };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function idb(store, mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction(store, mode);
    const req = fn(tx.objectStore(store));
    tx.oncomplete = () => resolve(req?.result);
    tx.onerror = () => reject(tx.error);
  });
}
const getIdentity = user => idb('identities', 'readonly', s => s.get(user));
const putIdentity = (user, v) => idb('identities', 'readwrite', s => s.put(v, user));
const getPin = key => idb('pins', 'readonly', s => s.get(key));
const putPin = (key, v) => idb('pins', 'readwrite', s => s.put(v, key));

// ── state ──
const app = { user: null, identity: null, ws: null, contacts: new Map(), sessions: new Map(), pending: new Map(), outbox: new Map(), threads: new Map(), current: null, ids: 0, fp: '' };

async function signIn(user) {
  let stored = await getIdentity(user);
  if (!stored) {
    const fresh = await P.generateIdentity({ extractable: false });
    stored = { privateKey: fresh.privateKey, public: fresh.public };
    await putIdentity(user, stored);
  }
  app.user = user;
  app.identity = stored;
  app.fp = await P.shortFingerprint(stored.public);
  $('#login').hidden = true;
  $('#shell').hidden = false;
  $('#meName').textContent = user;
  $('#meFp').textContent = app.fp;
  connect();
}

function connect() {
  setConn('connecting');
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`);
  app.ws = ws;
  ws.onmessage = e => handle(JSON.parse(e.data)).catch(err => console.error(err));
  ws.onclose = () => { setConn('disconnected'); app.sessions.clear(); app.pending.clear(); renderChat(); setTimeout(connect, 2000); };
}

const send = frame => app.ws.send(JSON.stringify(frame));
const sendEnvelope = (to, envelope) => send({ type: 'send', to, id: `w${++app.ids}`, envelope });

async function handle(frame) {
  switch (frame.type) {
    case 'challenge': {
      const sig = await P.sign(app.identity, P.authMessage(P.b64d(frame.nonce, 32), app.user));
      send({ type: 'hello', user: app.user, identity: P.b64e(app.identity.public), sig: P.b64e(sig) });
      break;
    }
    case 'welcome': setConn('connected'); break;
    case 'presence': await presence(frame.users); break;
    case 'deliver': await deliver(frame.from, frame.envelope); break;
    case 'sent': if (frame.queued) note(app.current, L().queued); break;
    case 'error':
      if (!app.contacts.size && !$('#shell').hidden && ['identity_mismatch', 'auth_failed', 'bad_username'].includes(frame.code)) {
        $('#shell').hidden = true; $('#login').hidden = false; $('#loginErr').textContent = frame.message; app.ws.onclose = null;
      }
      break;
  }
}

async function presence(users) {
  for (const u of users) {
    if (u.user === app.user) continue;
    const identity = P.b64d(u.identity, 32);
    const pinKey = `${app.user}:${u.user}`;
    const pin = await getPin(pinKey);
    let changed = false;
    if (!pin) await putPin(pinKey, { identity, verified: false });
    else if (!P.equal(pin.identity, identity)) changed = true;
    app.contacts.set(u.user, { user: u.user, identity, online: u.online, changed, verified: !changed && !!pin?.verified, fp: await P.shortFingerprint(identity) });
  }
  renderContacts();
  renderChat();
}

const thread = user => { if (!app.threads.has(user)) app.threads.set(user, { items: [], unread: 0 }); return app.threads.get(user); };
function note(user, text, bad = false) { if (!user) return; thread(user).items.push({ dir: 'sys', text, bad, time: new Date() }); renderChat(); }

async function deliver(from, env) {
  const contact = app.contacts.get(from);
  if (!contact || contact.changed) return;
  try {
    if (env.kind === 'hs1') {
      if (app.pending.has(from) && app.user < from) return; // simultaneous start: lower name wins
      app.pending.delete(from);
      const [session, hs2] = await P.respond(app.identity, contact.identity, env);
      app.sessions.set(from, session);
      sendEnvelope(from, hs2);
      await flush(from);
    } else if (env.kind === 'hs2') {
      const pending = app.pending.get(from);
      if (!pending) return;
      app.pending.delete(from);
      const [session] = await P.complete(app.identity, pending, env);
      app.sessions.set(from, session);
      await flush(from);
    } else {
      const session = app.sessions.get(from);
      if (!session) throw new P.SessionError('unknown_session', 'no session; the next message will start a new one');
      const text = await session.decrypt(env);
      const t = thread(from);
      t.items.push({ dir: 'in', text, n: env.n, time: new Date() });
      if (app.current !== from) t.unread++;
    }
  } catch (e) {
    if (!(e instanceof P.SessionError)) throw e;
    if (env.kind !== 'msg') { app.sessions.delete(from); app.pending.delete(from); }
    note(from, L().rejected(e.message), true);
  }
  renderContacts();
  renderChat();
}

async function sendText(to, text) {
  thread(to).items.push({ dir: 'out', text, time: new Date() });
  renderChat();
  const session = app.sessions.get(to);
  if (session) { sendEnvelope(to, await session.encrypt(text)); return; }
  if (!app.outbox.has(to)) app.outbox.set(to, []);
  app.outbox.get(to).push(text);
  if (!app.pending.has(to)) {
    const [pending, hs1] = await P.initiate(app.identity, app.contacts.get(to).identity);
    app.pending.set(to, pending);
    sendEnvelope(to, hs1);
  }
}
async function flush(user) {
  const session = app.sessions.get(user);
  for (const text of app.outbox.get(user) || []) sendEnvelope(user, await session.encrypt(text));
  app.outbox.delete(user);
}

// ── rendering ──
function setConn(state) {
  const el = $('#conn');
  el.className = `conn ${state === 'connected' ? 'on' : ''}`;
  el.querySelector('span').textContent = L()[state];
}

function renderContacts() {
  const list = [...app.contacts.values()].sort((a, b) => (b.online - a.online) || a.user.localeCompare(b.user));
  $('#contacts').innerHTML = list.length ? list.map(c => `<li><button type="button" class="contact ${c.online ? 'online' : ''}" data-user="${esc(c.user)}" aria-current="${app.current === c.user}">
    <span class="avatar">${esc(c.user[0].toUpperCase())}</span><span><b>${esc(c.user)}</b><small>${esc(c.fp)}</small></span>
    ${thread(c.user).unread ? `<span class="unread">${thread(c.user).unread}</span>` : c.verified ? `<span class="badge">✓ ${esc(L().verified)}</span>` : ''}</button></li>`).join('')
    : `<li class="muted small no-contacts">${esc(L().noContacts)}</li>`;
}

function renderChat() {
  const host = $('#chat');
  const c = app.contacts.get(app.current);
  if (!c) { host.innerHTML = `<div class="empty-chat"><img src="assets/logo.svg" alt="" width="56" height="56"><p>${esc(L().empty)}</p></div>`; return; }
  const s = app.sessions.get(c.user);
  const t = thread(c.user);
  t.unread = 0;
  const keepDraft = host.querySelector('input')?.value || '';
  host.innerHTML = `
    <header class="ph-head"><span class="avatar">${esc(c.user[0].toUpperCase())}</span><div class="who"><b>${esc(c.user)}</b><small class="fp mono">${esc(c.online ? L().online : L().offline)} · ${esc(c.fp)}</small></div>
      <button type="button" class="sn-btn" id="snBtn"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2l6 2.5v4.6c0 4-2.6 7.4-6 8.9-3.4-1.5-6-4.9-6-8.9V4.5z"/><path d="M7.2 10l2 2 3.8-4"/></svg><span>${esc(c.verified ? `✓ ${L().verified}` : L().verify)}</span></button></header>
    ${c.changed ? `<div class="banner bad">${esc(L().changed(c.user))}</div>` : ''}
    <div class="ph-status ${s ? 'on' : ''}"><i></i>${esc(s ? L().session(s.sid) : L().noSession)}</div>
    <ol class="msgs">${t.items.map(m => m.dir === 'sys' ? `<li class="sys ${m.bad ? 'bad' : ''}">${esc(m.text)}</li>`
      : `<li class="${m.dir}"><span class="bubble">${esc(m.text)}</span><small>${m.n !== undefined ? `#${m.n} · ` : ''}${m.time.toLocaleTimeString(lang, { hour: '2-digit', minute: '2-digit' })}</small></li>`).join('')}</ol>
    <form class="composer" id="composer"><input type="text" maxlength="2000" autocomplete="off" placeholder="${esc(L().write)}" aria-label="${esc(L().write)}" ${c.changed ? 'disabled' : ''}><button class="send" type="submit" aria-label="${esc(L().send)}" ${c.changed ? 'disabled' : ''}><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 10l14-7-5 14-2.5-5.5z"/></svg></button></form>`;
  const input = host.querySelector('input');
  input.value = keepDraft;
  if (document.activeElement === document.body) input.focus();
  const msgs = host.querySelector('.msgs');
  msgs.scrollTop = msgs.scrollHeight;
}

async function openSafety() {
  const c = app.contacts.get(app.current);
  const number = await P.safetyNumber(app.identity.public, c.identity);
  $('#snGrid').innerHTML = `<div class="sn ok"><span>${esc(app.user)} ⇄ ${esc(c.user)}</span><code>${number.split(' ').map(g => `<i>${g}</i>`).join('')}</code></div>`;
  $('#verifyBox').checked = c.verified;
  $('#modal').showModal();
}

function renderStatic() {
  document.documentElement.lang = lang;
  $('#tagline').textContent = L().tagline; $('#labLink').textContent = L().lab;
  $('#loginTitle').textContent = L().signIn; $('#loginBtn').textContent = L().signIn; $('#loginText').textContent = L().loginText; $('#userLabel').textContent = L().user;
  $('#snTitle').textContent = L().verify; $('#snText').textContent = L().snText; $('#verifyLabel').textContent = L().mark; $('#snClose').textContent = L().close;
  $('#langBtn').textContent = lang === 'tr' ? 'EN' : 'TR';
  if (app.ws) setConn(app.ws.readyState === 1 ? 'connected' : 'connecting');
  renderContacts(); if (app.user) renderChat();
}

$('#loginForm').addEventListener('submit', e => {
  e.preventDefault();
  const user = $('#userInput').value.trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(user)) { $('#loginErr').textContent = L().badUser; return; }
  try { sessionStorage.setItem('sealed-user', user); } catch { /* unavailable */ }
  signIn(user);
});
$('#contacts').addEventListener('click', e => { const b = e.target.closest('[data-user]'); if (b) { app.current = b.dataset.user; renderContacts(); renderChat(); } });
$('#chat').addEventListener('submit', e => {
  e.preventDefault();
  const input = e.target.querySelector('input');
  const text = input.value.trim();
  if (text && app.current) { input.value = ''; sendText(app.current, text); }
});
$('#chat').addEventListener('click', e => { if (e.target.closest('#snBtn')) openSafety(); });
$('#verifyBox').addEventListener('change', async e => {
  const c = app.contacts.get(app.current);
  c.verified = e.target.checked;
  if (c.verified) c.changed = false; // the user compared the new number and accepts the new key
  await putPin(`${app.user}:${c.user}`, { identity: c.identity, verified: c.verified });
  renderContacts(); renderChat();
});
$('#langBtn').addEventListener('click', () => { lang = lang === 'tr' ? 'en' : 'tr'; try { localStorage.setItem('sealed-lang', lang); } catch { /* unavailable */ } renderStatic(); });

renderStatic();
const remembered = (() => { try { return sessionStorage.getItem('sealed-user'); } catch { return null; } })();
if (remembered) { $('#userInput').value = remembered; }
window.__app = app;
