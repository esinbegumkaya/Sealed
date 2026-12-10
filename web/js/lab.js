// Security Lab: two real Sealed clients (Alice, Bob) talking through a simulated relay that the
// visitor controls. Every cryptographic operation is the real one from protocol.js.
import * as P from './protocol.js';
import * as N from './naive.js';
import { initLanguage, setLanguage, getLanguage, t, applyStatic } from './i18n.js';

const $ = s => document.querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const QUICK = {
  en: { alice: ['Hi Bob 👋', 'The door code is 4512', 'Did you get the files?'], bob: ['Hey Alice!', 'Got it, thanks', 'Call me at 9'] },
  tr: { alice: ['Merhaba Bob 👋', 'Kapı kodu 4512', 'Dosyalar geldi mi?'], bob: ['Selam Alice!', 'Aldım, teşekkürler', "9'da ara beni"] }
};

// ───────────────────────── parties ─────────────────────────
class Party {
  constructor(name) {
    this.name = name;
    this.messages = [];
    this.directory = new Map(); // what the relay told us: peer name → identity key
    this.reset();
  }
  reset() { this.session = null; this.pending = null; this.outbox = []; }
  get peer() { return this.name === 'alice' ? 'bob' : 'alice'; }
  get label() { return this.name === 'alice' ? 'Alice' : 'Bob'; }

  async send(text) {
    this.messages.push({ dir: 'out', text, time: new Date() });
    render(this);
    if (this.session) return this.transmit(text);
    this.outbox.push(text);
    if (!this.pending) {
      const [pending, hs1] = await P.initiate(this.identity, this.directory.get(this.peer));
      this.pending = pending;
      markStep(1);
      lab.relay.send(this.name, this.peer, hs1);
    }
  }

  async transmit(text) {
    const env = await this.session.encrypt(text);
    lab.relay.send(this.name, this.peer, env);
  }

  async receive(from, env, meta) {
    try {
      if (env.kind === 'hs1') {
        const [session, hs2] = await P.respond(this.identity, this.directory.get(from), env);
        this.adopt(session);
        markStep(2);
        lab.relay.send(this.name, from, hs2);
        explain(t().explain.handshake(labelOf(from), this.label));
        await this.flush();
      } else if (env.kind === 'hs2') {
        if (!this.pending) throw new P.SessionError('unexpected', 'unexpected handshake response');
        const [session] = await P.complete(this.identity, this.pending, env);
        this.pending = null;
        this.adopt(session);
        markStep(3);
        await this.flush();
      } else {
        if (!this.session) throw new P.SessionError('unknown_session', 'no session');
        const text = await this.session.decrypt(env);
        markStep(4);
        this.messages.push({ dir: 'in', text, n: env.n, time: new Date() });
        if (meta.replayed) explain(t().explain.replayed(this.label, env.n));
        else if (!meta.mallory) explain(t().explain.delivered(labelOf(from), this.label, env.n).replace('{bytes}', meta.bytes));
      }
    } catch (e) {
      if (!(e instanceof P.SessionError)) throw e;
      this.messages.push({ dir: 'sys', bad: true, text: t().rejected(e.code), detail: e.message, time: new Date() });
      if (meta.tampered) explain(t().explain.tampered(this.label, env.n), 'good');
      else if (meta.replayed) explain(t().explain.replayed(this.label, env.n), 'good');
      else if (meta.swapped) explain(t().explain.mitmKey(this.label), 'good');
      if (env.kind !== 'msg') {
        // A failed handshake leaves no half-open state on either side; the next message retries.
        this.reset();
        const other = lab[from];
        if (other && !meta.mallory) {
          other.reset();
          other.messages.push({ dir: 'sys', bad: true, text: t().rejected(e.code), detail: e.message, time: new Date() });
          render(other);
        }
      }
    }
    render(this);
  }

  adopt(session) {
    this.session = session;
    session.onKey = (dir, n, key) => { if (dir === 'send') addKey(this.name, n, key); };
    render(this);
  }

  async flush() {
    const queued = this.outbox.splice(0);
    for (const text of queued) await this.transmit(text);
  }
}

// Mallory sits in the relay. In "full MITM" mode the directory gives each victim Mallory's
// identity key, so Mallory runs one real session with each side and re-encrypts.
class Mallory {
  async init() {
    this.identity = await P.generateIdentity();
    this.sides = {};
  }
  reset() { this.sides = { alice: { session: null, pending: null, queue: [] }, bob: { session: null, pending: null, queue: [] } }; }

  async intercept(from, to, env, meta) {
    const inbound = this.sides[from], outbound = this.sides[to];
    const victim = lab[from], target = lab[to];
    if (env.kind === 'hs1') {
      const [session, hs2] = await P.respond(this.identity, victim.identity.public, env);
      inbound.session = session;
      lab.relay.inject(to, from, hs2, { mallory: true });
      if (!outbound.session && !outbound.pending) {
        const [pending, hs1] = await P.initiate(this.identity, target.identity.public);
        outbound.pending = pending;
        lab.relay.inject(from, to, hs1, { mallory: true });
      }
    } else if (env.kind === 'hs2') {
      const [session] = await P.complete(this.identity, inbound.pending, env);
      inbound.session = session;
      inbound.pending = null;
      for (const text of inbound.queue.splice(0)) lab.relay.inject(to, from, await session.encrypt(text), { mallory: true });
    } else {
      const text = await inbound.session.decrypt(env);
      meta.read = text;
      explain(t().explain.mitmRead(labelOf(from), text), 'bad');
      if (outbound.session) lab.relay.inject(from, to, await outbound.session.encrypt(text), { mallory: true });
      else outbound.queue.push(text);
    }
  }
}

// ───────────────────────── relay ─────────────────────────
class Relay {
  constructor() { this.chain = Promise.resolve(); this.lastMsg = null; this.count = 0; }

  send(from, to, env) { this.enqueue(from, to, structuredClone(env), {}); }
  inject(from, to, env, meta) { this.enqueue(from, to, structuredClone(env), meta, true); }
  replay() {
    if (!this.lastMsg) return;
    const { from, to, env } = this.lastMsg;
    this.enqueue(from, to, structuredClone(env), { replayed: true }, true);
  }

  enqueue(from, to, env, meta, direct = false) {
    this.chain = this.chain.then(() => this.process(from, to, env, meta, direct)).catch(e => console.error(e));
  }

  async process(from, to, env, meta, direct) {
    const mode = lab.mode;
    if (!direct && mode === 'tamper' && env.kind === 'msg') {
      const ct = P.b64d(env.ct);
      ct[Math.floor(ct.length / 2)] ^= 0x04;
      env.ct = P.b64e(ct);
      meta.tampered = true;
      setMode('passive');
    }
    if (!direct && mode === 'mitmKey' && env.kind !== 'msg') {
      env.eph = P.b64e(lab.malloryEph.public);
      meta.swapped = true;
      setMode('passive');
    }
    meta.bytes = JSON.stringify(env).length;
    const toMallory = !direct && lab.mode === 'mitmId';
    logPacket(from, to, env, meta, toMallory);
    await animatePacket(from, to, env.kind, meta, toMallory);
    if (env.kind === 'msg' && !meta.replayed && !toMallory) {
      this.lastMsg = { from, to, env: structuredClone(env) };
      $('#replayBtn').disabled = false;
    }
    if (toMallory) await lab.mallory.intercept(from, to, env, meta);
    else await lab[to].receive(from, env, meta);
    updatePacket(meta);
  }
}

// ───────────────────────── state ─────────────────────────
const lab = { mode: 'passive', relay: new Relay(), alice: new Party('alice'), bob: new Party('bob'), mallory: new Mallory(), malloryEph: null, keys: { alice: [], bob: [] } };
const labelOf = name => (name === 'alice' ? 'Alice' : 'Bob');

async function setupIdentities() {
  lab.alice.identity = await P.generateIdentity();
  lab.bob.identity = await P.generateIdentity();
  await lab.mallory.init();
  lab.malloryEph = await P.generateEphemeral();
  lab.alice.fp = await P.shortFingerprint(lab.alice.identity.public);
  lab.bob.fp = await P.shortFingerprint(lab.bob.identity.public);
  honestDirectory();
  markStep(0);
}

function honestDirectory() {
  lab.alice.directory.set('bob', lab.bob.identity.public);
  lab.bob.directory.set('alice', lab.alice.identity.public);
}

function resetSessions() {
  lab.alice.reset(); lab.bob.reset(); lab.mallory.reset();
  lab.keys = { alice: [], bob: [] };
  renderKeys();
}

function setMode(mode) {
  const was = lab.mode;
  lab.mode = mode;
  if (mode === 'mitmId' && was !== 'mitmId') {
    resetSessions();
    lab.alice.directory.set('bob', lab.mallory.identity.public);
    lab.bob.directory.set('alice', lab.mallory.identity.public);
    explain(t().explain.mitmId, 'bad');
  } else if (was === 'mitmId' && mode !== 'mitmId') {
    resetSessions();
    honestDirectory();
    explain(t().explain.rekey);
  }
  document.querySelector('.n-relay').classList.toggle('evil', mode === 'mitmId');
  renderModes();
  render(lab.alice); render(lab.bob);
}

// ───────────────────────── rendering ─────────────────────────
function renderModes() {
  const L = t();
  $('#modes').innerHTML = Object.entries(L.modes).map(([id, label]) =>
    `<button type="button" class="mode m-${id}" data-mode="${id}" aria-pressed="${lab.mode === id}">${esc(label)}</button>`).join('');
  $('#modeHelp').textContent = L.modeHelp[lab.mode];
}

function render(party) {
  const L = t(), host = $(`#${party.name}`);
  const s = party.session;
  const peerKeyIsReal = party.directory.get(party.peer) === lab[party.peer].identity?.public;
  if (!host.dataset.built) {
    host.dataset.built = '1';
    host.innerHTML = `
      <header class="ph-head">
        <span class="avatar">${party.label[0]}</span>
        <div class="who"><b>${party.label}</b><small class="fp mono"></small></div>
        <button type="button" class="sn-btn" aria-label="${esc(L.verify)}"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2l6 2.5v4.6c0 4-2.6 7.4-6 8.9-3.4-1.5-6-4.9-6-8.9V4.5z"/><path d="M7.2 10l2 2 3.8-4"/></svg><span></span></button>
      </header>
      <div class="ph-status"></div>
      <ol class="msgs" aria-live="polite"></ol>
      <div class="quick"></div>
      <form class="composer"><input type="text" maxlength="500" autocomplete="off" aria-label="${esc(L.composer)}"><button class="send" type="submit" aria-label="${esc(L.send)}"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 10l14-7-5 14-2.5-5.5z"/></svg></button></form>`;
    host.querySelector('form').addEventListener('submit', e => {
      e.preventDefault();
      const input = host.querySelector('input');
      const text = input.value.trim();
      if (!text) return;
      input.value = '';
      party.send(text);
    });
    host.querySelector('.sn-btn').addEventListener('click', () => openSafety());
    host.querySelector('.quick').addEventListener('click', e => { const b = e.target.closest('button'); if (b) party.send(b.textContent); });
  }
  host.querySelector('.fp').textContent = party.fp || '';
  host.querySelector('.sn-btn span').textContent = L.verify;
  host.querySelector('input').placeholder = L.composer;
  host.querySelector('.quick').innerHTML = QUICK[getLanguage()][party.name].map(q => `<button type="button">${esc(q)}</button>`).join('');
  const status = host.querySelector('.ph-status');
  status.className = `ph-status ${s ? 'on' : ''} ${!peerKeyIsReal && s ? 'mitm' : ''}`;
  status.innerHTML = s ? `<i></i>${esc(L.session(s.sid))}` : `<i></i>${esc(L.noSession)}`;
  host.querySelector('.msgs').innerHTML = party.messages.map(m => m.dir === 'sys'
    ? `<li class="sys ${m.bad ? 'bad' : ''}" title="${esc(m.detail || '')}"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2l8 15H2z"/><path d="M10 8v4M10 14.5v.5"/></svg>${esc(m.text)}</li>`
    : `<li class="${m.dir}"><span class="bubble">${esc(m.text)}</span><small>${m.n !== undefined ? `#${m.n} · ` : ''}<svg viewBox="0 0 20 20" aria-hidden="true"><rect x="5" y="9" width="10" height="8" rx="2"/><path d="M7 9V7a3 3 0 0 1 6 0v2"/></svg>${m.time.toLocaleTimeString(getLanguage(), { hour: '2-digit', minute: '2-digit' })}</small></li>`).join('');
  const list = host.querySelector('.msgs');
  list.scrollTop = list.scrollHeight;
}

const feed = [];
function logPacket(from, to, env, meta, toMallory) {
  const id = ++lab.relay.count;
  meta.id = id;
  const short = v => (typeof v === 'string' && v.length > 22 ? `${v.slice(0, 18)}…` : v);
  const shown = Object.fromEntries(Object.entries(env).map(([k, v]) => [k, short(v)]));
  feed.unshift({ id, from, to, env: shown, meta, toMallory, time: new Date() });
  if (feed.length > 40) feed.pop();
  renderFeed();
}
function updatePacket() { renderFeed(); }
function renderFeed() {
  const L = t();
  $('#feed').innerHTML = feed.length ? feed.map(p => {
    const flags = [p.meta.tampered && ['bad', 'bit flipped'], p.meta.replayed && ['bad', 'replay'], p.meta.swapped && ['bad', 'key swapped'], p.toMallory && ['bad', 'to Mallory'], p.meta.mallory && ['bad', 'from Mallory'], p.meta.read !== undefined && ['bad', 'read']].filter(Boolean);
    return `<li class="pk k-${p.env.kind}">
      <div class="pk-head"><span class="pk-dir">${labelOf(p.from)} <i>→</i> ${labelOf(p.to)}</span><span class="pk-kind">${p.env.kind.toUpperCase()}</span><span class="pk-size">${p.meta.bytes} B</span>${flags.map(([c, f]) => `<span class="flag ${c}">${f}</span>`).join('')}</div>
      <code class="pk-body">${esc(JSON.stringify(p.env))}</code></li>`;
  }).join('') : `<li class="empty">${esc(L.noPackets)}</li>`;
}

function addKey(name, n, key) {
  lab.keys[name].push({ n, hex: P.hex(key.slice(0, 5)) });
  renderKeys();
}
function renderKeys() {
  const L = t();
  const row = (name, title) => `<span class="chain-label">${title}</span>${lab.keys[name].slice(-7).map(k => `<span class="kchip"><b>#${k.n}</b>${k.hex}</span>`).join('<i class="arrow">›</i>') || '<span class="muted small">—</span>'}`;
  $('#chainAB').innerHTML = row('alice', L.aToB);
  $('#chainBA').innerHTML = row('bob', L.bToA);
}

let explainTone = '';
function explain(text, tone = '') {
  explainTone = tone;
  const box = $('#explain');
  box.className = `explain ${tone}`;
  box.querySelector('p').textContent = text;
  box.classList.remove('pulse'); void box.offsetWidth; box.classList.add('pulse');
}

const reached = new Set();
function markStep(i) { reached.add(i); renderSteps(); }
function renderSteps() {
  const L = t();
  $('#steps').innerHTML = L.step.map((s, i) => `<li class="${reached.has(i) ? 'done' : ''}"><span class="num">${i + 1}</span><div><b>${esc(s)}</b><p>${esc(L.stepText[i])}</p></div></li>`).join('');
}

async function animatePacket(from, to, kind, meta, toMallory) {
  if (reduced) { await sleep(120); return; }
  const layer = $('#packetLayer');
  const dot = document.createElement('span');
  const evil = meta.tampered || meta.swapped || meta.replayed || toMallory || meta.mallory;
  dot.className = `pkt k-${kind}${evil ? ' evil' : ''}`;
  dot.textContent = kind === 'msg' ? '🔒' : kind.toUpperCase();
  layer.appendChild(dot);
  const x = { alice: 8, bob: 92 };
  const anim = dot.animate([{ left: `${x[from]}%`, opacity: 0 }, { left: `${x[from]}%`, opacity: 1, offset: 0.08 }, { left: '50%', offset: 0.5 }, { left: `${x[to]}%`, opacity: 1, offset: 0.92 }, { left: `${x[to]}%`, opacity: 0 }], { duration: 900, easing: 'ease-in-out' });
  const relayNode = document.querySelector('.n-relay');
  setTimeout(() => { relayNode.classList.add('hit'); setTimeout(() => relayNode.classList.remove('hit'), 260); }, 420);
  await anim.finished;
  dot.remove();
}

// ───────────────────────── safety numbers ─────────────────────────
async function openSafety() {
  const L = t();
  const a = await P.safetyNumber(lab.alice.identity.public, lab.alice.directory.get('bob'));
  const b = await P.safetyNumber(lab.bob.identity.public, lab.bob.directory.get('alice'));
  const block = (who, num) => `<div class="sn ${a === b ? 'ok' : 'bad'}"><span>${who}</span><code>${num.split(' ').map(g => `<i>${g}</i>`).join('')}</code></div>`;
  $('#snGrid').innerHTML = block('Alice', a) + block('Bob', b);
  const verdict = $('#snVerdict');
  verdict.className = `sn-verdict ${a === b ? 'ok' : 'bad'}`;
  verdict.textContent = a === b ? L.match : L.mismatch;
  $('#modal').showModal();
}

// ───────────────────────── case study: homemade key exchange ─────────────────────────
const naive = { capture: null, cracking: false };
async function captureNaive() {
  let a, b;
  do { a = 2 + Math.floor(Math.random() * 90); b = 2 + Math.floor(Math.random() * 90); } while (N.naiveFinal(N.naivePublic(b), a) !== N.naiveFinal(N.naivePublic(a), b));
  const text = getLanguage() === 'tr' ? 'Yarın 9’da buluşalım, kasanın kodu 4512' : 'Meet me at 9 tomorrow, the safe code is 4512';
  const key = N.naiveFinal(N.naivePublic(b), a);
  naive.capture = { A: N.naivePublic(a), B: N.naivePublic(b), wire: await N.naiveEncrypt(key, text) };
  renderNaive();
  $('#crackOut').innerHTML = '';
  document.querySelectorAll('#keyGrid i').forEach(c => { c.className = ''; });
}
function renderNaive() {
  const L = t(), c = naive.capture;
  if (!c) return;
  $('#capture').innerHTML = `
    <div><dt>${esc(L.initPub)}</dt><dd><code>{"user":"alice","key":${c.A}}</code></dd></div>
    <div><dt>${esc(L.respPub)}</dt><dd><code>${c.B}</code></dd></div>
    <div><dt>${esc(L.cipher)}</dt><dd><code class="ct">{"user":"alice","encrypted_message":"${esc(c.wire.slice(0, 64))}…"}</code></dd></div>`;
  $('#keyGrid').innerHTML = Array.from({ length: 23 }, (_, k) => `<i data-k="${k}">${k}</i>`).join('');
  $('#facts').innerHTML = L.facts.map(f => `<li>${esc(f.replace('{rate}', `${Math.round(N.mismatchRate() * 100)}%`))}</li>`).join('');
}
async function crackNaive() {
  if (naive.cracking || !naive.capture) return;
  naive.cracking = true;
  const L = t(), out = $('#crackOut');
  // Real attack timing, measured without the animation.
  const t0 = performance.now();
  let found = null, attempts = 0;
  for (let k = 0; k < 23 && !found; k++) { attempts++; const text = await N.naiveTryKey(k, naive.capture.wire); if (text) found = { k, text }; }
  const ms = (performance.now() - t0).toFixed(1);
  for (let k = 0; k <= (found ? found.k : 22); k++) {
    const cell = document.querySelector(`#keyGrid i[data-k="${k}"]`);
    cell.className = 'try';
    out.textContent = L.trying(k);
    await sleep(reduced ? 0 : 70);
    cell.className = found && k === found.k ? 'hit' : 'miss';
  }
  out.innerHTML = found ? `<b>${esc(L.cracked(found.k, attempts, ms))}</b><q>${esc(found.text)}</q>` : '—';
  naive.cracking = false;
}

// ───────────────────────── chrome ─────────────────────────
function renderTable() {
  const rows = t().table;
  $('#compare').innerHTML = `<thead><tr>${rows[0].map(h => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.slice(1).map(r => `<tr><th scope="row">${esc(r[0])}</th><td class="old">${esc(r[1])}</td><td class="new">${esc(r[2])}</td></tr>`).join('')}</tbody>`;
}

function renderAll() {
  applyStatic();
  $('#langBtn').textContent = getLanguage() === 'tr' ? 'EN' : 'TR';
  $('#langBtn').setAttribute('aria-label', getLanguage() === 'tr' ? 'EN, switch to English' : 'TR, Türkçeye geç');
  renderModes(); renderSteps(); renderFeed(); renderKeys(); renderTable(); renderNaive();
  for (const p of [lab.alice, lab.bob]) { delete $(`#${p.name}`).dataset.built; render(p); }
  const ex = $('#explain p');
  if (!ex.textContent) ex.textContent = t().idle;
}

async function resetAll() {
  lab.relay = new Relay();
  feed.length = 0;
  lab.alice.messages = []; lab.bob.messages = [];
  resetSessions();
  await setupIdentities();
  reached.clear(); markStep(0);
  lab.mode = 'passive';
  document.querySelector('.n-relay').classList.remove('evil');
  $('#replayBtn').disabled = true;
  renderAll();
  explain(t().explain.reset);
}

async function main() {
  initLanguage();
  await setupIdentities();
  lab.mallory.reset();
  renderAll();
  await captureNaive();
  $('#modes').addEventListener('click', e => { const b = e.target.closest('[data-mode]'); if (b) setMode(b.dataset.mode); });
  $('#replayBtn').addEventListener('click', () => lab.relay.replay());
  $('#rekeyBtn').addEventListener('click', () => { resetSessions(); render(lab.alice); render(lab.bob); explain(t().explain.rekey); });
  $('#resetBtn').addEventListener('click', resetAll);
  $('#crackBtn').addEventListener('click', crackNaive);
  $('#captureBtn').addEventListener('click', captureNaive);
  $('#langBtn').addEventListener('click', () => { setLanguage(getLanguage() === 'tr' ? 'en' : 'tr'); renderAll(); });
  document.body.classList.add('ready');
  if (!new URLSearchParams(location.search).has('quiet')) {
    await sleep(700);
    lab.alice.send(QUICK[getLanguage()].alice[0]);
  }
}

window.__lab = lab;
main();
