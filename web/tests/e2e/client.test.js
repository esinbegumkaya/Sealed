// The web client against the real Python relay, and interoperability with the Python client.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { createRequire } from 'node:module';
import { startRelay, ROOT, PYTHON } from '../support/relay.js';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
let browser, relay;
before(async () => { relay = await startRelay(); browser = await chromium.launch(); });
after(async () => { await browser?.close(); relay?.stop(); });

async function signIn(user) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  await page.goto(`${relay.url}/?lang=en`);
  await page.fill('#userInput', user);
  await page.click('#loginBtn');
  await page.waitForFunction(() => document.querySelector('#conn')?.classList.contains('on'));
  return page;
}
async function sendTo(page, peer, text) {
  await page.waitForSelector(`[data-user="${peer}"]`);
  await page.click(`[data-user="${peer}"]`);
  await page.fill('#composer input', text);
  await page.press('#composer input', 'Enter');
}
const inbox = (page, peer) => page.evaluate(p => window.__app.threads.get(p)?.items.filter(i => i.dir === 'in').map(i => i.text) || [], peer);

test('two browsers chat end to end through the relay; the relay logs only ciphertext', async () => {
  const carol = await signIn('carol'), dave = await signIn('dave');
  await sendTo(carol, 'dave', 'Merhaba Dave 🔐');
  await dave.waitForFunction(() => window.__app.threads.get('carol')?.items.some(i => i.dir === 'in'));
  await sendTo(dave, 'carol', 'got it');
  await carol.waitForFunction(() => window.__app.threads.get('dave')?.items.some(i => i.dir === 'in'));
  assert.deepEqual(await inbox(dave, 'carol'), ['Merhaba Dave 🔐']);
  assert.deepEqual(await inbox(carol, 'dave'), ['got it']);
  assert.match(relay.log(), /relay carol → dave msg/);
  assert.ok(!relay.log().includes('Merhaba Dave'));
  assert.deepEqual([...carol.errors, ...dave.errors], []);
});

test('the private key is not extractable from the browser', async () => {
  const erin = await signIn('erin');
  const result = await erin.evaluate(async () => {
    try { await crypto.subtle.exportKey('jwk', window.__app.identity.privateKey); return 'exported'; } catch (e) { return e.name; }
  });
  assert.equal(result, 'InvalidAccessError');
});

test('Python client ↔ browser client interoperate', async () => {
  const bob = await signIn('bob');
  const py = spawn(PYTHON, [path.join(ROOT, 'web/tests/support/py_peer.py'), relay.url.replace('http', 'ws') + '/ws'], { cwd: ROOT });
  const events = [];
  let stderr = '';
  py.stderr.on('data', d => { stderr += d; });
  readline.createInterface({ input: py.stdout }).on('line', line => events.push(JSON.parse(line)));
  await bob.waitForFunction(() => window.__app.threads.get('alice')?.items.some(i => i.dir === 'in'), null, { timeout: 15000 })
    .catch(e => { throw new Error(`${e.message}\npython: ${stderr}`); });
  assert.deepEqual(await inbox(bob, 'alice'), ['Merhaba from Python 🐍']);
  await sendTo(bob, 'alice', 'Hello from the browser 🌐');
  await bob.waitForFunction(() => window.__app.threads.get('alice')?.items.filter(i => i.dir === 'in').length === 2, null, { timeout: 15000 });
  assert.deepEqual(await inbox(bob, 'alice'), ['Merhaba from Python 🐍', 'echo: Hello from the browser 🌐']);
  const pySafety = events.find(e => e.event === 'safety').number;
  const browserSafety = await bob.evaluate(async () => {
    const P = await import('./js/protocol.js');
    return P.safetyNumber(window.__app.identity.public, window.__app.contacts.get('alice').identity);
  });
  assert.equal(browserSafety, pySafety, 'both implementations compute the same safety number');
  await new Promise(r => py.on('exit', r));
});
