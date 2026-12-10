// The Security Lab in headless Chromium: every attack is caught, the homemade key exchange is broken, no a11y violations.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { serve } from '../support/serve.js';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const axe = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
let browser, server, base;
before(async () => { server = await serve(0); base = `http://127.0.0.1:${server.address().port}/`; browser = await chromium.launch(); });
after(async () => { await browser?.close(); server?.close(); });

async function open(query = '?quiet&lang=en', opts = {}) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce', ...opts });
  page.errors = [];
  page.on('pageerror', e => page.errors.push(e.message));
  await page.goto(base + query);
  await page.waitForFunction(() => document.body.classList.contains('ready'));
  return page;
}
// Wait until the simulated relay is idle (deliveries can enqueue replies, e.g. hs1 → hs2 → messages).
const settle = page => page.evaluate(async () => {
  let chain;
  do { chain = window.__lab.relay.chain; await chain; await new Promise(r => setTimeout(r, 60)); } while (chain !== window.__lab.relay.chain);
});
const say = (page, who, text) => page.evaluate(([w, t]) => window.__lab[w].send(t), [who, text]);
const messages = (page, who) => page.$$eval(`#${who} .msgs li`, els => els.map(e => ({ cls: e.className.trim(), text: e.textContent.trim() })));

test('handshake and messages in both directions', async () => {
  const page = await open();
  await say(page, 'alice', 'hello bob'); await settle(page);
  await say(page, 'bob', 'hello alice'); await settle(page);
  assert.ok((await messages(page, 'bob')).some(m => m.cls === 'in' && m.text.startsWith('hello bob')));
  assert.ok((await messages(page, 'alice')).some(m => m.cls === 'in' && m.text.startsWith('hello alice')));
  assert.match(await page.textContent('#alice .ph-status'), /Encrypted session/);
  assert.equal(await page.$$eval('#feed .pk', l => l.length), 4);
  const wire = await page.textContent('#feed');
  assert.ok(!wire.includes('hello bob'), 'plaintext never appears in the relay view');
  assert.deepEqual(page.errors, []);
  await page.close();
});

test('a flipped bit is rejected by AES-GCM', async () => {
  const page = await open();
  await say(page, 'alice', 'first'); await settle(page);
  await page.click('[data-mode="tamper"]');
  await say(page, 'alice', 'pay 10 TL'); await settle(page);
  const bob = await messages(page, 'bob');
  assert.ok(bob.some(m => m.cls.includes('bad') && /failed authentication/.test(m.text)));
  assert.ok(!bob.some(m => m.text.startsWith('pay 10 TL')));
  assert.match(await page.textContent('#explain'), /tag check failed/);
  assert.equal(await page.getAttribute('[data-mode="passive"]', 'aria-pressed'), 'true', 'tamper is one-shot');
  await page.close();
});

test('a replayed message is rejected', async () => {
  const page = await open();
  await say(page, 'alice', 'transfer once'); await settle(page);
  await page.click('#replayBtn'); await settle(page);
  const bob = await messages(page, 'bob');
  assert.equal(bob.filter(m => m.text.startsWith('transfer once')).length, 1);
  assert.ok(bob.some(m => /replay/.test(m.text)));
  await page.close();
});

test('a swapped ephemeral key fails the handshake signature', async () => {
  const page = await open();
  await page.click('[data-mode="mitmKey"]');
  await say(page, 'alice', 'secret'); await settle(page);
  assert.ok((await messages(page, 'bob')).some(m => /bad signature/.test(m.text)));
  assert.ok(!(await messages(page, 'bob')).some(m => m.text.startsWith('secret')));
  await say(page, 'alice', 'retry works'); await settle(page);
  assert.ok((await messages(page, 'bob')).some(m => m.text.startsWith('retry works')));
  await page.close();
});

test('a full MITM reads messages but is exposed by the safety numbers', async () => {
  const page = await open();
  await page.click('[data-mode="mitmId"]');
  await say(page, 'alice', 'door code 4512'); await settle(page); await settle(page);
  assert.ok((await messages(page, 'bob')).some(m => m.text.startsWith('door code 4512')), 'message relayed');
  assert.match(await page.textContent('#explain'), /door code 4512/);
  await page.click('#alice .sn-btn');
  await page.waitForSelector('#modal[open]');
  assert.match(await page.textContent('#snVerdict'), /someone is in the middle/);
  await page.click('#modal .btn');
  await page.click('[data-mode="passive"]');
  await say(page, 'alice', 'honest again'); await settle(page);
  await page.click('#bob .sn-btn');
  assert.match(await page.textContent('#snVerdict'), /nobody|end to end/);
  await page.close();
});

test('the homemade key exchange is broken in the browser', async () => {
  const page = await open();
  await page.click('#crackBtn');
  await page.waitForFunction(() => document.querySelector('#crackOut q'), null, { timeout: 10000 });
  assert.match(await page.textContent('#crackOut'), /safe code is 4512/);
  assert.equal(await page.$$eval('#keyGrid i.hit', l => l.length), 1);
  await page.close();
});

test('Turkish interface', async () => {
  const page = await open('?quiet&lang=tr');
  assert.match(await page.textContent('h1'), /saldırgan gözüyle/);
  await page.click('#langBtn');
  assert.match(await page.textContent('h1'), /seen by the attacker/);
  await page.close();
});

test('phone layout has no horizontal scroll', async () => {
  const page = await open('?quiet&lang=en', { viewport: { width: 390, height: 844 } });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  assert.ok(overflow <= 1, `overflow ${overflow}px`);
  await page.close();
});

test('accessibility: no serious axe violations', async () => {
  const page = await open();
  await say(page, 'alice', 'hi'); await settle(page);
  await page.addScriptTag({ content: axe });
  const result = await page.evaluate(() => window.axe.run(document, { resultTypes: ['violations'] }));
  const serious = result.violations.filter(v => ['serious', 'critical'].includes(v.impact));
  assert.deepEqual(serious.map(v => `${v.id}: ${v.nodes.slice(0, 3).map(n => n.target.join(' ') + ' ' + n.any.map(a => a.message).join(';')).join(' | ')}`), []);
  await page.close();
});
