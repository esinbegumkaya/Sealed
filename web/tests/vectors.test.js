// The WebCrypto implementation must reproduce tests/vectors/vectors.json, which the Python
// implementation generates. Same bytes in, same bytes out: the two clients interoperate.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as P from '../js/protocol.js';

const V = JSON.parse(fs.readFileSync(new URL('../../tests/vectors/vectors.json', import.meta.url), 'utf8'));
const d = P.b64d;

const alice = await P.identityFromSeed(d(V.alice.seed), d(V.alice.public));
const bob = await P.identityFromSeed(d(V.bob.seed), d(V.bob.public));
const aEph = await P.ephemeralFromSeed(d(V.alice_ephemeral.seed), d(V.alice_ephemeral.public));
const bEph = await P.ephemeralFromSeed(d(V.bob_ephemeral.seed), d(V.bob_ephemeral.public));

test('relay auth signature matches (Ed25519 is deterministic)', async () => {
  const sig = await P.sign(alice, P.authMessage(d(V.auth.nonce), V.auth.user));
  assert.equal(P.b64e(sig), V.auth.sig);
});

test('handshake messages match byte for byte', async () => {
  const [pending, hs1] = await P.initiate(alice, bob.public, aEph);
  assert.deepEqual(hs1, V.hs1);
  const [bobSession, hs2, details] = await P.respond(bob, alice.public, V.hs1, bEph);
  assert.deepEqual(hs2, V.hs2);
  assert.equal(P.b64e(details.shared), V.shared);
  assert.equal(P.b64e(details.transcript), V.transcript);
  assert.equal(bobSession.sid, V.session_id);
  const [aliceSession] = await P.complete(alice, pending, V.hs2);
  assert.equal(P.b64e(aliceSession.sendChain), V.chain_i2r);
  assert.equal(P.b64e(aliceSession.recvChain), V.chain_r2i);
});

test('ratchet, message keys and ciphertexts match; both sides decrypt Python\'s messages', async () => {
  const [pending] = await P.initiate(alice, bob.public, aEph);
  const [aliceSession] = await P.complete(alice, pending, V.hs2);
  const [bobSession] = await P.respond(bob, alice.public, V.hs1, bEph);
  const sides = { alice: aliceSession, bob: bobSession };
  for (const [i, m] of V.messages.entries()) {
    const sender = sides[m.from], receiver = m.from === 'alice' ? bobSession : aliceSession;
    assert.equal(P.b64e(sender.sendChain), m.chain_key);
    const [mk] = await P.ratchet(sender.sendChain);
    assert.equal(P.b64e(mk), m.message_key);
    const env = await sender.encrypt(m.text, d(m.envelope.iv));
    assert.deepEqual(env, m.envelope, `message ${i}`);
    assert.equal(await receiver.decrypt(m.envelope), m.text);
  }
});

test('safety number and fingerprints match', async () => {
  assert.equal(await P.safetyNumber(alice.public, bob.public), V.safety_number);
  assert.equal(await P.safetyNumber(bob.public, alice.public), V.safety_number);
  assert.equal(await P.shortFingerprint(alice.public), V.alice.fingerprint);
});

test('tamper, replay and reflection are rejected', async () => {
  const [pending, hs1] = await P.initiate(alice, bob.public);
  const [bobSession, hs2] = await P.respond(bob, alice.public, hs1);
  const [aliceSession] = await P.complete(alice, pending, hs2);
  const env = await aliceSession.encrypt('pay 10');
  const ct = d(env.ct); ct[0] ^= 1;
  await assert.rejects(bobSession.decrypt({ ...env, ct: P.b64e(ct) }), e => e.code === 'auth_failed');
  assert.equal(await bobSession.decrypt(env), 'pay 10');
  await assert.rejects(bobSession.decrypt(env), e => e.code === 'replay');
  await assert.rejects(aliceSession.decrypt(await aliceSession.encrypt('x')), e => e.code === 'auth_failed');
});

test('MITM: a swapped ephemeral key breaks the handshake signature', async () => {
  const [, hs1] = await P.initiate(alice, bob.public);
  const mallory = await P.generateEphemeral();
  await assert.rejects(P.respond(bob, alice.public, { ...hs1, eph: P.b64e(mallory.public) }), e => e.code === 'bad_signature');
});
