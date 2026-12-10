// The Sealed protocol in the browser, on WebCrypto. Mirrors sealed/crypto.py and sealed/session.py;
// tests/vectors/vectors.json pins both implementations to the same bytes.
const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });

export const LABEL = Object.fromEntries(
  ['auth', 'hs1', 'hs2', 'transcript', 'chains', 'msg', 'fingerprint'].map(l => [l, te.encode(`Sealed/${l}`)])
);
export const MAX_SKIP = 64;
export const MAX_PLAINTEXT = 8192;

export class SessionError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

// ── bytes ──
export const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
};
export const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
export const hex = bytes => [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
export const randomBytes = n => globalThis.crypto.getRandomValues(new Uint8Array(n));

export function b64e(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function b64d(text, length) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new SessionError('malformed', 'invalid base64url');
  let bin;
  try { bin = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4)); }
  catch { throw new SessionError('malformed', 'invalid base64url'); }
  const out = Uint8Array.from(bin, c => c.charCodeAt(0));
  if (b64e(out) !== text) throw new SessionError('malformed', 'non-canonical base64url');
  if (length !== undefined && out.length !== length) throw new SessionError('malformed', `expected ${length} bytes`);
  return out;
}
const u32 = n => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const sha = async (alg, data) => new Uint8Array(await subtle.digest(alg, data));

// ── identities (Ed25519) ──
export async function generateIdentity({ extractable = false } = {}) {
  const pair = await subtle.generateKey({ name: 'Ed25519' }, extractable, ['sign', 'verify']);
  return { privateKey: pair.privateKey, public: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)) };
}
export async function identityFromSeed(seed, pub) {
  const jwk = { kty: 'OKP', crv: 'Ed25519', d: b64e(seed), x: b64e(pub), ext: false };
  return { privateKey: await subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']), public: pub };
}
export const sign = async (identity, message) => new Uint8Array(await subtle.sign({ name: 'Ed25519' }, identity.privateKey, message));
export async function verify(pub, signature, message) {
  try {
    const key = await subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
    return await subtle.verify({ name: 'Ed25519' }, key, signature, message);
  } catch { return false; }
}

// ── ephemeral key agreement (X25519) ──
export async function generateEphemeral() {
  const pair = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  return { privateKey: pair.privateKey, public: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)) };
}
export async function ephemeralFromSeed(seed, pub) {
  const jwk = { kty: 'OKP', crv: 'X25519', d: b64e(seed), x: b64e(pub), ext: false };
  return { privateKey: await subtle.importKey('jwk', jwk, { name: 'X25519' }, false, ['deriveBits']), public: pub };
}
export async function exchange(ephemeral, peerPublic) {
  let shared;
  try {
    const peer = await subtle.importKey('raw', peerPublic, { name: 'X25519' }, false, []);
    shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, ephemeral.privateKey, 256));
  } catch { throw new SessionError('bad_key', 'invalid ephemeral key'); }
  if (shared.every(b => b === 0)) throw new SessionError('bad_key', 'invalid ephemeral key');
  return shared;
}

export const hs1Message = (initId, respId, initEph) => concat(LABEL.hs1, initId, respId, initEph);
export const hs2Message = (initId, respId, initEph, respEph) => concat(LABEL.hs2, initId, respId, initEph, respEph);
export const transcriptHash = (initId, respId, initEph, respEph) => sha('SHA-256', concat(LABEL.transcript, initId, respId, initEph, respEph));

export async function deriveChains(shared, transcript) {
  const key = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: transcript, info: LABEL.chains }, key, 512));
  return [okm.slice(0, 32), okm.slice(32)];
}

// ── symmetric ratchet + AES-256-GCM ──
async function hmac(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}
export async function ratchet(chainKey) {
  return [await hmac(chainKey, new Uint8Array([1])), await hmac(chainKey, new Uint8Array([2]))];
}
export const messageAad = (sid, n, senderId, recipientId) => concat(LABEL.msg, sid, u32(n), senderId, recipientId);

export async function seal(messageKey, iv, plaintext, aad) {
  const key = await subtle.importKey('raw', messageKey, 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, plaintext));
}
export async function open(messageKey, iv, ciphertext, aad) {
  const key = await subtle.importKey('raw', messageKey, 'AES-GCM', false, ['decrypt']);
  try { return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, ciphertext)); }
  catch { throw new SessionError('auth_failed', 'message failed authentication (tampered or wrong key)'); }
}

// ── fingerprints ──
async function digits(identity) {
  const d = await sha('SHA-512', concat(LABEL.fingerprint, identity));
  let out = '';
  for (let i = 0; i < 30; i += 5) {
    const v = d[i] * 2 ** 32 + d[i + 1] * 2 ** 24 + d[i + 2] * 2 ** 16 + d[i + 3] * 2 ** 8 + d[i + 4];
    out += String(v % 100000).padStart(5, '0');
  }
  return out;
}
export async function safetyNumber(a, b) {
  const parts = [await digits(a), await digits(b)].sort();
  const all = parts.join('');
  return all.match(/.{5}/g).join(' ');
}
export async function shortFingerprint(identity) {
  return hex(await sha('SHA-256', concat(LABEL.fingerprint, identity))).slice(0, 16).toUpperCase();
}

// ── sessions ──
export class Session {
  constructor({ myId, peerId, sessionId, sendChain, recvChain }) {
    Object.assign(this, { myId, peerId, sessionId, sendChain, recvChain, sendN: 0, recvN: 0, skipped: new Map() });
    this.sid = b64e(sessionId);
    this.onKey = null; // (direction, n, messageKey) — lets the lab show the ratchet
  }

  async encrypt(text, iv = randomBytes(12)) {
    const plaintext = te.encode(text);
    if (plaintext.length > MAX_PLAINTEXT) throw new SessionError('too_long', `messages are limited to ${MAX_PLAINTEXT} bytes`);
    const [messageKey, next] = await ratchet(this.sendChain);
    this.sendChain = next;
    const n = this.sendN++;
    this.onKey?.('send', n, messageKey);
    const ct = await seal(messageKey, iv, plaintext, messageAad(this.sessionId, n, this.myId, this.peerId));
    return { kind: 'msg', sid: this.sid, n, iv: b64e(iv), ct: b64e(ct) };
  }

  async decrypt(env) {
    const { n } = env;
    if (!Number.isInteger(n) || n < 0 || n >= 2 ** 31) throw new SessionError('malformed', 'invalid message counter');
    const iv = b64d(env.iv, 12), ct = b64d(env.ct);
    if (env.sid !== this.sid) throw new SessionError('unknown_session', 'message belongs to another session');
    const aad = messageAad(this.sessionId, n, this.peerId, this.myId);
    if (n < this.recvN) {
      const key = this.skipped.get(n);
      if (!key) throw new SessionError('replay', `message #${n} was already received (replay)`);
      const text = await this.#open(key, iv, ct, aad);
      this.skipped.delete(n);
      return text;
    }
    if (n - this.recvN > MAX_SKIP) throw new SessionError('too_far', 'message counter jumps too far ahead');
    let chain = this.recvChain;
    const pending = new Map();
    for (let i = this.recvN; i < n; i++) { const [k, c] = await ratchet(chain); pending.set(i, k); chain = c; }
    const [messageKey, next] = await ratchet(chain);
    const text = await this.#open(messageKey, iv, ct, aad);
    for (const [i, k] of pending) this.skipped.set(i, k);
    while (this.skipped.size > MAX_SKIP) this.skipped.delete(Math.min(...this.skipped.keys()));
    this.recvChain = next;
    this.recvN = n + 1;
    this.onKey?.('recv', n, messageKey);
    return text;
  }

  async #open(key, iv, ct, aad) {
    const bytes = await open(key, iv, ct, aad);
    try { return td.decode(bytes); } catch { throw new SessionError('malformed', 'message is not valid UTF-8'); }
  }
}

export async function initiate(me, peerId, ephemeral) {
  const eph = ephemeral || await generateEphemeral();
  const sig = await sign(me, hs1Message(me.public, peerId, eph.public));
  return [{ peerId, ephemeral: eph }, { kind: 'hs1', eph: b64e(eph.public), sig: b64e(sig) }];
}

export async function respond(me, peerId, env, ephemeral) {
  const initEph = b64d(env.eph, 32), sig = b64d(env.sig, 64);
  if (!await verify(peerId, sig, hs1Message(peerId, me.public, initEph)))
    throw new SessionError('bad_signature', "handshake signature does not match the contact's identity key");
  const eph = ephemeral || await generateEphemeral();
  const shared = await exchange(eph, initEph);
  const transcript = await transcriptHash(peerId, me.public, initEph, eph.public);
  const [i2r, r2i] = await deriveChains(shared, transcript);
  const ownSig = await sign(me, hs2Message(peerId, me.public, initEph, eph.public));
  const session = new Session({ myId: me.public, peerId, sessionId: transcript.slice(0, 12), sendChain: r2i, recvChain: i2r });
  return [session, { kind: 'hs2', eph: b64e(eph.public), sig: b64e(ownSig) }, { shared, transcript }];
}

export async function complete(me, pending, env) {
  const respEph = b64d(env.eph, 32), sig = b64d(env.sig, 64);
  const initEph = pending.ephemeral.public;
  if (!await verify(pending.peerId, sig, hs2Message(me.public, pending.peerId, initEph, respEph)))
    throw new SessionError('bad_signature', "handshake signature does not match the contact's identity key");
  const shared = await exchange(pending.ephemeral, respEph);
  const transcript = await transcriptHash(me.public, pending.peerId, initEph, respEph);
  const [i2r, r2i] = await deriveChains(shared, transcript);
  const session = new Session({ myId: me.public, peerId: pending.peerId, sessionId: transcript.slice(0, 12), sendChain: i2r, recvChain: r2i });
  return [session, { shared, transcript }];
}

export const authMessage = (nonce, user) => concat(LABEL.auth, nonce, te.encode(user));
