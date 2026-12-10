// The homemade key exchange from the first prototype (case-study/prototype/), reimplemented only so the lab
// can attack it: public = (5 XOR secret) % 23, shared = (peer XOR secret) % 23, Fernet key =
// that integer padded to 32 bytes. See docs/CASE_STUDY.md.
const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();

export const naivePublic = secret => (5 ^ secret) % 23;
export const naiveFinal = (peerPublic, secret) => (peerPublic ^ secret) % 23;

function fernetKey(k) {
  const key = new Uint8Array(32);
  key[31] = k; // int.to_bytes(k, 32, 'big') for k < 256
  return { signing: key.slice(0, 16), encryption: key.slice(16) };
}

const b64std = bytes => btoa(String.fromCharCode(...bytes));
const b64url = bytes => b64std(bytes).replace(/\+/g, '-').replace(/\//g, '_');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

async function hmac(key, data) {
  const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, data));
}

/** prototype TCPclient: base64(Fernet(key).encrypt(message)) */
export async function naiveEncrypt(k, text, { iv = crypto.getRandomValues(new Uint8Array(16)), time = Math.floor(Date.now() / 1000) } = {}) {
  const { signing, encryption } = fernetKey(k);
  const aes = await subtle.importKey('raw', encryption, 'AES-CBC', false, ['encrypt']);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, aes, te.encode(text)));
  const head = new Uint8Array(9);
  head[0] = 0x80;
  new DataView(head.buffer).setBigUint64(1, BigInt(time));
  const body = new Uint8Array([...head, ...iv, ...ct]);
  const token = new Uint8Array([...body, ...await hmac(signing, body)]);
  return b64std(te.encode(b64url(token)));
}

/** Tries one key. Returns the plaintext or null. */
export async function naiveTryKey(k, wire) {
  let token;
  try { token = unb64(new TextDecoder().decode(unb64(wire))); } catch { return null; }
  if (token.length < 57 || token[0] !== 0x80) return null;
  const { signing, encryption } = fernetKey(k);
  const body = token.slice(0, -32), mac = token.slice(-32);
  const expected = await hmac(signing, body);
  if (!expected.every((b, i) => b === mac[i])) return null;
  try {
    const aes = await subtle.importKey('raw', encryption, 'AES-CBC', false, ['decrypt']);
    const pt = await subtle.decrypt({ name: 'AES-CBC', iv: body.slice(9, 25) }, aes, body.slice(25));
    const text = new TextDecoder('utf-8', { fatal: true }).decode(pt);
    return /^[\P{C}\s]*$/u.test(text) ? text : null;
  } catch { return null; }
}

/** The all-zero HMAC key: every key shares it, so integrity is forgeable. */
export const macKeyIsZero = () => Array.from({ length: 23 }, (_, k) => fernetKey(k).signing.every(b => b === 0)).every(Boolean);

export function mismatchRate(limit = 300) {
  let bad = 0, total = 0;
  for (let a = 1; a < limit; a++) for (let b = 1; b < limit; b += 7) { total++; if (naiveFinal(naivePublic(b), a) !== naiveFinal(naivePublic(a), b)) bad++; }
  return bad / total;
}
