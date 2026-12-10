# The Sealed protocol

Sealed runs end-to-end encryption between clients and treats the relay as an untrusted router. This document is normative for both implementations: `sealed/` (Python, `cryptography`) and `web/js/protocol.js` (WebCrypto). `tests/vectors/vectors.json` pins every intermediate value; both test suites check against it.

Notation: `‖` is concatenation, `b64u` is base64url without padding, all integers are big-endian. Labels are ASCII strings such as `"Sealed/hs1"`.

## 1. Identities

Each user owns a long-term **Ed25519** key pair. The 32-byte public key is the user's identity.

- Python stores the 32-byte seed in `~/.sealed/<user>/identity.json`, optionally encrypted with AES-256-GCM under a scrypt key (N=2¹⁵, r=8, p=1).
- Browsers generate a **non-extractable** `CryptoKey` and keep it in IndexedDB: scripts can sign with it but cannot read it.

## 2. Relay authentication

```
relay  → client  {"type":"challenge","nonce":b64u(32 random bytes),"server":id}
client → relay   {"type":"hello","user":u,"identity":b64u(pub),"sig":b64u(Ed25519(priv, "Sealed/auth" ‖ nonce ‖ utf8(u)))}
relay  → client  {"type":"welcome","user":u,"server":id}
```

The relay binds a username to the first identity that proves possession of its key (trust on first use at the relay). A later login with a different key is rejected with `identity_mismatch`. Usernames match `^[a-z0-9_]{3,20}$`.

After login the relay pushes `{"type":"presence","users":[{user, identity, online, last_seen}]}` on every change. Clients **pin** the first identity they see for each contact and refuse a changed key until the user verifies the new safety number.

## 3. Handshake

Initiator *I* (identity `Iid`) starts a session with responder *R* (`Rid`). Both identities come from the directory.

```
I: e_I ← X25519 keygen
I → R  hs1 = {"kind":"hs1","eph":b64u(E_I),"sig":b64u(Sign_I("Sealed/hs1" ‖ Iid ‖ Rid ‖ E_I))}

R: verify sig with Iid; e_R ← X25519 keygen
R → I  hs2 = {"kind":"hs2","eph":b64u(E_R),"sig":b64u(Sign_R("Sealed/hs2" ‖ Iid ‖ Rid ‖ E_I ‖ E_R))}

both:  shared     = X25519(e, E_peer)                 (all-zero output is rejected)
       transcript = SHA-256("Sealed/transcript" ‖ Iid ‖ Rid ‖ E_I ‖ E_R)
       okm        = HKDF-SHA256(ikm=shared, salt=transcript, info="Sealed/chains", L=64)
       CK_I→R = okm[0:32], CK_R→I = okm[32:64]
       session id = transcript[0:12]
```

Signing both identities and both ephemeral keys stops an attacker from swapping keys or reflecting a handshake. Ephemeral keys are discarded once the chains are derived, so a later compromise of an identity key does not reveal past sessions.

If both sides start at the same time, the handshake from the lexicographically smaller username wins and the other side answers it.

## 4. Messages

Each direction has a symmetric ratchet:

```
MK_n     = HMAC-SHA256(CK_n, 0x01)
CK_{n+1} = HMAC-SHA256(CK_n, 0x02)

aad = "Sealed/msg" ‖ session id ‖ u32(n) ‖ sender id ‖ recipient id
msg = {"kind":"msg","sid":b64u(session id),"n":n,"iv":b64u(12 random bytes),"ct":b64u(AES-256-GCM(MK_n, iv, utf8(text), aad))}
```

The receiver:

- derives forward on a copy and commits the new state only after the tag verifies, so a forged message cannot desynchronise it;
- accepts counters up to 64 ahead and keeps the skipped keys (up to 64) for late arrivals;
- rejects a counter it has already used (`replay`), a jump of more than 64 (`too_far`) and anything for another session;
- binds direction in the AAD, so a message reflected back to its sender fails.

Plaintext is limited to 8 KiB.

## 5. Safety numbers

```
digits(id) = for i in 0,5,…,25: (u40(SHA-512("Sealed/fingerprint" ‖ id)[i:i+5]) mod 100000) as 5 digits
safety(a,b) = the two 30-digit strings, sorted and joined, in 12 groups of 5
```

Both sides compute the same 60 digits. If a relay substitutes identity keys (a full man in the middle), the numbers differ, and comparing them out of band exposes it.

## 6. Relay frames

| Client → relay | Fields |
|---|---|
| `hello` | `user`, `identity`, `sig` |
| `send` | `to`, `id` (client id, 1–32 chars), `envelope` (hs1, hs2 or msg) |
| `ping` | — |

| Relay → client | Fields |
|---|---|
| `challenge`, `welcome`, `presence` | see above |
| `deliver` | `from`, `envelope` |
| `sent` | `id`, `queued` (recipient offline) |
| `error` | `code`, `message` |

The relay validates every frame's shape (exact key lengths, allowed fields, base64url) before forwarding, limits frames to 32 KiB, rate-limits each connection (token bucket, 10/s, burst 30), queues up to 50 envelopes per offline user for an hour, checks the WebSocket `Origin`, and serves the web client with a strict Content-Security-Policy.

## 7. LAN discovery

With `--announce`, the relay broadcasts `{"service":"sealed","v":1,"port":6001,"server":id}` to UDP `255.255.255.255:6000` every 2 s. `python -m sealed discover` and the CLI listen for it. Only the relay is announced: identities always come from the authenticated relay, so a spoofed beacon can at most send a client to a relay that cannot read its messages.

## 8. Not covered

- **Metadata:** the relay sees who talks to whom, when and how much.
- **Post-compromise security inside a session:** the ratchet is symmetric only. A new handshake, run on every reconnect, heals it.
- **Groups, attachments, persistent sessions across restarts.**
