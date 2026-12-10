# Sealed

**End-to-end encrypted chat over an untrusted relay, with a browser lab where you play the attacker.**

[![CI](https://github.com/esinbegumkaya/Sealed/actions/workflows/ci.yml/badge.svg)](https://github.com/esinbegumkaya/Sealed/actions/workflows/ci.yml)
[![Security Lab](https://github.com/esinbegumkaya/Sealed/actions/workflows/pages.yml/badge.svg)](https://esinbegumkaya.com/Sealed/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)

**▶ [Open the Security Lab](https://esinbegumkaya.com/Sealed/)**: Alice and Bob chat through a relay that you control. Read the wire, flip a bit, replay a packet, swap keys or run a full man-in-the-middle, and the page shows which defence caught each attack.

[![Sealed Security Lab: Alice and Bob, the relay's view of the traffic, and attacker controls](docs/images/lab.webp)](https://esinbegumkaya.com/Sealed/)

## What is in it

- **A protocol:** Ed25519 identities, signed X25519 ephemeral key exchange, HKDF-SHA256, a per-message HMAC ratchet and AES-256-GCM, plus Signal-style safety numbers and trust on first use. Specified in [docs/PROTOCOL.md](docs/PROTOCOL.md).
- **Two implementations of it:** Python (`cryptography`) and the browser (WebCrypto). Shared test vectors prove they produce the same bytes, and an end-to-end test has a Python client and a browser client talk to each other.
- **A relay server:** asyncio/aiohttp WebSocket server that authenticates users with a signed challenge, routes encrypted envelopes, queues them for offline users, and never sees plaintext. It also applies frame validation, rate limiting, Origin checks and a strict Content-Security-Policy.
- **Clients:** a web client (identity key is a non-extractable `CryptoKey` in IndexedDB) and a terminal client.
- **LAN discovery** over UDP broadcast.
- **Security engineering:** a STRIDE [threat model](docs/THREAT_MODEL.md), attack tests for each threat, Hypothesis fuzzing of every parser, and a [case study](docs/CASE_STUDY.md) that breaks a homemade key exchange.

```text
 Browser / CLI                         Relay (untrusted)                        Browser / CLI
┌──────────────┐  hello + signed    ┌────────────────────┐                   ┌──────────────┐
│ Ed25519 id   │──── challenge ────▶│ username ↔ key     │◀──────────────────│ Ed25519 id   │
│ X25519 eph   │                    │ presence, queue    │                   │ X25519 eph   │
│ HKDF chains  │── hs1/hs2/msg ────▶│ validates shape,   │──── deliver ─────▶│ HKDF chains  │
│ AES-256-GCM  │   (ciphertext)     │ sees metadata only │                   │ AES-256-GCM  │
└──────────────┘                    └────────────────────┘                   └──────────────┘
        ▲                       UDP 6000 beacon: "relay at 10.0.0.5:6001"              ▲
        └──────────────────── safety number compared out of band ──────────────────────┘
```

## The Security Lab

| | |
|---|---|
| [![A flipped bit rejected by AES-GCM](docs/images/lab-tamper.webp)](docs/images/lab-tamper.webp) | [![Full MITM exposed by different safety numbers](docs/images/lab-mitm.webp)](docs/images/lab-mitm.webp) |
| **Flip a bit.** Bob's AES-GCM tag check fails; the message is dropped and the session state does not move. | **Full MITM.** The relay hands both sides its own key and re-encrypts. It can read everything, until Alice and Bob compare safety numbers. |
| [![Breaking a homemade key exchange in 23 tries](docs/images/case-study.webp)](docs/images/case-study.webp) | [![The web client talking to the Python relay](docs/images/client.webp)](docs/images/client.webp) |
| **Case study.** A hand-rolled "Diffie-Hellman" (XOR mod 23) is broken in the browser in under a millisecond. | **Web client.** The real client, served by the relay, chatting end to end. |

The lab runs the real protocol code (`web/js/protocol.js`) with two real clients; only the relay is simulated so you can control it. It is a static page with no build step, available in English and Turkish, and it works on phones.

## Run it

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m sealed relay                           # relay + web client on http://127.0.0.1:6001
```

Open http://127.0.0.1:6001 in two browser windows (one private), sign in as two users and chat. http://127.0.0.1:6001/lab is the Security Lab.

Terminal client, in another shell:

```bash
python -m sealed chat --user alice --server ws://127.0.0.1:6001/ws
#   /users   /chat bob   /verify bob   /quit
```

On a LAN, start the relay with `--host 0.0.0.0 --announce` and leave out `--server`: the client finds the relay over UDP. Other commands:

```bash
python -m sealed relay --show-traffic      # log what the relay sees of each message (ciphertext only)
python -m sealed discover                  # list relays on the LAN
python -m sealed crack-prototype           # the case-study attack
docker compose up                          # relay in a container, registry in a volume
```

## Tests

| Suite | What it checks |
|---|---|
| `tests/test_session.py` | handshake, ratchet, out-of-order delivery; tampering, replay, reflection, key swapping, low-order keys, forward secrecy |
| `tests/test_relay.py` | the relay end to end with real clients: auth, impersonation, routing, offline queue, malformed frames, rate limit, Origin, headers, TOFU warnings, and that plaintext never reaches the relay |
| `tests/test_protocol_fuzz.py` | Hypothesis: arbitrary frames, bytes and envelopes only ever produce the expected errors |
| `tests/test_vectors.py` + `web/tests/vectors.test.js` | Python and WebCrypto agree byte for byte on `tests/vectors/vectors.json` |
| `web/tests/e2e/` | Playwright: every lab attack, the web client against the real relay, **Python ↔ browser interop**, mobile layout, axe-core accessibility |
| `tests/test_prototype_attack.py` | the case-study findings |

```bash
pip install -r requirements-dev.txt
ruff check . && mypy && bandit -q -c pyproject.toml -r sealed && pytest --cov
cd web && npm ci && npm test && npx playwright install chromium && npm run test:e2e
```

CI runs all of this on Python 3.10, 3.12 and 3.13, adds `pip-audit`, and builds the Docker image. `pages.yml` publishes the lab to GitHub Pages.

## Layout

```text
sealed/          crypto.py · session.py · protocol.py · relay.py · client.py · discovery.py · storage.py · cli.py
web/             index.html (Security Lab) · app.html (client) · js/protocol.js · js/lab.js · js/app.js
tests/           pytest suites · vectors/
docs/            PROTOCOL.md · THREAT_MODEL.md · CASE_STUDY.md
case-study/      the prototype the case study analyses
```

## Limits

The relay sees metadata (who talks to whom, when, how much). Sessions live in memory, so a restarted client runs a new handshake. There are no groups or attachments. This is a portfolio project and has not been audited; see [SECURITY.md](SECURITY.md).

## License

MIT. Inter and JetBrains Mono are bundled under the SIL Open Font License (`web/fonts/`).
