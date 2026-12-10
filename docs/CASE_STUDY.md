# Case study: breaking a homemade key exchange

`case-study/prototype/` holds the first prototype this project grew out of: a TCP chat with a "Diffie-Hellman" key exchange and Fernet encryption. It is kept as a worked example of why cryptographic protocols should not be improvised. `sealed/prototype_attack.py` and `tests/test_prototype_attack.py` reproduce each finding, and the lab's case-study panel runs the attack in the browser.

## Findings

| # | Finding | Impact | Evidence |
|---|---|---|---|
| 1 | `(5 ^ secret) % 23` uses XOR, not modular exponentiation | the "shared secret" is one of 23 integers: an eavesdropper tries them all in about a millisecond | `crack()`; lab "Crack it" |
| 2 | `(peer ^ secret) % 23` is not commutative | the two sides derive different keys for about 86 % of secret pairs, so decryption usually fails | `mismatch_rate()` |
| 3 | the key integer is padded to 32 bytes | Fernet's 16-byte HMAC key is all zeros for every possible key: anyone can forge a message that passes the integrity check | `forge()`, `mac_key_is_zero()` |
| 4 | no authentication of the peer | a man in the middle simply runs the exchange with both sides | — |
| 5 | an "unencrypted" mode on the same port | messages can be downgraded to plaintext | `TCPclient.py` option 2 |
| 6 | one `recv(1024)` per message | larger or split messages are truncated or corrupt the JSON | `TCPserver.py` |
| 7 | the server blocks on `input()` for the key and sleeps 8 s per UDP packet | one client at a time; presence updates are dropped | `TCPserver.py`, `UDPserver.py` |
| 8 | "broadcast" sent to `('', 6000)` | goes to localhost, not the LAN | `UDPclient.py` |
| 9 | chat logs in plaintext files | anyone with the disk reads the history | `save_chat_log` |

## Run it

```bash
python -m sealed crack-prototype
```

```
cracked in 9 attempts, 0.2 ms: key = 8
plaintext: 'meet me at 9, the code is 4512'
the peers disagree on the key for 86% of secret pairs.
Fernet's HMAC key is all zeros for every possible key, so anyone can forge messages that pass the integrity check.
```

## What Sealed does instead

See [PROTOCOL.md](PROTOCOL.md): X25519 with signed ephemeral keys, HKDF, an HMAC ratchet and AES-256-GCM, safety numbers, and framed, validated, rate-limited transport.
