# Threat model

## Assets

Message contents, the integrity and order of messages, identity keys, and the binding between a username and its key.

## Actors

| Actor | Can | Cannot (by design) |
|---|---|---|
| Passive network observer | read all traffic between clients and relay | read or alter messages (TLS is recommended in front of the relay; the payload is end-to-end encrypted anyway) |
| Malicious or compromised relay | read metadata, drop, delay, reorder, replay, alter frames, lie about identities | read messages, forge messages, replay undetected, swap handshake keys; a full identity substitution is visible in the safety numbers |
| Another user | message anyone, try to take a username | impersonate an existing username (challenge signature + identity binding) |
| Malicious web page | open a WebSocket to a local relay | use another origin's identity (non-extractable keys, per-origin IndexedDB, Origin check) |
| LAN attacker | send fake discovery beacons | read messages through a fake relay |

## STRIDE

| Threat | Example | Mitigation | Tested in |
|---|---|---|---|
| **S**poofing | log in as `alice` | Ed25519 challenge; username bound to the first key | `test_relay.py::test_username_cannot_be_taken_over_with_another_key`, `test_bad_challenge_signature_is_rejected` |
| Spoofing | relay hands out its own key as Bob's | TOFU pins, safety numbers | `test_identity_change_is_flagged_by_tofu`, lab "Full MITM" |
| **T**ampering | flip a ciphertext bit | AES-GCM tag over ciphertext and AAD | `test_tampered_ciphertext_is_rejected_and_state_is_unchanged`, lab "Flip a bit" |
| Tampering | swap the ephemeral key | handshake signatures cover both keys and identities | `test_mitm_with_own_ephemeral_key_fails_signature`, lab "Swap keys" |
| Tampering | replay or reflect a message | per-direction counters, direction in AAD | `test_replay_is_rejected`, `test_reflection_attack_is_rejected` |
| **R**epudiation | — | out of scope; messages are deniable to third parties by design (no signatures on messages) | — |
| **I**nformation disclosure | relay logs | relay only ever handles ciphertext | `test_relay_never_sees_plaintext` |
| Information disclosure | stolen device later | per-session ephemeral keys and per-message ratchet keys | `test_forward_secrecy_old_keys_cannot_be_recomputed_from_current_chain` |
| **D**enial of service | flood the relay | frame size limit, rate limit, connection cap, bounded queues | `test_rate_limit`, `test_protocol_rejects_oversized_frames` |
| Denial of service | malformed input crashes a parser | strict validation; property-based fuzzing | `test_protocol_fuzz.py` (Hypothesis) |
| **E**levation of privilege | script injection in the web client | no `innerHTML` with unescaped data, CSP `script-src 'self'`, no inline scripts | axe and Playwright tests run with the CSP |

## Residual risks

- Metadata is visible to the relay.
- TOFU trusts the first key it sees; users must compare safety numbers to be sure.
- No post-compromise security within one session.
- The relay registry is a JSON file; there is no account recovery.
