"""Writes tests/vectors/vectors.json: fixed keys and every intermediate value of a Sealed exchange.

The Python suite (test_vectors.py) checks this file against the live implementation and the
browser suite (web/tests/vectors.test.js) checks the WebCrypto implementation against it, so
both clients provably speak the same protocol. Regenerate with:
    python tests/vectors/generate.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sealed import crypto, session  # noqa: E402
from sealed.encoding import b64e  # noqa: E402


def seed(label: str) -> bytes:
    import hashlib

    return hashlib.sha256(f"Sealed test vector: {label}".encode()).digest()


def build() -> dict:
    alice, bob = crypto.Identity.from_seed(seed("alice identity")), crypto.Identity.from_seed(seed("bob identity"))
    a_eph, b_eph = crypto.Ephemeral.from_seed(seed("alice ephemeral")), crypto.Ephemeral.from_seed(seed("bob ephemeral"))
    nonce = seed("relay nonce")

    pending, hs1 = session.initiate(alice, bob.public, a_eph)
    bob_session, hs2 = session.respond(bob, alice.public, hs1, b_eph)
    alice_session = session.complete(alice, pending, hs2)

    shared = a_eph.exchange(b_eph.public)
    transcript = crypto.transcript_hash(alice.public, bob.public, a_eph.public, b_eph.public)
    i2r, r2i = crypto.derive_chains(shared, transcript)

    messages = []
    for i, (sender, receiver, text) in enumerate(
        [
            ("alice", alice_session, "Merhaba Bob! 🔐"),
            ("alice", alice_session, "İkinci mesaj: anahtar her mesajda değişir."),
            ("bob", bob_session, "Got both. Safety numbers match?"),
        ]
    ):
        chain_before = receiver.send_chain
        message_key, _ = crypto.ratchet(chain_before)
        envelope = receiver.encrypt(text, iv=seed(f"iv {i}")[:12])
        messages.append(
            {"from": sender, "text": text, "chain_key": b64e(chain_before), "message_key": b64e(message_key), "envelope": envelope}
        )

    return {
        "protocol": "Sealed/1",
        "alice": {"seed": b64e(alice.seed()), "public": b64e(alice.public), "fingerprint": crypto.short_fingerprint(alice.public)},
        "bob": {"seed": b64e(bob.seed()), "public": b64e(bob.public), "fingerprint": crypto.short_fingerprint(bob.public)},
        "auth": {"user": "alice", "nonce": b64e(nonce), "sig": b64e(alice.sign(crypto.LABEL_AUTH + nonce + b"alice"))},
        "alice_ephemeral": {"seed": b64e(seed("alice ephemeral")), "public": b64e(a_eph.public)},
        "bob_ephemeral": {"seed": b64e(seed("bob ephemeral")), "public": b64e(b_eph.public)},
        "hs1": hs1,
        "hs2": hs2,
        "shared": b64e(shared),
        "transcript": b64e(transcript),
        "session_id": alice_session.sid,
        "chain_i2r": b64e(i2r),
        "chain_r2i": b64e(r2i),
        "messages": messages,
        "safety_number": crypto.safety_number(alice.public, bob.public),
    }


if __name__ == "__main__":
    out = Path(__file__).with_name("vectors.json")
    out.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(f"wrote {out.relative_to(ROOT)}")
