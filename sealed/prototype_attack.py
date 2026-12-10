"""Case study: breaking a homemade key exchange.

The first prototype of this project (case-study/prototype/TCPclient.py, case-study/prototype/TCPserver.py) computed its
"Diffie-Hellman" values as `(5 ^ secret) % 23`. In Python `^` is XOR, not exponentiation, and
the result is reduced mod 23, so the shared key is one of 23 integers. An eavesdropper who
records one TCP conversation tries all 23 Fernet keys and reads the message. The same
arithmetic makes the two sides disagree on the key for most secret pairs, and padding the
integer to 32 bytes leaves Fernet's HMAC key all zeros, so messages can be forged.
"""

from __future__ import annotations

import argparse
import base64
import json
import time
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken


# ── prototype arithmetic, copied from case-study/prototype/TCPclient.py and case-study/prototype/TCPserver.py ──
def proto_public(secret: int) -> int:
    return (5 ^ secret) % 23


def proto_final(peer_public: int, secret: int) -> int:
    return (peer_public ^ secret) % 23


def proto_fernet(final_key: int) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(int.to_bytes(final_key, length=32, byteorder="big")))


@dataclass
class Capture:
    """What a passive observer sees on the wire in one encrypted prototype chat."""

    user: str
    initiator_public: int
    responder_public: int
    encrypted_message: str


def simulate(message: str, initiator_secret: int, responder_secret: int) -> tuple[Capture, bool]:
    a_pub, b_pub = proto_public(initiator_secret), proto_public(responder_secret)
    k_init, k_resp = proto_final(b_pub, initiator_secret), proto_final(a_pub, responder_secret)
    token = proto_fernet(k_init).encrypt(message.encode())
    capture = Capture("alice", a_pub, b_pub, base64.b64encode(token).decode())
    return capture, k_init == k_resp


def crack(capture: Capture) -> tuple[int, str, int] | None:
    """Returns (key, plaintext, attempts) or None.

    The prototype pads the key integer to 32 bytes, so Fernet's 16-byte HMAC key is all zeros for every
    candidate: the MAC check always passes and the only signal is whether the AES-CBC output
    is valid padding and readable text.
    """
    token = base64.b64decode(capture.encrypted_message)
    for attempt, key in enumerate(range(23), start=1):
        try:
            text = proto_fernet(key).decrypt(token).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError):
            continue
        if text.isprintable():
            return key, text, attempt
    return None


def forge(text: str, key: int) -> str:
    """An attacker-made message that passes the receiver's integrity check (all-zero HMAC key)."""
    return base64.b64encode(proto_fernet(key).encrypt(text.encode())).decode()


def mac_key_is_zero() -> bool:
    return all(int.to_bytes(k, length=32, byteorder="big")[:16] == bytes(16) for k in range(23))


def mismatch_rate(limit: int = 1000) -> float:
    """Share of secret pairs in [1, limit) for which the two peers derive different keys."""
    bad = total = 0
    for a in range(1, limit):
        for b in range(1, limit, 7):
            total += 1
            bad += proto_final(proto_public(b), a) != proto_final(proto_public(a), b)
    return bad / total


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="sealed crack-prototype", description=__doc__.splitlines()[0])
    parser.add_argument("--message", default="meet me at 9, the code is 4512")
    parser.add_argument("--capture", help="JSON file with user, initiator_public, responder_public, encrypted_message")
    args = parser.parse_args(argv)
    if args.capture:
        with open(args.capture, encoding="utf-8") as fh:
            capture = Capture(**json.load(fh))
    else:
        capture, agreed = simulate(args.message, initiator_secret=17, responder_secret=11)
        print("prototype conversation recorded on the wire:")
        print(json.dumps(capture.__dict__, indent=2))
        print(f"(did both peers even derive the same key? {'yes' if agreed else 'no'})\n")
    started = time.perf_counter()
    result = crack(capture)
    elapsed = (time.perf_counter() - started) * 1000
    if result is None:
        print("no key in the 23-value key space decrypts this message")
        return
    key, plaintext, attempts = result
    print(f"cracked in {attempts} attempts, {elapsed:.1f} ms: key = {key}")
    print(f"plaintext: {plaintext!r}")
    print(f"\nthe peers disagree on the key for {mismatch_rate(300):.0%} of secret pairs.")
    if mac_key_is_zero():
        print("Fernet's HMAC key is all zeros for every prototype key, so anyone can forge messages that pass the integrity check.")
