"""Cryptographic primitives of the Sealed protocol (see docs/PROTOCOL.md).

Everything here is a thin, explicit layer over `cryptography`: Ed25519 identities,
X25519 ephemeral key agreement, HKDF-SHA256, an HMAC-SHA256 symmetric ratchet and
AES-256-GCM. The browser client (web/js/protocol.js) implements the same functions
with WebCrypto; tests/vectors/vectors.json pins both to identical outputs.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = serialization.Encoding.Raw
RAW_PUB = serialization.PublicFormat.Raw
RAW_PRIV = serialization.PrivateFormat.Raw

LABEL_AUTH = b"Sealed/auth"
LABEL_HS1 = b"Sealed/hs1"
LABEL_HS2 = b"Sealed/hs2"
LABEL_TRANSCRIPT = b"Sealed/transcript"
LABEL_CHAINS = b"Sealed/chains"
LABEL_MSG = b"Sealed/msg"
LABEL_FP = b"Sealed/fingerprint"


class CryptoError(Exception):
    """Authentication or key agreement failed. Never leaks which check failed."""


# ── identities ────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Identity:
    """A long-term Ed25519 identity key pair."""

    private: Ed25519PrivateKey

    @classmethod
    def generate(cls) -> Identity:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> Identity:
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @property
    def public(self) -> bytes:
        return self.private.public_key().public_bytes(RAW, RAW_PUB)

    def seed(self) -> bytes:
        return self.private.private_bytes(RAW, RAW_PRIV, serialization.NoEncryption())

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)


def verify(public: bytes, signature: bytes, message: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError) as exc:
        raise CryptoError("signature verification failed") from exc


# ── ephemeral key agreement ───────────────────────────────────────────────────
@dataclass(frozen=True)
class Ephemeral:
    private: X25519PrivateKey

    @classmethod
    def generate(cls) -> Ephemeral:
        return cls(X25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> Ephemeral:
        return cls(X25519PrivateKey.from_private_bytes(seed))

    @property
    def public(self) -> bytes:
        return self.private.public_key().public_bytes(RAW, RAW_PUB)

    def exchange(self, peer_public: bytes) -> bytes:
        try:
            shared = self.private.exchange(X25519PublicKey.from_public_bytes(peer_public))
        except ValueError as exc:  # e.g. a low-order point yields all zeros
            raise CryptoError("key agreement failed") from exc
        return shared


def hs1_message(init_id: bytes, resp_id: bytes, init_eph: bytes) -> bytes:
    return LABEL_HS1 + init_id + resp_id + init_eph


def hs2_message(init_id: bytes, resp_id: bytes, init_eph: bytes, resp_eph: bytes) -> bytes:
    return LABEL_HS2 + init_id + resp_id + init_eph + resp_eph


def transcript_hash(init_id: bytes, resp_id: bytes, init_eph: bytes, resp_eph: bytes) -> bytes:
    return hashlib.sha256(LABEL_TRANSCRIPT + init_id + resp_id + init_eph + resp_eph).digest()


def derive_chains(shared: bytes, transcript: bytes) -> tuple[bytes, bytes]:
    """Returns (initiator→responder chain key, responder→initiator chain key)."""
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=transcript, info=LABEL_CHAINS).derive(shared)
    return okm[:32], okm[32:]


# ── symmetric ratchet ─────────────────────────────────────────────────────────
def ratchet(chain_key: bytes) -> tuple[bytes, bytes]:
    """One ratchet step: returns (message key, next chain key). Old keys cannot be recomputed."""
    message_key = hmac.new(chain_key, b"\x01", hashlib.sha256).digest()
    next_chain = hmac.new(chain_key, b"\x02", hashlib.sha256).digest()
    return message_key, next_chain


def message_aad(session_id: bytes, counter: int, sender_id: bytes, recipient_id: bytes) -> bytes:
    return LABEL_MSG + session_id + counter.to_bytes(4, "big") + sender_id + recipient_id


def seal(message_key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> bytes:
    return AESGCM(message_key).encrypt(iv, plaintext, aad)


def open_(message_key: bytes, iv: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(message_key).decrypt(iv, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("message authentication failed") from exc


# ── fingerprints ──────────────────────────────────────────────────────────────
def _digits(identity: bytes) -> str:
    digest = hashlib.sha512(LABEL_FP + identity).digest()
    return "".join(f"{int.from_bytes(digest[i:i + 5], 'big') % 100000:05d}" for i in range(0, 30, 5))


def safety_number(a: bytes, b: bytes) -> str:
    """60 digits in 12 groups, identical on both sides. Compare it out of band to rule out a MITM."""
    digits = "".join(sorted((_digits(a), _digits(b))))
    return " ".join(digits[i : i + 5] for i in range(0, 60, 5))


def short_fingerprint(identity: bytes) -> str:
    return hashlib.sha256(LABEL_FP + identity).hexdigest()[:16].upper()
