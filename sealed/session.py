"""End-to-end sessions between two identities.

A session starts with a two-message signed ephemeral key exchange (hs1, hs2) and then
encrypts every message with a fresh key from a per-direction HMAC ratchet. Envelopes are
plain dicts so they can travel through the relay as JSON; the relay never sees keys.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from . import crypto
from .encoding import EncodingError, b64d, b64e

MAX_SKIP = 64  # out-of-order messages we are willing to buffer keys for
MAX_PLAINTEXT = 8192  # bytes, UTF-8


class SessionError(Exception):
    """The envelope was rejected. `code` is safe to show to users."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Session:
    """An established session as seen from one side."""

    my_id: bytes
    peer_id: bytes
    session_id: bytes
    send_chain: bytes
    recv_chain: bytes
    send_n: int = 0
    recv_n: int = 0
    skipped: dict[int, bytes] = field(default_factory=dict)

    @property
    def sid(self) -> str:
        return b64e(self.session_id)

    def encrypt(self, text: str, *, iv: bytes | None = None) -> dict[str, Any]:
        plaintext = text.encode("utf-8")
        if len(plaintext) > MAX_PLAINTEXT:
            raise SessionError("too_long", f"messages are limited to {MAX_PLAINTEXT} bytes")
        message_key, self.send_chain = crypto.ratchet(self.send_chain)
        n = self.send_n
        self.send_n += 1
        iv = iv if iv is not None else os.urandom(12)
        aad = crypto.message_aad(self.session_id, n, self.my_id, self.peer_id)
        ciphertext = crypto.seal(message_key, iv, plaintext, aad)
        return {"kind": "msg", "sid": self.sid, "n": n, "iv": b64e(iv), "ct": b64e(ciphertext)}

    def decrypt(self, envelope: dict[str, Any]) -> str:
        try:
            n = envelope["n"]
            iv = b64d(envelope["iv"], 12)
            ciphertext = b64d(envelope["ct"], max_length=MAX_PLAINTEXT + 64)
        except (KeyError, EncodingError) as exc:
            raise SessionError("malformed", "malformed message envelope") from exc
        if not isinstance(n, int) or isinstance(n, bool) or n < 0 or n >= 2**31:
            raise SessionError("malformed", "invalid message counter")
        if envelope.get("sid") != self.sid:
            raise SessionError("unknown_session", "message belongs to another session")
        aad = crypto.message_aad(self.session_id, n, self.peer_id, self.my_id)

        if n < self.recv_n:
            key = self.skipped.get(n)
            if key is None:
                raise SessionError("replay", f"message #{n} was already received (replay)")
            plaintext = self._open(key, iv, ciphertext, aad)
            del self.skipped[n]
            return plaintext

        if n - self.recv_n > MAX_SKIP:
            raise SessionError("too_far", "message counter jumps too far ahead")
        # Derive forward on a copy, so a forged message cannot advance our state.
        chain, pending = self.recv_chain, {}
        for i in range(self.recv_n, n):
            pending[i], chain = crypto.ratchet(chain)
        message_key, next_chain = crypto.ratchet(chain)
        plaintext = self._open(message_key, iv, ciphertext, aad)
        self.skipped.update(pending)
        while len(self.skipped) > MAX_SKIP:
            del self.skipped[min(self.skipped)]
        self.recv_chain, self.recv_n = next_chain, n + 1
        return plaintext

    @staticmethod
    def _open(key: bytes, iv: bytes, ciphertext: bytes, aad: bytes) -> str:
        try:
            return crypto.open_(key, iv, ciphertext, aad).decode("utf-8")
        except crypto.CryptoError as exc:
            raise SessionError("auth_failed", "message failed authentication (tampered or wrong key)") from exc
        except UnicodeDecodeError as exc:
            raise SessionError("malformed", "message is not valid UTF-8") from exc


@dataclass
class PendingHandshake:
    peer_id: bytes
    ephemeral: crypto.Ephemeral


def initiate(me: crypto.Identity, peer_id: bytes, ephemeral: crypto.Ephemeral | None = None) -> tuple[PendingHandshake, dict[str, Any]]:
    eph = ephemeral or crypto.Ephemeral.generate()
    signature = me.sign(crypto.hs1_message(me.public, peer_id, eph.public))
    return PendingHandshake(peer_id, eph), {"kind": "hs1", "eph": b64e(eph.public), "sig": b64e(signature)}


def respond(
    me: crypto.Identity, peer_id: bytes, envelope: dict[str, Any], ephemeral: crypto.Ephemeral | None = None
) -> tuple[Session, dict[str, Any]]:
    """Validates hs1 from `peer_id` (the initiator) and returns our session plus hs2."""
    try:
        init_eph = b64d(envelope["eph"], 32)
        signature = b64d(envelope["sig"], 64)
    except (KeyError, EncodingError) as exc:
        raise SessionError("malformed", "malformed handshake") from exc
    try:
        crypto.verify(peer_id, signature, crypto.hs1_message(peer_id, me.public, init_eph))
    except crypto.CryptoError as exc:
        raise SessionError("bad_signature", "handshake signature does not match the contact's identity key") from exc
    eph = ephemeral or crypto.Ephemeral.generate()
    try:
        shared = eph.exchange(init_eph)
    except crypto.CryptoError as exc:
        raise SessionError("bad_key", "invalid ephemeral key") from exc
    transcript = crypto.transcript_hash(peer_id, me.public, init_eph, eph.public)
    i2r, r2i = crypto.derive_chains(shared, transcript)
    signature = me.sign(crypto.hs2_message(peer_id, me.public, init_eph, eph.public))
    session = Session(me.public, peer_id, transcript[:12], send_chain=r2i, recv_chain=i2r)
    return session, {"kind": "hs2", "eph": b64e(eph.public), "sig": b64e(signature)}


def complete(me: crypto.Identity, pending: PendingHandshake, envelope: dict[str, Any]) -> Session:
    """Validates hs2 and returns the initiator's session."""
    try:
        resp_eph = b64d(envelope["eph"], 32)
        signature = b64d(envelope["sig"], 64)
    except (KeyError, EncodingError) as exc:
        raise SessionError("malformed", "malformed handshake") from exc
    init_eph = pending.ephemeral.public
    try:
        crypto.verify(pending.peer_id, signature, crypto.hs2_message(me.public, pending.peer_id, init_eph, resp_eph))
    except crypto.CryptoError as exc:
        raise SessionError("bad_signature", "handshake signature does not match the contact's identity key") from exc
    try:
        shared = pending.ephemeral.exchange(resp_eph)
    except crypto.CryptoError as exc:
        raise SessionError("bad_key", "invalid ephemeral key") from exc
    transcript = crypto.transcript_hash(me.public, pending.peer_id, init_eph, resp_eph)
    i2r, r2i = crypto.derive_chains(shared, transcript)
    return Session(me.public, pending.peer_id, transcript[:12], send_chain=i2r, recv_chain=r2i)
