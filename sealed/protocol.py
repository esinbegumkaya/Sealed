"""Wire format between clients and the relay: JSON objects in WebSocket text frames.

The relay validates the *shape* of everything it forwards (so it cannot be used to push
arbitrary data at clients) but cannot read message contents: envelopes are end-to-end
encrypted, see session.py.
"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_FRAME_BYTES = 32 * 1024
USERNAME = re.compile(r"^[a-z0-9_]{3,20}$")
B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
CLIENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

# Exact base64url lengths of fixed-size binary fields (no padding).
LEN_KEY = 43  # 32 bytes
LEN_SIG = 86  # 64 bytes
LEN_IV = 16  # 12 bytes
LEN_SID = 16  # 12 bytes
MAX_CT = 11_000  # base64url of 8 KiB plaintext + tag, with margin


class ProtocolError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _fail(message: str) -> ProtocolError:
    return ProtocolError("bad_frame", message)


def _b64(value: Any, *, exact: int | None = None, max_len: int | None = None) -> str:
    if not isinstance(value, str) or not B64URL.fullmatch(value):
        raise _fail("expected base64url")
    if exact is not None and len(value) != exact:
        raise _fail("field has the wrong length")
    if max_len is not None and len(value) > max_len:
        raise _fail("field is too long")
    return value


def _only(obj: dict[str, Any], *keys: str) -> None:
    extra = set(obj) - set(keys)
    if extra:
        raise _fail(f"unexpected field(s): {', '.join(sorted(extra))}")


def username(value: Any) -> str:
    if not isinstance(value, str) or not USERNAME.fullmatch(value):
        raise ProtocolError("bad_username", "usernames are 3–20 characters: a–z, 0–9 and _")
    return value


def parse(raw: str | bytes) -> dict[str, Any]:
    if len(raw) > MAX_FRAME_BYTES:
        raise ProtocolError("too_large", "frame exceeds 32 KiB")
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise _fail("frame is not valid JSON") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        raise _fail("frame must be an object with a 'type'")
    return obj


def envelope(env: Any) -> dict[str, Any]:
    """Validates an end-to-end envelope without being able to decrypt it."""
    if not isinstance(env, dict):
        raise _fail("envelope must be an object")
    kind = env.get("kind")
    if kind in ("hs1", "hs2"):
        _only(env, "kind", "eph", "sig")
        _b64(env.get("eph"), exact=LEN_KEY)
        _b64(env.get("sig"), exact=LEN_SIG)
    elif kind == "msg":
        _only(env, "kind", "sid", "n", "iv", "ct")
        _b64(env.get("sid"), exact=LEN_SID)
        _b64(env.get("iv"), exact=LEN_IV)
        _b64(env.get("ct"), max_len=MAX_CT)
        n = env.get("n")
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < 2**31:
            raise _fail("invalid counter")
    else:
        raise _fail("unknown envelope kind")
    return env


def client_frame(obj: dict[str, Any]) -> dict[str, Any]:
    """Validates a frame sent by a client to the relay."""
    kind = obj["type"]
    if kind == "hello":
        _only(obj, "type", "user", "identity", "sig")
        username(obj.get("user"))
        _b64(obj.get("identity"), exact=LEN_KEY)
        _b64(obj.get("sig"), exact=LEN_SIG)
    elif kind == "send":
        _only(obj, "type", "to", "id", "envelope")
        username(obj.get("to"))
        if not isinstance(obj.get("id"), str) or not CLIENT_ID.fullmatch(obj["id"]):
            raise _fail("invalid message id")
        envelope(obj.get("envelope"))
    elif kind == "ping":
        _only(obj, "type")
    else:
        raise _fail(f"unknown frame type '{kind}'")
    return obj


def dumps(obj: dict[str, Any]) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
