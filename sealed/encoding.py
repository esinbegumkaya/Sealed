"""Base64url without padding, used for every binary field on the wire."""

from __future__ import annotations

import base64
import binascii


class EncodingError(ValueError):
    """A field is not valid base64url or has the wrong length."""


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str, length: int | None = None, *, max_length: int = 1 << 16) -> bytes:
    if not isinstance(text, str) or len(text) > max_length * 2:
        raise EncodingError("expected a base64url string")
    if not all(c.isalnum() or c in "-_" for c in text):
        raise EncodingError("invalid base64url character")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise EncodingError("invalid base64url") from exc
    if b64e(data) != text:
        raise EncodingError("non-canonical base64url")
    if length is not None and len(data) != length:
        raise EncodingError(f"expected {length} bytes, got {len(data)}")
    return data
