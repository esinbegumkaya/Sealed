"""Local key storage for the CLI: identity seed (optionally passphrase-protected) and TOFU pins."""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import crypto
from .encoding import b64d, b64e

MAGIC = "sealed-identity"


def home(user: str, base: Path | None = None) -> Path:
    root = base or Path(os.environ.get("SEALED_HOME", Path.home() / ".sealed"))
    path = root / user
    path.mkdir(parents=True, exist_ok=True)
    return path


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8"))


def save_identity(path: Path, identity: crypto.Identity, passphrase: str | None = None) -> None:
    seed = identity.seed()
    if passphrase:
        salt, iv = os.urandom(16), os.urandom(12)
        blob = {
            "format": MAGIC,
            "kdf": "scrypt-n15-r8-p1",
            "salt": b64e(salt),
            "iv": b64e(iv),
            "seed": b64e(AESGCM(_kdf(passphrase, salt)).encrypt(iv, seed, MAGIC.encode())),
        }
    else:
        blob = {"format": MAGIC, "kdf": "none", "seed": b64e(seed)}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(blob), "utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def load_identity(path: Path, passphrase: str | None = None) -> crypto.Identity:
    blob = json.loads(path.read_text("utf-8"))
    if blob.get("format") != MAGIC:
        raise ValueError("not a Sealed identity file")
    if blob["kdf"] == "none":
        return crypto.Identity.from_seed(b64d(blob["seed"], 32))
    if not passphrase:
        raise ValueError("this identity is protected by a passphrase")
    key = _kdf(passphrase, b64d(blob["salt"], 16))
    try:
        seed = AESGCM(key).decrypt(b64d(blob["iv"], 12), b64d(blob["seed"]), MAGIC.encode())
    except Exception as exc:  # InvalidTag
        raise ValueError("wrong passphrase") from exc
    return crypto.Identity.from_seed(seed)


def load_pins(path: Path) -> dict[str, bytes]:
    if not path.exists():
        return {}
    return {user: b64d(key, 32) for user, key in json.loads(path.read_text("utf-8")).items()}


def save_pins(path: Path, pins: dict[str, bytes]) -> None:
    path.write_text(json.dumps({u: b64e(k) for u, k in sorted(pins.items())}, indent=2), "utf-8")
