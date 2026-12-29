"""RSA keys for tests. Making one takes a moment, so each size is made once."""

from __future__ import annotations

import base64
import threading
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

_lock = threading.Lock()
_cache: dict[int, tuple[rsa.RSAPrivateKey, dict[str, Any]]] = {}


def _b64(number: int) -> str:
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def fresh_rsa_key(bits: int = 2048) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    """A new key and its public half as a JWK (``kty``, ``n``, ``e`` only)."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    numbers = private.public_key().public_numbers()
    return private, {"kty": "RSA", "n": _b64(numbers.n), "e": _b64(numbers.e)}


def rsa_key(bits: int = 2048) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    """The one key of this size shared by every test."""
    with _lock:
        if bits not in _cache:
            _cache[bits] = fresh_rsa_key(bits)
        private, jwk = _cache[bits]
        return private, dict(jwk)
