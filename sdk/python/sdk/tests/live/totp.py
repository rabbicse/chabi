"""The code an authenticator app would show, for the tests only (RFC 6238 with HMAC-SHA-1)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct


def totp(secret_base32: str, at: float) -> str:
    """The six digits of the 30-second step that ``at``, in seconds since the epoch, is in."""
    padded = secret_base32.upper() + "=" * (-len(secret_base32) % 8)
    digest = hmac.new(base64.b32decode(padded), struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"
