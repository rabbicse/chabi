"""Sealed cookie values (CONTRACT.md section 3.2): HKDF-SHA256 key, AES-256-GCM with
the full cookie name as additional data, base64url(nonce || ciphertext || tag)."""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SESSION_INFO = "chabi-example session v1"
MFA_INFO = "chabi-example mfa v1"

_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NONCE = 12
_TAG = 16


def derive_key(secret: str, info: str) -> bytes:
    raw = secret.encode("utf-8")
    if len(raw) < 32:
        raise ValueError("the session secret must be at least 32 bytes")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes(32), info=info.encode("ascii")).derive(raw)


class Sealer:
    def __init__(self, secret: str, info: str) -> None:
        self._aead = AESGCM(derive_key(secret, info))

    def seal(self, name: str, payload: dict[str, Any], nonce: bytes | None = None) -> str:
        nonce = nonce if nonce is not None else os.urandom(_NONCE)
        plain = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        sealed = nonce + self._aead.encrypt(nonce, plain, name.encode("ascii"))
        return base64.urlsafe_b64encode(sealed).rstrip(b"=").decode("ascii")

    def open(self, name: str, value: str) -> dict[str, Any] | None:
        """The payload, or None when the value does not open under this name."""
        if not value or not _VALUE_RE.fullmatch(value):
            return None
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        except ValueError:
            return None
        if len(raw) < _NONCE + 1 + _TAG:
            return None
        try:
            plain = self._aead.decrypt(raw[:_NONCE], raw[_NONCE:], name.encode("ascii"))
        except InvalidTag:
            return None
        try:
            payload = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        return payload if isinstance(payload, dict) else None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def session_payload(payload: dict[str, Any] | None) -> dict[str, Any] | None:
    """Checks the members of a session payload (section 3.3)."""
    if payload is None:
        return None
    for key in ("access_token", "refresh_token", "session_id"):
        if not isinstance(payload.get(key), str):
            return None
    if not _is_int(payload.get("expires_at")):
        return None
    return payload


def mfa_payload(payload: dict[str, Any] | None, now: float) -> dict[str, Any] | None:
    """Checks the members of an MFA payload and that it has not expired."""
    if payload is None or not isinstance(payload.get("mfa_token"), str):
        return None
    exp = payload.get("expires_at")
    if not _is_int(exp) or exp <= now:
        return None
    return payload
