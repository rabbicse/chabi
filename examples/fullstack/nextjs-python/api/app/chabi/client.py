"""The one interface the backend calls Chabi through (CONTRACT.md section 10), with
three implementations: rest.py, graphql.py and grpc.py."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

from .errors import upstream


@dataclass(frozen=True)
class ClientMeta:
    """Who the browser is (section 4.4). ``user_agent`` is already cut to 512 bytes."""

    user_agent: str = ""
    forwarded_for: str = ""


@dataclass(frozen=True)
class Tokens:
    access_token: str
    expires_in: int
    refresh_token: str
    refresh_expires_in: int
    session_id: str

    def __repr__(self) -> str:
        return f"Tokens(session_id={self.session_id!r})"


@dataclass(frozen=True)
class Introspection:
    active: bool
    sub: str = ""
    email: str = ""
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    session_id: str = ""


@dataclass(frozen=True)
class Profile:
    sub: str
    email: str
    name: str
    roles: list[str]
    permissions: list[str]


@dataclass(frozen=True)
class Session:
    id: str
    ip: str
    user_agent: str
    created_at: str  # RFC 3339, UTC, whole seconds, "Z"


@dataclass(frozen=True)
class MFAStatus:
    enabled: bool
    recovery_codes_left: int


@dataclass(frozen=True)
class TOTPSetup:
    secret: str
    otpauth_uri: str

    def __repr__(self) -> str:
        return "TOTPSetup(...)"


class ChabiClient(Protocol):
    name: str

    async def register(self, email: str, password: str, name: str, meta: ClientMeta) -> None: ...
    async def login(self, email: str, password: str, meta: ClientMeta) -> Tokens: ...
    async def login_mfa(self, mfa_token: str, code: str, meta: ClientMeta) -> Tokens: ...
    async def refresh(self, refresh_token: str, meta: ClientMeta) -> Tokens: ...
    async def logout(self, refresh_token: str, meta: ClientMeta) -> None: ...
    async def introspect(self, token: str, meta: ClientMeta) -> Introspection: ...
    async def me(self, access: str, meta: ClientMeta) -> Profile: ...
    async def sessions(self, access: str, meta: ClientMeta) -> list[Session]: ...
    async def revoke_session(self, access: str, session_id: str, meta: ClientMeta) -> None: ...
    async def mfa(self, access: str, meta: ClientMeta) -> MFAStatus: ...
    async def begin_totp(self, access: str, password: str, meta: ClientMeta) -> TOTPSetup: ...
    async def confirm_totp(self, access: str, code: str, meta: ClientMeta) -> list[str]: ...
    async def close(self) -> None: ...


TIMEOUT_SECONDS = 5.0


def basic(client_id: str, client_secret: str) -> str:
    """``Basic base64(id ":" secret)`` of the UTF-8 bytes, standard alphabet, padded."""
    raw = f"{client_id}:{client_secret}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def bearer(access: str) -> str:
    return "Bearer " + access


_TIME_RE = re.compile(r"^(\d{4}-\d\d-\d\d)[Tt ](\d\d:\d\d:\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$")


def rfc3339(value: object) -> str:
    """Section 7.3: any RFC 3339 time as UTC, whole seconds, ``Z``."""
    if not isinstance(value, str):
        raise upstream()
    m = _TIME_RE.fullmatch(value)
    if not m:
        raise upstream()
    offset = "+00:00" if m.group(4) in ("Z", "z") else m.group(4)
    try:
        when = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{offset}")
    except ValueError:
        raise upstream() from None
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_epoch(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Readers for transport answers: a member of the wrong type is upstream_error.


def s(obj: object, key: str, optional: bool = False) -> str:
    v = obj.get(key) if isinstance(obj, dict) else None
    if v is None and optional:
        return ""
    if not isinstance(v, str):
        raise upstream()
    return v


def i(obj: object, key: str, optional: bool = False) -> int:
    v = obj.get(key) if isinstance(obj, dict) else None
    if v is None and optional:
        return 0
    if not isinstance(v, int) or isinstance(v, bool):
        raise upstream()
    return v


def b(obj: object, key: str) -> bool:
    v = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(v, bool):
        raise upstream()
    return v


def strs(obj: object, key: str) -> list[str]:
    v = obj.get(key) if isinstance(obj, dict) else None
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise upstream()
    return list(v)


def obj(o: object, key: str) -> dict:
    v = o.get(key) if isinstance(o, dict) else None
    if not isinstance(v, dict):
        raise upstream()
    return v


def headers_for(meta: ClientMeta, authorization: str) -> dict[str, bytes | str]:
    """The headers every HTTP call carries (sections 4.4 and 4.8), and nothing else."""
    h: dict[str, bytes | str] = {"Authorization": authorization}
    if meta.forwarded_for:
        h["X-Forwarded-For"] = meta.forwarded_for
    if meta.user_agent:
        # Starlette decodes header bytes as latin-1; encoding back gives the browser's bytes.
        h["User-Agent"] = meta.user_agent.encode("latin-1", "replace")
    return h
