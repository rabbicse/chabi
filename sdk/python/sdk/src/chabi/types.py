"""What the SDK returns. Each result keeps Chabi's answer as received in ``raw``.

``repr()`` of a result that holds a token, a code or a device token does not show it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class User:
    id: str
    email: str
    name: str
    email_verified: bool
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class Profile(User):
    roles: tuple[str, ...]
    permissions: tuple[str, ...]


@dataclass(frozen=True)
class DeviceGrant:
    id: str
    # A remembered-device token stands in for the MFA step: kept out of repr().
    token: str | None = field(repr=False)


@dataclass(frozen=True, repr=False)
class Tokens:
    access_token: str
    token_type: str
    expires_in: int
    expires_at: float
    refresh_token: str | None
    refresh_expires_in: int | None
    session_id: str | None
    scope: str | None
    id_token: str | None
    device: DeviceGrant | None
    user: User | None
    raw: Mapping[str, Any]

    def __repr__(self) -> str:
        return f"Tokens(session_id={self.session_id!r}, expires_in={self.expires_in!r})"


@dataclass(frozen=True, repr=False)
class Authorization:
    code: str
    state: str
    redirect_uri: str
    redirect_to: str
    expires_in: int
    iss: str
    device: DeviceGrant | None
    raw: Mapping[str, Any]

    def __repr__(self) -> str:
        return (
            f"Authorization(redirect_uri={self.redirect_uri!r}, expires_in={self.expires_in!r})"
        )


@dataclass(frozen=True)
class Introspection:
    active: bool
    sub: str | None
    tid: str | None
    client_id: str | None
    sid: str | None
    email: str | None
    roles: tuple[str, ...]
    permissions: tuple[str, ...]
    iss: str | None
    exp: int | None
    iat: int | None
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class Forwarded:
    """The end user's address and user agent, passed on by a confidential client."""

    ip: str | None = None
    user_agent: str | None = None
