"""What the SDK returns. Each result keeps Chabi's answer as received in ``raw``.

``repr()`` of a result that holds a token, a code or a device token does not show it, and
that of a user or an invitation does not show the values of custom fields.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

FieldValue = str | int | bool
"""The value of a custom user field. ``True`` is an ``int`` to Python: ask for ``bool`` first."""


def _field_value(value: Any) -> bool:
    if type(value) is int:
        return -(1 << 63) <= value < (1 << 63)
    return type(value) in (str, bool)


def field_values(value: Any) -> dict[str, FieldValue] | None:
    """The values in a member ``fields`` of an answer or a token: none when it is absent or null,
    and ``None`` when it is not an object of strings, whole numbers of 64 bits and booleans."""
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(_field_value(one) for one in value.values()):
        return None
    return dict(value)


@dataclass(frozen=True)
class User:
    id: str
    email: str
    name: str
    email_verified: bool
    # It has the values of the fields too: neither is in repr().
    raw: Mapping[str, Any] = field(repr=False)
    fields: Mapping[str, FieldValue] = field(default_factory=dict, repr=False, kw_only=True)
    """The values of the user's custom fields, by the name of the field; empty when there are none."""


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

    recovery_codes: tuple[str, ...] = ()
    """Set only by a sign-in that finished setting up MFA. Chabi shows them this once."""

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

    recovery_codes: tuple[str, ...] = ()
    """Set only by a sign-in that finished setting up MFA. Chabi shows them this once."""

    def __repr__(self) -> str:
        return (
            f"Authorization(redirect_uri={self.redirect_uri!r}, expires_in={self.expires_in!r})"
        )


@dataclass(frozen=True)
class TotpSetup:
    """A new authenticator secret that waits for its first code. ``repr()`` shows neither."""

    secret: str = field(repr=False)
    otpauth_uri: str = field(repr=False)
    """Show it to the user as a QR code."""
    expires_in: int
    raw: Mapping[str, Any] = field(repr=False)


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
class Group:
    """A set of users of a tenant who all have the roles of the group."""

    id: str
    tenant_id: str
    name: str
    description: str
    created_at: str
    """As Chabi sent it (RFC 3339), and so is ``updated_at``."""
    updated_at: str
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class Role:
    """A role of a tenant, with the names of its permissions."""

    id: str
    tenant_id: str
    name: str
    description: str
    permissions: tuple[str, ...]
    created_at: str
    """As Chabi sent it (RFC 3339), and so is ``updated_at``."""
    updated_at: str
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class Invitation:
    """An invitation as an administrator sees it. It never holds the token."""

    id: str
    tenant_id: str
    email: str
    name: str
    """Empty when none was given."""
    status: str
    """``pending``, ``accepted``, ``revoked`` or ``expired``."""
    role_ids: tuple[str, ...]
    """Can name roles that have been deleted since, and so can ``group_ids`` for groups."""
    group_ids: tuple[str, ...]
    invited_by_type: str
    """``root`` or ``user``."""
    invited_by: str
    """Who sent it last: a user ID when ``invited_by_type`` is ``user``."""
    mailed: bool
    """Whether Chabi mailed the current token, and so gave it to nobody else."""
    user_id: str | None
    """The user it created; ``None`` until it is accepted."""
    expires_at: str
    """As Chabi sent it (RFC 3339), and so are the other times."""
    created_at: str
    updated_at: str
    closed_at: str | None
    """When it was accepted or revoked; ``None`` before."""
    # As with a user: the values, and raw which has them too, are not in repr().
    fields: Mapping[str, FieldValue] = field(repr=False)
    """The values that the user is to get. Empty unless the status is ``pending``."""
    raw: Mapping[str, Any] = field(repr=False)


@dataclass(frozen=True)
class SentInvitation:
    """What making an invitation, or sending it again, gives. ``repr()`` does not show the token."""

    invitation: Invitation
    token: str | None = field(repr=False)
    """A secret, shown this once: whoever has it can create the account. ``None`` when Chabi mailed it."""
    raw: Mapping[str, Any] = field(repr=False)


@dataclass(frozen=True)
class InvitationInfo:
    """What the person who is invited sees before accepting."""

    tenant_name: str
    email: str
    name: str
    """Empty when the administrator gave none."""
    expires_at: str
    """As Chabi sent it (RFC 3339)."""
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class SignUpField:
    """What a sign-up form needs to know about a field that users fill in themselves."""

    name: str
    """The key of the value in ``fields``."""
    label: str
    type: str
    """``string``, ``integer`` or ``boolean``."""
    options: tuple[str, ...]
    """The only values a ``string`` can have; empty when any text is allowed and for the other types."""
    max_length: int
    """The most characters a ``string`` can have; 0 for the other types."""
    required_at_sign_up: bool
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class Forwarded:
    """The user a call is made for, as the application's own server saw them.

    Chabi keeps both with the session and in its audit log, and limits sign-ins per address.

    ``ip`` is one IPv4 or IPv6 address, with no port and no zone. Chabi uses it only with
    ``CHABI_TRUST_PROXY_HEADERS=true``, and sees this server's address otherwise. Take it
    from the connection or from a proxy you run: what a user can write into a header is not
    an address to pass on. This server has to reach Chabi directly, or through a proxy
    that leaves ``X-Forwarded-For`` as it is: Chabi takes the last address in it, so behind a
    proxy that adds the one it sees, that is this server's, and ``ip`` is ignored without a
    word. ``user_agent`` is the user's ``User-Agent`` header; it is cut to
    512 characters.
    """

    ip: str | None = None
    user_agent: str | None = None
