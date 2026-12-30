"""Offline verification of Chabi access tokens. New, not independently reviewed, not published yet.

A ``Verifier`` checks an access token against the keys Chabi publishes, without a
call to Chabi for each token. Its rules follow those of Chabi's own verifier
(``src/jwt`` and ``src/guard``), but it is not an exact copy of it. For one: a payload
that repeats a claim, with a value of the wrong type first, is refused there; here the
last value is the one that is read. Such a payload has to be signed with Chabi's key.

PyJWT checks the signature, the times and the audience. This module compares the issuer
itself and decides everything PyJWT is lenient about or does not know: the exact form
of the token string, which algorithms are accepted, which key may verify which
algorithm (``chabi.jwks``), the types of the claims, and that the token is an access
token.

Only bearer tokens are accepted. A token that is bound to a client's key (DPoP), which is
any token with a ``cnf`` claim, is refused with the reason ``cnf``, because the proof that
must come with it is not checked here. A service that wants such tokens can ask Chabi
(introspection), which reports the key in ``cnf``; it still has to check the proof itself.
In Go, Chabi's ``src/guard`` checks it.

A refusal is a ``TokenError``. Its ``str()`` is its code and nothing else; ``reason``
is one of ``REASONS``, for the server's own records, never a value from the token.
"""

from __future__ import annotations

import base64
import json
import math
import re
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

import jwt

from .errors import ForbiddenError, TokenError
from .jwks import ALGORITHMS, KeyCache, _not_json
from .types import FieldValue, field_values

__all__ = [
    "ALGORITHMS",
    "MAX_LEEWAY",
    "MAX_TOKEN_BYTES",
    "REASONS",
    "Claims",
    "Verifier",
    "bearer_token",
]

# The longest token that is looked at, in bytes, as in src/jwt.
MAX_TOKEN_BYTES = 16 * 1024

# The most clock difference, in seconds, that a verifier may be told to tolerate.
MAX_LEEWAY = 300.0

# Every value ``TokenError.reason`` can have here.
REASONS: tuple[str, ...] = (
    "size",
    "malformed",
    "algorithm",
    "kid",
    "unknown key",
    "signature",
    "iss",
    "aud",
    "sub",
    "exp",
    "nbf",
    "claims",
    "token_use",
    "cnf",
    "verification",
    "no bearer token",
)

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_SEGMENT = "[A-Za-z0-9_-]+"
_FORM = re.compile(rf"({_SEGMENT})\.({_SEGMENT})\.({_SEGMENT})")

# The value of an Authorization header that carries a bearer token.
_BEARER = re.compile(r"bearer +(\S+)", re.IGNORECASE)

_HEADER_NAMES = frozenset({"alg", "typ", "kid"})

# The claims src/jwt decodes, by the type it decodes each into.
_STRING_CLAIMS = (
    "iss",
    "sub",
    "jti",
    "sid",
    "tid",
    "client_id",
    "email",
    "token_use",
    "name",
    "nonce",
    "at_hash",
)
_NUMBER_CLAIMS = ("exp", "nbf", "iat", "auth_time")
_LIST_CLAIMS = ("roles", "permissions", "amr")
_CLAIM_NAMES = frozenset(
    _STRING_CLAIMS + _NUMBER_CLAIMS + _LIST_CLAIMS + ("aud", "email_verified", "cnf", "fields")
)

@dataclass(frozen=True)
class Claims:
    """The claims of a verified access token. ``raw`` is the whole payload.

    Only the top level of ``raw`` is read-only: the lists and objects inside it are not.
    ``repr()`` shows neither ``raw`` nor the values of the user's custom fields, which are in both.
    """

    iss: str
    sub: str
    aud: tuple[str, ...]
    exp: int
    nbf: int | None
    iat: int | None
    jti: str | None
    sid: str | None
    tid: str | None
    client_id: str | None
    email: str | None
    roles: tuple[str, ...]
    permissions: tuple[str, ...]
    raw: Mapping[str, Any] = field(repr=False)
    amr: tuple[str, ...] = ()
    """How the user signed in, such as ``("pwd", "otp", "mfa")``; empty when the token does not say."""
    fields: Mapping[str, FieldValue] = field(default_factory=dict, repr=False)
    """The values of the custom fields that the application has in its tokens, as they were when this
    one was issued, by the name of the field; empty when it has none. Read-only."""

    def has_permission(self, permission: str) -> bool:
        """Whether the token carries exactly this permission; case counts."""
        return permission in self.permissions

    def has_role(self, role: str) -> bool:
        """Whether the token carries exactly this role; case counts."""
        return role in self.roles

    def require_permissions(self, *permissions: str) -> Claims:
        """These claims if they carry every one of ``permissions``; with none named, always.

        Raises ``ForbiddenError`` (answer 403).
        """
        if not all(self.has_permission(one) for one in permissions):
            raise ForbiddenError()
        return self

    def require_any_role(self, *roles: str) -> Claims:
        """These claims if they carry at least one of ``roles``; with none named, never.

        Raises ``ForbiddenError`` (answer 403).
        """
        if not any(self.has_role(one) for one in roles):
            raise ForbiddenError()
        return self


def bearer_token(authorization: str | None) -> str | None:
    """The token of an ``Authorization`` header value ``Bearer <token>``, else ``None``.

    The scheme is read in any letter case and is followed by one or more spaces. A
    token holds no white space, and nothing may come before the scheme or after the
    token.
    """
    if not isinstance(authorization, str):
        return None
    match = _BEARER.fullmatch(authorization)
    return None if match is None else match.group(1)


def need_bearer(authorization: str | None) -> str:
    token = bearer_token(authorization)
    if token is None:
        raise TokenError("missing_token", "no bearer token")
    return token


def _refused(reason: str, code: str = "invalid_token") -> TokenError:
    return TokenError(code, reason)


def _well_formed(token: str) -> bool:
    """Whether ``token`` is three base64url segments exactly as Go's strict decoder reads them.

    No padding, no white space, no other character, and in each segment the bits of
    the last character that encode nothing are zero. Python's decoder ignores those
    bits, so without this rule several different strings would be the same token.
    """
    match = _FORM.fullmatch(token)
    if match is None:
        return False
    for segment in match.groups():
        rest = len(segment) % 4
        if rest == 1:
            return False
        if rest and _ALPHABET.index(segment[-1]) & ((1 << (8 - 2 * rest)) - 1):
            return False
    return True


def _plain_json(segment: str) -> bool:
    """Whether a segment holds JSON that Go would read too.

    Python's parser, which PyJWT uses, also reads ``NaN`` and ``Infinity``. Bytes that
    are not UTF-8 are refused here, although Go reads them inside a string.
    """
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        json.loads(raw.decode("utf-8"), parse_constant=_not_json)
    except Exception:  # noqa: BLE001
        return False
    return True


def _stray(members: Mapping[str, Any], names: frozenset[str]) -> bool:
    """Whether a member is a known name in other letter case.

    Go's decoder reads ``EXP`` as ``exp``, and Python's does not: a token with both
    would mean one thing to Chabi and another here. Chabi issues no such token.
    """
    return any(
        not isinstance(name, str) or (name not in names and name.casefold() in names)
        for name in members
    )


def _whole(value: Any) -> bool:
    # A bool is an int to Python and not a number to Go.
    return type(value) is int and -(1 << 63) <= value < (1 << 63)


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(member, str) for member in value)


def _well_typed(claims: Mapping[str, Any]) -> bool:
    """Whether the claims have the types src/jwt decodes them into.

    A claim that is absent or null is not there, as in Go. A claim of another type
    is not dropped: the token is refused.
    """
    if _stray(claims, _CLAIM_NAMES):
        return False
    for name in _STRING_CLAIMS:
        value = claims.get(name)
        if value is not None and not isinstance(value, str):
            return False
    for name in _NUMBER_CLAIMS:
        value = claims.get(name)
        if value is not None and not _whole(value):
            return False
    for name in _LIST_CLAIMS:
        value = claims.get(name)
        if value is not None and not _strings(value):
            return False
    audience = claims.get("aud")
    if audience is not None and not isinstance(audience, str) and not _strings(audience):
        return False
    if field_values(claims.get("fields")) is None:
        return False
    verified = claims.get("email_verified")
    return verified is None or isinstance(verified, bool)


def _refusal(error: jwt.PyJWTError) -> TokenError:
    """The SDK's error for one of PyJWT's. Nothing of PyJWT's error is kept."""
    if isinstance(error, jwt.ExpiredSignatureError):
        return _refused("exp", "token_expired")
    if isinstance(error, jwt.InvalidSignatureError):
        return _refused("signature")
    if isinstance(error, jwt.ImmatureSignatureError):
        # "nbf" only: PyJWT raises this for "iat" too, and that check is off.
        return _refused("nbf")
    if isinstance(error, jwt.InvalidIssuerError):
        return _refused("iss")
    if isinstance(error, jwt.InvalidAudienceError):
        return _refused("aud")
    if isinstance(error, jwt.MissingRequiredClaimError):
        claim = getattr(error, "claim", None)
        return _refused(claim if claim in ("exp", "sub", "iss", "aud") else "claims")
    if isinstance(error, jwt.InvalidAlgorithmError):
        return _refused("algorithm")
    if isinstance(error, getattr(jwt, "InvalidSubjectError", ())):
        return _refused("sub")
    if isinstance(error, jwt.InvalidKeyError):
        return _refused("verification")
    if isinstance(error, jwt.DecodeError):
        return _refused("malformed")
    return _refused("verification")


def _attempt(call: Callable[[], Any], other: str) -> tuple[Any, TokenError | None]:
    """Run one PyJWT call. Its error is turned into the SDK's and returned, not raised.

    The caller raises it outside this ``except``, so that PyJWT's error, whose text
    may quote a claim, is neither the cause nor the context of the SDK's.
    """
    try:
        return call(), None
    except jwt.PyJWTError as error:
        return None, _refusal(error)
    except Exception:  # noqa: BLE001
        # For one: JSON nested deeper than Python will read.
        return None, _refused(other)


def _header(token: str, algorithms: Sequence[str]) -> tuple[str, str]:
    """The key ID and the algorithm that a token names, before any key is looked up or fetched."""
    if (
        not isinstance(token, str)
        or not token
        or len(token) > MAX_TOKEN_BYTES
        or len(token.encode("utf-8", "surrogatepass")) > MAX_TOKEN_BYTES
    ):
        raise _refused("size")
    if not _well_formed(token):
        raise _refused("malformed")

    header, refusal = _attempt(lambda: jwt.get_unverified_header(token), "malformed")
    if refusal is not None:
        raise _refused("malformed")
    head = token.split(".")[0]
    if not isinstance(header, dict) or not _plain_json(head) or _stray(header, _HEADER_NAMES):
        raise _refused("malformed")
    kind = header.get("typ")
    if kind is not None and not isinstance(kind, str):
        raise _refused("malformed")
    # The algorithm is settled before the key cache is touched: a token that names
    # another one causes no request for keys.
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in algorithms:
        raise _refused("algorithm")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise _refused("kid")
    return kid, alg


def _claims(
    token: str,
    jwk: Mapping[str, Any] | None,
    alg: str,
    issuer: str,
    audiences: Sequence[str],
    leeway: float,
) -> Claims:
    """The claims of a token that ``_header`` read, with the key found for it: ``None`` when there is none."""
    if jwk is None:
        raise _refused("unknown key")
    key, refusal = _attempt(lambda: jwt.PyJWK(dict(jwk), algorithm=alg).key, "verification")
    if refusal is not None:
        raise _refused("verification")

    # The signature first, and nothing else: the types of the claims are checked
    # after the signature and before anything compares a claim. PyJWT would read
    # an "exp" of "1700000000", 1.5 or true as a number.
    signed, refusal = _attempt(
        lambda: jwt.decode(
            token,
            key,
            algorithms=[alg],
            options={
                "verify_signature": True,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
                "verify_sub": False,
                "verify_jti": False,
                "require": [],
            },
        ),
        "verification",
    )
    if refusal is not None:
        raise refusal
    if not _plain_json(token.split(".")[1]):
        raise _refused("malformed")
    if not isinstance(signed, dict) or not _well_typed(signed):
        raise _refused("claims")

    def claims_of(expiry: bool) -> tuple[Any, TokenError | None]:
        return _attempt(
            lambda: jwt.decode(
                token,
                key,
                algorithms=[alg],
                audience=list(audiences),
                leeway=leeway,
                options={
                    "require": ["exp", "sub", "iss", "aud"],
                    "verify_exp": expiry,
                    # Compared below: PyJWT 2.10.0 accepted any part of the issuer
                    # (CVE-2024-53861).
                    "verify_iss": False,
                    # A null "nbf" is an absent one, as in Go; PyJWT would
                    # refuse it. "iat" says when a token was made, not when it may be
                    # used: src/jwt ignores it. The types of "iat" and "jti" are
                    # checked above.
                    "verify_nbf": signed.get("nbf") is not None,
                    "verify_iat": False,
                    "verify_jti": False,
                },
            ),
            "verification",
        )

    payload, refusal = claims_of(expiry=True)
    # "Expired" is said last, of a token that is good in every other way: the caller may
    # answer it with a refresh, which does not help a token that was never good here.
    expired = refusal if refusal is not None and refusal.code == "token_expired" else None
    if expired is not None:
        payload, refusal = claims_of(expiry=False)
    if refusal is not None:
        raise refusal
    if not isinstance(payload, dict) or not _well_typed(payload):
        raise _refused("claims")
    if payload.get("iss") != issuer:
        raise _refused("iss")
    if not payload.get("sub"):
        raise _refused("sub")
    # An ID token is signed by the same keys for the same audience. It tells a
    # client who signed in; it is not a credential for an API.
    if payload.get("token_use") != "access":
        raise _refused("token_use")
    # Bound to a client's key, and the proof that must come with it is not checked
    # here. A cnf that names no key, null too, is no bearer token's either.
    if "cnf" in payload:
        raise _refused("cnf")
    if expired is not None:
        raise expired

    audience = payload["aud"]
    return Claims(
        iss=payload["iss"],
        sub=payload["sub"],
        aud=(audience,) if isinstance(audience, str) else tuple(audience),
        exp=payload["exp"],
        nbf=payload.get("nbf"),
        iat=payload.get("iat"),
        jti=payload.get("jti"),
        sid=payload.get("sid"),
        tid=payload.get("tid"),
        client_id=payload.get("client_id"),
        email=payload.get("email"),
        roles=tuple(payload.get("roles") or ()),
        permissions=tuple(payload.get("permissions") or ()),
        raw=MappingProxyType(payload),
        amr=tuple(payload.get("amr") or ()),
        fields=MappingProxyType(field_values(payload.get("fields")) or {}),
    )


def _seconds(value: Any) -> bool:
    return (
        isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    )


class VerifierRules:
    """What a verifier is made with and decides, whoever fetches the keys. No I/O."""

    def __init__(
        self,
        issuer: str,
        audience: str | Sequence[str],
        *,
        jwks_url: str | None = None,
        algorithms: Sequence[str] = ALGORITHMS,
        cache_ttl: float = 300.0,
        leeway: float = 0.0,
        timeout: float = 5.0,
        stale_wait: float = 1.0,
        allow_insecure_http: bool = False,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(issuer, str) or not issuer.rstrip("/"):
            raise ValueError("issuer is required")
        issuer = issuer.rstrip("/")
        # Without an audience, a token issued to any other application of the same
        # Chabi would be accepted.
        if isinstance(audience, str):
            audiences: tuple[Any, ...] = (audience,)
        elif isinstance(audience, Sequence) and not isinstance(audience, (bytes, bytearray)):
            audiences = tuple(audience)
        else:
            audiences = ()
        if not audiences or any(not isinstance(one, str) or not one for one in audiences):
            raise ValueError("audience is required: a client ID, or a sequence of client IDs")
        if isinstance(algorithms, (str, bytes, bytearray)) or not isinstance(algorithms, Sequence):
            raise ValueError("algorithms must be a sequence of algorithm names")
        chosen = tuple(algorithms)
        if not chosen or any(
            not isinstance(one, str) or one not in ALGORITHMS for one in chosen
        ):
            raise ValueError("algorithms must name one or more of RS256, RS384 and RS512")
        if not _seconds(leeway) or not 0 <= leeway <= MAX_LEEWAY:
            raise ValueError("leeway must be between 0 and 300 seconds")
        if not _seconds(cache_ttl) or cache_ttl <= 0:
            raise ValueError("cache_ttl must be a number of seconds above 0")
        if not _seconds(timeout) or timeout <= 0:
            raise ValueError("timeout must be a number of seconds above 0")
        if not _seconds(stale_wait) or stale_wait < 0:
            raise ValueError("stale_wait must be a number of seconds, 0 or more")
        if jwks_url is None:
            jwks_url = issuer + "/.well-known/jwks.json"
        elif not isinstance(jwks_url, str):
            raise ValueError("jwks_url is not a valid URL")
        if not callable(now):
            raise ValueError("now must be a function that returns seconds")
        # Copies: what the caller does to its own lists afterwards changes nothing here.
        self._issuer = issuer
        self._audiences: tuple[str, ...] = audiences
        self._algorithms: tuple[str, ...] = chosen
        self._leeway = float(leeway)
        self._make_cache(
            jwks_url,
            cache_ttl=float(cache_ttl),
            timeout=float(timeout),
            stale_wait=float(stale_wait),
            allow_insecure_http=allow_insecure_http,
            now=now,
        )

    def _make_cache(self, url: str, **settings: Any) -> None:
        raise NotImplementedError

    def _header(self, token: str) -> tuple[str, str]:
        return _header(token, self._algorithms)

    def _claims(self, token: str, jwk: Mapping[str, Any] | None, alg: str) -> Claims:
        return _claims(token, jwk, alg, self._issuer, self._audiences, self._leeway)


class Verifier(VerifierRules):
    """Verifies access tokens of one Chabi for one or more applications.

    ``issuer`` is Chabi's ``CHABI_ISSUER``; ``audience`` is the client ID, or the
    client IDs, of the applications whose tokens this service accepts. One verifier
    is made once and shared by every thread: it holds the key cache.

    ``leeway`` (seconds, at most ``MAX_LEEWAY``) tolerates a clock difference for
    ``exp`` and ``nbf``, which are checked against the system clock. ``iat`` must be a
    number and is not compared with any clock, as in src/jwt.

    ``now`` is the clock of the key cache only: how old the keys are and how long ago
    the last fetch was. It is ``time.monotonic`` by default, so that a wall clock set
    back does not keep the cache from fetching again; any clock that only moves
    forward will do, and its starting point does not matter.
    """

    def _make_cache(self, url: str, **settings: Any) -> None:
        self._cache = KeyCache(url, **settings)

    def authenticate(self, authorization: str | None) -> Claims:
        """The claims of the access token in an ``Authorization`` header value.

        Raises ``TokenError`` with code ``missing_token`` when there is no bearer
        token, and otherwise what ``verify`` raises.
        """
        return self.verify(need_bearer(authorization))

    def verify(self, token: str) -> Claims:
        """The claims of ``token`` if it is a valid access token for this service.

        Raises ``TokenError`` (answer 401) and ``KeysUnavailableError`` (the token's key is not
        cached and the keys could not be fetched; answer 503). The code of a ``TokenError`` is
        ``token_expired`` for a token that was good for this service and is past its time,
        and ``invalid_token`` for any other.
        """
        kid, alg = self._header(token)
        # KeysUnavailableError passes through: an outage is not a bad token.
        return self._claims(token, self._cache.key(kid, alg), alg)
