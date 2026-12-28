"""Which published keys may verify a token, and what the key cache decides.

Nothing here does I/O, takes a lock or reads a clock: the callers fetch the
key set, hold the lock and pass the time in. The key set is read in the format
of RFC 7517; the rules are those of Chabi's own verifier (``src/jwt`` and
``src/guard``).
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

ALGORITHMS: tuple[str, ...] = ("RS256", "RS384", "RS512")

# The shortest time between two fetches of the key set once there are keys,
# whether the last fetch worked or not. Tokens with made-up key IDs cannot be
# used to hammer Chabi, and an outage is not retried on every request.
MIN_REFETCH = 30.0

MIN_MODULUS_BITS = 2048

_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


def _number(value: Any) -> int | None:
    """An unpadded base64url big-endian number, or None."""
    if not isinstance(value, str) or _BASE64URL.fullmatch(value) is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        return None
    return int.from_bytes(raw, "big") if raw else None


def _usable(key: Any) -> Mapping[str, Any] | None:
    """The public members of a key that may verify a token, or None."""
    if not isinstance(key, dict) or key.get("kty") != "RSA":
        return None
    kid = key.get("kid")
    if not isinstance(kid, str) or kid == "":
        return None
    if "use" in key and key["use"] != "sig":
        return None
    if "alg" in key and not (isinstance(key["alg"], str) and key["alg"] in ALGORITHMS):
        return None
    n, e = _number(key.get("n")), _number(key.get("e"))
    if n is None or e is None:
        return None
    if n.bit_length() < MIN_MODULUS_BITS:
        return None
    if e < 3 or e % 2 == 0 or e.bit_length() > 32:
        return None
    kept = {"kty": "RSA", "kid": kid, "n": key["n"], "e": key["e"]}
    if "alg" in key:
        kept["alg"] = key["alg"]
    return MappingProxyType(kept)


class KeySet:
    """The usable signing keys of one key set document."""

    def __init__(self, keys: Mapping[tuple[str, str], Mapping[str, Any]]) -> None:
        self._keys: dict[tuple[str, str], Mapping[str, Any]] = dict(keys)

    def find(self, kid: str, alg: str) -> Mapping[str, Any] | None:
        """The key published for exactly this pair, else the one with this ID and no "alg"."""
        if alg not in ALGORITHMS:
            return None
        exact = self._keys.get((kid, alg))
        if exact is not None:
            return exact
        return self._keys.get((kid, ""))

    def __len__(self) -> int:
        return len(self._keys)


def usable_keys(document: Any) -> KeySet:
    """The keys of a ``{"keys": [...]}`` document that may verify a token.

    Anything else gives an empty set. A key published twice for one pair is
    taken as published last.
    """
    found: dict[tuple[str, str], Mapping[str, Any]] = {}
    keys = document.get("keys") if isinstance(document, dict) else None
    if isinstance(keys, list):
        for key in keys:
            kept = _usable(key)
            if kept is not None:
                found[(kept["kid"], kept.get("alg", ""))] = kept
    return KeySet(found)


@dataclass(frozen=True)
class Lookup:
    """What the cache has for one key ID and algorithm, and what to do about it.

    ``start_fetch`` tells this caller to fetch the key set and to report the
    end with ``fetched`` or ``failed``. ``fetching`` says a fetch is running,
    this caller's or another's.
    """

    key: Mapping[str, Any] | None
    known: bool
    start_fetch: bool
    fetching: bool


class CacheState:
    """The key cache's memory and decisions. The caller holds the lock."""

    def __init__(self, cache_ttl: float) -> None:
        self._cache_ttl = cache_ttl
        self._keys = KeySet({})
        self._fetched_at = float("-inf")  # when the keys were fetched
        self._attempted_at = float("-inf")  # when the last fetch ended, even if it failed
        self._fetching = False

    def lookup(self, kid: str, alg: str, now: float) -> Lookup:
        key = self._keys.find(kid, alg)
        known = key is not None
        if known and now - self._fetched_at < self._cache_ttl:
            return Lookup(key, True, False, self._fetching)
        start = not self._fetching and (
            not self.has_keys or now - self._attempted_at >= MIN_REFETCH
        )
        if start:
            self._fetching = True
        return Lookup(key, known, start, self._fetching)

    def fetched(self, document: Any, now: float) -> None:
        """A fetch ended with this document: it replaces the set."""
        self._keys = usable_keys(document)
        self._fetched_at = now
        self._attempted_at = now
        self._fetching = False

    def failed(self, now: float) -> None:
        """A fetch ended without a document: the set stays."""
        self._attempted_at = now
        self._fetching = False

    @property
    def has_keys(self) -> bool:
        return len(self._keys) > 0
