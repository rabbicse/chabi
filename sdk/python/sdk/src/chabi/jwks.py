"""Which published keys may verify a token, and what the key cache decides.

The key set is read in the format of RFC 7517; the rules are those of Chabi's
own verifier (``src/jwt`` and ``src/guard``), with one difference: a key that the cache does
not have is an unknown one only when the newest fetch worked, and an outage otherwise.

``usable_keys``, ``KeySet`` and ``CacheState`` do no I/O, take no lock and read
no clock: their caller fetches the key set, holds the lock and passes the time
in. ``KeyCache`` is that caller for threads.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping

from ._http import assert_secure_url, send
from ._wire import MAX_BODY_BYTES, Request, Response
from .errors import KeysUnavailableError

ALGORITHMS: tuple[str, ...] = ("RS256", "RS384", "RS512")

# The clock of the real waits: how long a caller waits and when a fetch is given up on.
# A name of its own, so that a test can move it without waiting.
_monotonic = time.monotonic

# The shortest time between two fetches of the key set once a fetch has worked,
# whether the last fetch worked or not. Tokens with made-up key IDs cannot be
# used to hammer Chabi, and an outage is not retried on every request.
MIN_REFETCH = 30.0

MIN_MODULUS_BITS = 2048

# How long past its time limit a fetch may still answer before it is given up on:
# room for the transport's own time-out to end it first.
FETCH_GRACE = 1.0

_STRING_MEMBERS = ("kty", "use", "alg", "kid", "n", "e")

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


def decodes(document: Any) -> bool:
    """Whether a parsed answer has the shape of a key set, usable keys or not.

    This is what decoding into ``src/jwt``'s key set type accepts: an object, whose
    "keys" is a list of objects, whose members that are read are strings (each may
    also be absent or null). An answer of another shape is a failed fetch; one of
    this shape replaces the cached keys even when none of its keys is usable.
    """
    if not isinstance(document, dict):
        return False
    keys = document.get("keys")
    if keys is None:
        return True
    if not isinstance(keys, list):
        return False
    for key in keys:
        if key is None:
            continue
        if not isinstance(key, dict):
            return False
        for member in _STRING_MEMBERS:
            if key.get(member) is not None and not isinstance(key[member], str):
                return False
    return True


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
        self._have_keys = False  # a fetch has worked
        self._newest_worked = False  # the newest fetch has ended, and it worked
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
            self._newest_worked = False
        return Lookup(key, known, start, self._fetching)

    def fetched(self, document: Any, now: float) -> None:
        """A fetch ended with this document: it replaces the set."""
        self._keys = usable_keys(document)
        self._have_keys = True
        self._newest_worked = True
        self._fetched_at = now
        self._attempted_at = now
        self._fetching = False

    def failed(self, now: float) -> None:
        """A fetch ended without a document: the set stays."""
        self._attempted_at = now
        self._fetching = False

    def find(self, kid: str, alg: str) -> Mapping[str, Any] | None:
        """The cached key for this pair, fresh or stale. Changes nothing, marks no fetch."""
        return self._keys.find(kid, alg)

    def answer(self, kid: str, alg: str) -> Mapping[str, Any] | None:
        """What the cache says of this pair when no fetch is waited for: its key, or ``None`` when there is none.

        Only a fetch that worked can say that there is none. When the newest one failed, the
        key may have been published since the last one that worked: that is an outage, and
        ``KeysUnavailableError``, not a bad token.
        """
        key = self.find(kid, alg)
        if key is None and not self._newest_worked:
            raise KeysUnavailableError()
        return key

    def fresh(self, now: float) -> bool:
        """Whether the last fetch that worked is younger than the cache lifetime."""
        return now - self._fetched_at < self._cache_ttl

    @property
    def has_keys(self) -> bool:
        """Whether a fetch has ever worked, as in ``src/guard``; not whether the set is empty.

        Until one has, there is no floor between fetches: nothing can be verified
        anyway, and the first answer should not wait half a minute for a retry.
        """
        return self._have_keys


def _not_json(name: str) -> Any:
    raise ValueError("not JSON")


def key_set_request(url: str, allow_insecure_http: bool) -> Request:
    """The request for the key set at this URL, or ``ValueError`` when keys must not come from there."""
    # Keys fetched over plain HTTP can be replaced by whoever is on the path.
    assert_secure_url(url, allow_insecure_http, "jwks_url")
    return Request("GET", urllib.parse.urlsplit(url).path or "/", {"Accept": "application/json"}, None)


def key_set_of(answer: Response) -> Any:
    """The answer as a key set document, or ``None`` when the fetch that it ends has failed."""
    if answer.status != 200 or len(answer.body) > MAX_BODY_BYTES:
        return None
    try:
        # Strict UTF-8, which is stricter than Go's decoder: that one puts U+FFFD
        # for invalid bytes inside a string. json.loads on bytes would also take
        # UTF-16, UTF-32 and a byte order mark, and on any input the numbers NaN
        # and Infinity, which are not JSON.
        document = json.loads(answer.body.decode("utf-8"), parse_constant=_not_json)
    except Exception:  # noqa: BLE001
        # Bytes that are not UTF-8, text that is not JSON, JSON nested too deep.
        return None
    return document if decodes(document) else None


class _Fetch:
    """One fetch of the key set, shared by every caller that needs it."""

    __slots__ = ("done", "started", "deadline", "failed_at")

    def __init__(self, limit: float, now: float) -> None:
        self.done = threading.Event()  # set when the fetch has ended
        self.started = _monotonic()
        self.deadline = self.started + limit  # past this it is given up on
        self.failed_at = now + limit  # the same moment on the cache's clock


class KeyCache:
    """The signing keys of one Chabi, fetched when needed and shared by every thread.

    One fetch runs at a time, in a thread of its own, and every caller that needs it
    waits for that one. The lock guards the state and is never held during a fetch.

    A fetch has failed when no answer came in time, or when the answer is not 200, is
    longer than 1 MiB or does not have the shape of a key set (``decodes``): the
    cached keys stay. Any other answer replaces them, also one with no usable key in
    it, as in ``src/guard``.
    """

    def __init__(
        self,
        url: str,
        *,
        cache_ttl: float,
        timeout: float,
        stale_wait: float,
        allow_insecure_http: bool,
        now: Callable[[], float],
    ) -> None:
        self._request = key_set_request(url, allow_insecure_http)
        self._url = url
        self._timeout = timeout
        self._stale_wait = stale_wait
        self._now = now
        self._lock = threading.Lock()
        self._state = CacheState(cache_ttl)
        self._current: _Fetch | None = None  # the fetch in progress

    def key(self, kid: str, alg: str) -> Mapping[str, Any] | None:
        """The key published for this pair, or None when the key set has none.

        Only a fetch that worked can say that there is none. When the cache does not have
        the key and the newest fetch failed, this raises ``KeysUnavailableError``: nothing
        says the token is bad, so the answer to the caller is 503 and not 401.
        A key that is known keeps being returned while a fetch fails or is slow.
        """
        with self._lock:
            now = self._now()
            self._give_up_when_overdue()
            found = self._state.lookup(kid, alg, now)
            if found.known and self._state.fresh(now):
                return found.key
            if found.start_fetch:
                self._start()
            fetch = self._current
        if fetch is not None:
            # Both waits are counted from the start of the fetch, not from this call:
            # while a fetch hangs, only the callers of its first moments wait for it.
            limit = self._stale_wait if found.known else self._timeout + FETCH_GRACE
            left = fetch.started + limit - _monotonic()
            if not fetch.done.wait(max(left, 0.0)) and found.known:
                return found.key
        with self._lock:
            self._give_up_when_overdue()
            # A read only: looking up again here could mark a fetch that nobody runs.
            return self._state.answer(kid, alg)

    def _start(self) -> None:
        """Start the fetch that ``lookup`` asked for. The caller holds the lock."""
        fetch = _Fetch(self._timeout + FETCH_GRACE, self._now())
        self._current = fetch
        started = False
        try:
            threading.Thread(
                target=self._fetch, args=(fetch,), name="chabi-jwks", daemon=True
            ).start()
            started = True
        except RuntimeError:
            pass  # no thread to be had
        if not started:
            self._end(fetch, None)

    def _give_up_when_overdue(self) -> None:
        """End a fetch that is past its time limit as a failed one. The caller holds the lock.

        The transport's time-out is for each read, not for the whole answer, so an
        answer that trickles in could keep a fetch running, and every later fetch
        waiting, for ever. Whatever that fetch answers later is ignored.
        """
        fetch = self._current
        if fetch is not None and _monotonic() >= fetch.deadline:
            self._end(fetch, None)

    def _end(self, fetch: _Fetch, document: Any) -> None:
        """Record how ``fetch`` ended, unless it was given up on. The caller holds the lock."""
        if self._current is fetch:
            self._current = None
            if _monotonic() >= fetch.deadline:
                # Past its time limit a fetch has failed, whatever it brings, and it
                # failed at the limit: not when a caller noticed, which may be an hour
                # later, and not when its answer came. What the cache holds, and when it
                # may fetch again, then does not depend on who happened to ask meanwhile.
                self._state.failed(min(fetch.failed_at, self._now()))
            elif document is None:
                self._state.failed(self._now())
            else:
                self._state.fetched(document, self._now())
        fetch.done.set()

    def _fetch(self, fetch: _Fetch) -> None:
        document: Any = None
        try:
            document = self._download()
        finally:
            with self._lock:
                self._end(fetch, document)

    def _download(self) -> Any:
        """The answer as a key set document, or None when the fetch failed."""
        try:
            return key_set_of(send(self._url, self._request, self._timeout))
        except Exception:  # noqa: BLE001
            return None  # no answer
