"""One user's session and where it keeps its refresh token, and the refreshes of many users on a server.

Chabi's refresh tokens work once, and a second use of one ends the whole session (it looks
like theft). So everything a ``Session`` does with the tokens runs one at a time, and any
number of threads that need a new token cause one refresh. ``RefreshGate`` does the latter
for a server that holds the sessions of many users.

New, not independently reviewed, not published yet.
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import math
import sys
import threading
import time
import urllib.parse
from concurrent.futures import Future
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Callable, ContextManager, Generator, Mapping, Protocol, Sequence, TypeVar, cast

from ._http import assert_secure_url, origin_of, send
from ._ops import ends_session, forwarded_headers, need
from ._wire import MAX_BODY_BYTES, Request, Response, check_headers
from .errors import ChabiApiError, ChabiError, ChabiUnavailableError, SignedOutError
from .types import Forwarded, Tokens

__all__ = ["MemoryTokenStore", "RefreshGate", "Session", "SessionApi", "TokenStore"]

_T = TypeVar("_T")

# The token, and what decides which server and which request it goes with.
_OWN_HEADERS = frozenset({"authorization", "host", "content-length", "transfer-encoding", "connection"})


class TokenStore(Protocol):
    """What keeps one session's refresh token. It never gets an access token."""

    def load(self) -> str | None:
        """The kept refresh token, or ``None`` when there is none."""
        ...

    def save(self, refresh_token: str) -> None:
        """Keeps this refresh token in place of the one before."""
        ...

    def clear(self) -> None:
        """Forgets the refresh token."""
        ...


class MemoryTokenStore(TokenStore):
    """A store in memory, safe to use from several threads: it is gone when the process is."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: str | None = None

    def load(self) -> str | None:
        with self._lock:
            return self._kept

    def save(self, refresh_token: str) -> None:
        with self._lock:
            self._kept = refresh_token

    def clear(self) -> None:
        with self._lock:
            self._kept = None


class SessionApi(Protocol):
    """The two calls a session makes. A ``PublicClient`` is one.

    Give them a time limit: every other call of the session waits for a running one.
    """

    def refresh(self, refresh_token: str) -> Tokens: ...

    def logout(self, refresh_token: str) -> None: ...


@dataclass(repr=False, eq=False)
class _Held:
    """What is kept of the tokens, in memory."""

    access_token: str
    refresh_token: str
    expires_at: float
    session_id: str | None
    era: int = 0
    """Which session of this object's life the tokens are of: another number is another sign-in, whoever made it."""
    saved: bool = False
    """Whether the store has the refresh token too."""


@dataclass(repr=False, eq=False)
class _Failure:
    """A refresh that failed. Compared by identity: each is another failure."""

    error: Exception


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _usable(tokens: object) -> _Held | None:
    """The tokens a session can go on with, or ``None`` when one is missing."""
    if not isinstance(tokens, Tokens) or not _number(tokens.expires_at):
        return None
    access_token, refresh_token = tokens.access_token, tokens.refresh_token
    if not isinstance(access_token, str) or not isinstance(refresh_token, str):
        return None
    if not access_token or not refresh_token or not -math.inf < tokens.expires_at < math.inf:
        return None
    return _Held(access_token, refresh_token, tokens.expires_at, tokens.session_id)


def _joined(failures: list[Exception]) -> Exception:
    """The first of the failures, with the others behind it as its causes, for a traceback to show.

    Not as its context: raised while another error is handled, it would get that one instead.
    A cause hides the context an error came with, so that is made a cause as well, unless it
    is the error the caller of the session is handling: that one is not of these failures.
    """
    handled = sys.exc_info()[1]
    last: BaseException = failures[0]
    seen = {id(last)}
    for error in failures[1:]:
        while True:
            behind = last.__cause__
            if behind is None and not last.__suppress_context__ and last.__context__ is not handled:
                behind = last.__context__
            if behind is None or id(behind) in seen:
                break
            last.__cause__ = behind
            last = behind
            seen.add(id(last))
        if id(error) not in seen:
            last.__cause__ = error
    return failures[0]


def _need_methods(value: object, name: str, *methods: str) -> None:
    # A class in place of an object has the methods too, and fails only when they are called.
    if isinstance(value, type) or not all(callable(getattr(value, one, None)) for one in methods):
        raise TypeError(f"{name} must be an object with {', '.join(methods)}")


def _origin(entry: object, allow_insecure_http: bool) -> str:
    what = "an origin in allowed_origins"
    shape = f'{what} is a scheme, a host and a port, such as "https://api.example.com"'
    if not isinstance(entry, str) or not entry.isascii() or any(ch in entry for ch in "?#*%"):
        raise ValueError(shape)
    assert_secure_url(entry, allow_insecure_http, what)
    if urllib.parse.urlsplit(entry).path not in ("", "/"):
        raise ValueError(shape)
    return origin_of(entry)


def _again(error: Exception) -> Exception:
    """The same failure for another caller.

    Raising an exception changes it (its traceback, its context), so threads do not share
    an error of the SDK. An error of the application's own api is passed on as it is: how
    to make another one is not known here.
    """
    if not isinstance(error, ChabiError):
        return error
    twin = type(error).__new__(type(error), *error.args)
    twin.__dict__.update(error.__dict__)
    if error.__cause__ is not None:
        twin.__cause__ = error.__cause__
    return twin


Steps = Generator[Callable[[], Any], Any, _T]
"""Work that has to wait for others: it yields each call it needs, and is sent what the call returned, or raised.

So the work is written once. ``run_steps`` makes the calls on this thread, and ``chabi.aio``
awaits what they return.
"""


def steps_ended(steps: Steps[Any]) -> bool:
    return inspect.getgeneratorstate(steps) == inspect.GEN_CLOSED


def run_steps(steps: Steps[_T]) -> _T:
    """Makes the calls of these steps, one after the other, and returns what comes of them."""
    try:
        return _drive(steps, None)
    except BaseException as error:
        if steps_ended(steps):
            raise
        left = error
    # Ctrl-C landed where _drive could not hand it to the steps. They still wait at a call,
    # perhaps with the application's lock held, so they get it now. This cannot close every
    # window: an interrupt just as the lock has been entered, or a second one while the
    # first is being handled, can still leave it held.
    try:
        _drive(steps, left)
        raise left
    finally:
        del left


def _drive(steps: Steps[_T], raised: BaseException | None) -> _T:
    value: Any = None
    while True:
        try:
            while True:
                if raised is None:
                    call = steps.send(value)
                else:
                    # Not under a name while it is thrown: it would lead back to itself.
                    error, raised = raised, None
                    try:
                        call = steps.throw(error)
                    finally:
                        del error
                value = call()
        except BaseException as error:
            # Ctrl-C can land here too, between two steps. The steps are told of it like of
            # any other error, so that they leave the application's lock.
            if not steps_ended(steps):
                raised = error
            elif isinstance(error, StopIteration):
                return cast(_T, error.value)
            else:
                raise


class SessionRules:
    """What a session keeps, decides and does, for threads and for ``asyncio``.

    The methods whose names end in ``-ing`` return steps for the holder of the session's
    mutex, except ``_fetching``, which is taken without it.
    """

    def __init__(
        self,
        api: Any,
        store: Any,
        lock: Any,
        lock_methods: tuple[str, str],
        *,
        refresh_skew: float,
        allowed_origins: Sequence[str],
        timeout: float,
        allow_insecure_http: bool,
        now: Callable[[], float],
    ) -> None:
        _need_methods(api, "api", "refresh", "logout")
        _need_methods(store, "store", "load", "save", "clear")
        if not _number(refresh_skew):
            raise TypeError("refresh_skew must be a number of seconds")
        if not 0 <= refresh_skew < math.inf:
            raise ValueError("refresh_skew must be a number of seconds, 0 or more")
        if not _number(timeout):
            raise TypeError("timeout must be a number of seconds")
        if not 0 < timeout < math.inf:
            raise ValueError("timeout must be a positive number of seconds")
        if isinstance(allowed_origins, (str, bytes, bytearray)) or not isinstance(allowed_origins, Sequence):
            raise TypeError("allowed_origins must be a sequence of origins")
        # Looked up on the type, as `with` does: threading.Lock without its brackets is no lock.
        if lock is not None and not all(hasattr(type(lock), name) for name in lock_methods):
            raise TypeError(f"lock must be a context manager, with {' and '.join(lock_methods)}")
        if not callable(now):
            raise TypeError("now must be a function that returns seconds")
        self._api = api
        self._store = store
        self._skew = refresh_skew
        self._origins = frozenset(_origin(entry, allow_insecure_http is True) for entry in allowed_origins)
        self._lock = lock
        self._lock_methods = lock_methods
        self._timeout = timeout
        self._now = now

        # Everything below is changed by the holder of the mutex only. `_fetching` and
        # `_having` read _held and _failure without it.
        self._held: _Held | None = None
        # The era of the last session that began here.
        self._eras = 0
        # Raised by every adopt and sign-out: for `fetch`, when nothing was held as it was called.
        self._changes = 0
        # Refresh tokens the store may still have and this session must not take from it:
        # those it used up, and what a store that could not be written still held of a
        # session before.
        self._spent: set[str] = set()
        # The store could be neither written nor read, so what it holds is unknown. It is
        # not read until it was written.
        self._store_unknown = False
        # The last refresh that failed, for the callers that were already waiting for it.
        self._failure: _Failure | None = None

    def _current(self, rejected: str | None = None) -> Any:
        """Takes the steps of ``_having`` with the mutex held."""
        raise NotImplementedError

    def _send(self, url: str, request: Request, where: str) -> Any:
        """Sends a request that names ``where`` in its errors, and returns the answer."""
        raise NotImplementedError

    def _adopting(self, tokens: Tokens) -> Steps[None]:
        held = _usable(tokens)
        if held is None:
            raise ValueError(
                "adopt takes the tokens of a sign-in, with an access token, its expiry and a refresh token"
            )
        return self._locked(self._adopt(held))

    def _having(self, rejected: str | None) -> Steps[_Held]:
        """The tokens to use now: the held ones, or those of one refresh."""
        return self._locked(self._have(rejected, self._failure))  # read before the mutex is waited for

    def _asking(self) -> Steps[bool]:
        return self._locked(self._ask())

    def _ending(self) -> Steps[None]:
        failures: list[Exception] = []
        try:
            yield from self._locked(self._sign_out(failures), regardless=True)
        except Exception as error:  # noqa: BLE001
            # The lock's: the steps keep theirs. It must not hide that Chabi was not told.
            failures.insert(0, error)
        if failures:
            raise _joined(failures)

    def _fetching(
        self, method: str, url: str, headers: Mapping[str, str] | None, body: bytes | None
    ) -> Steps[Response]:
        # Not a generator itself: whose request this is, is read now and not when the steps
        # are first taken, which for asyncio can be after another user has signed in.
        # The count first: `_adopt` raises it after its tokens are held, so an adopt that is
        # missing from `before` here shows in the count later.
        return self._fetch_as(self._changes, self._held, method, url, headers, body)

    def _fetch_as(
        self,
        changes: int,
        before: _Held | None,
        method: str,
        url: str,
        headers: Mapping[str, str] | None,
        body: bytes | None,
    ) -> Steps[Response]:
        if not isinstance(url, str) or not url.isascii():
            raise ValueError("url must be an absolute URL, percent-encoded")
        # Only what is in _origins gets a request, and plain http was judged when that was made.
        assert_secure_url(url, True, "url")
        origin = origin_of(url)
        if origin not in self._origins:
            raise ValueError(f"the access token is not sent to {origin}: it is not one of allowed_origins")
        if not isinstance(method, str) or not (method.isascii() and method.isalpha()):
            raise ValueError("method must be letters only")
        if body is not None and not isinstance(body, bytes):
            raise TypeError("body must be bytes: it may have to be sent twice")
        given = dict(headers or {})
        check_headers(given)
        for name in given:
            if name.lower() in _OWN_HEADERS:
                raise ValueError(f"fetch does not take a {name.title()} header: it is set for the caller")
        parts = urllib.parse.urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

        def attempt(access_token: str) -> Steps[Response]:
            request = Request(method.upper(), path, {**given, "Authorization": f"Bearer {access_token}"}, body)
            # Put together from the origin that was checked, so that no other reading of the
            # URL can lead elsewhere. An error names the origin only: a path can hold a secret.
            answer: Response = yield partial(self._send, origin + path, request, origin)
            if len(answer.body) > MAX_BODY_BYTES:
                raise ChabiUnavailableError("invalid_response", f"the answer of {origin} is too large")
            return answer

        first: _Held = yield self._current
        # What was asked for as one user is not done as another. With nothing held (before the
        # first sign-in, after a restart, during a sign-out) the request is refused when this
        # session has adopted or signed out since: under a shared lock, the store can hold
        # another session's user by the end of a sign-out.
        if before is None:
            another = self._changes != changes
        else:
            another = first.era != before.era
        if another:
            raise SignedOutError()
        answer = yield from attempt(first.access_token)
        if answer.status != 401:
            return answer
        fresh: _Held = yield partial(self._current, first.access_token)
        # Somebody else has signed in since: what the first user asked for is not done as the second.
        if fresh.era != first.era:
            return answer
        return (yield from attempt(fresh.access_token))

    # -- only with the mutex held -----------------------------------------

    def _locked(self, steps: Steps[_T], regardless: bool = False) -> Steps[_T]:
        """The steps with the application's lock held, when there is one.

        With ``regardless``, a lock that cannot be entered does not keep the steps from
        being taken: its error is raised afterwards. The lock is not told of an error of the
        steps: it can neither hide it nor undo what was done.
        """
        if self._lock is None:
            return (yield from steps)
        enter, leave = (getattr(self._lock, name) for name in self._lock_methods)
        failed: Exception | None = None
        try:
            yield enter
        except Exception as error:  # noqa: BLE001
            if not regardless:
                raise
            failed = error
        if failed is not None:
            yield from steps
            raise failed
        try:
            return (yield from steps)
        finally:
            yield partial(leave, None, None, None)

    def _adopt(self, held: _Held) -> Steps[None]:
        self._eras += 1
        held.era = self._eras
        self._held = held
        self._changes += 1  # after the tokens are held, see `_fetching`
        yield from self._keep(held)

    def _have(self, rejected: str | None, known: _Failure | None) -> Steps[_Held]:
        held = self._held
        if (
            held is not None
            and held.access_token != rejected
            and held.expires_at - self._now() > self._skew
        ):
            return held
        # A refresh failed while this call was waiting for it. Trying again here would be
        # the retry that is not made: its answer may be what was lost, and the token spent.
        failure = self._failure
        if failure is not None and failure is not known:
            raise _again(failure.error)
        return (yield from self._refresh())

    def _ask(self) -> Steps[bool]:
        return (yield from self._refresh_token()) is not None

    def _sign_out(self, failures: list[Exception]) -> Steps[None]:
        """Takes every step of a sign-out, and adds what failed to ``failures``."""
        token: str | None = None
        try:
            token = yield from self._refresh_token()
        except Exception as error:  # noqa: BLE001
            failures.append(error)
        if token is None and self._held is not None:
            # Any refresh token of a session revokes it, a used one too.
            token = self._held.refresh_token
        self._forget(token)
        try:
            yield from self._clear_store()
        except Exception as error:  # noqa: BLE001
            failures.append(error)
        if token is not None:
            try:
                yield partial(self._api.logout, token)
            except Exception as error:  # noqa: BLE001
                failures.append(error)
        self._changes += 1  # what was asked for while this ran is not done, see `_fetch_as`

    def _refresh(self) -> Steps[_Held]:
        before = self._held
        token = yield from self._refresh_token()
        if token is None:
            self._held = None  # under a lock: another holder has signed out
            raise SignedOutError()
        refusal: ChabiApiError | None = None
        fresh: _Held | None = None
        try:
            fresh = _usable((yield partial(self._api.refresh, token)))
        except Exception as error:
            if not ends_session(error):
                self._failure = _Failure(_again(error))
                raise
            # An answer without tokens is no refusal: there is no error of Chabi's to show.
            refusal = error if isinstance(error, ChabiApiError) else None
        except BaseException:
            # Ctrl-C is this thread's own. For those who wait, the answer is lost.
            self._failure = _Failure(ChabiUnavailableError("unavailable", "the refresh was interrupted"))
            raise
        if fresh is None:
            # Refused, or the token was used and there is no next one.
            raise (yield from self._end(token, refusal))
        # The session goes on when Chabi names the same one; without a name on both sides, only
        # when the token was this session's own. Anything else is what another holder of the
        # lock put in the store.
        same = before is not None and (
            fresh.session_id == before.session_id
            if before.session_id is not None and fresh.session_id is not None
            else token == before.refresh_token
        )
        if before is not None and same:
            fresh.era = before.era
        else:
            self._eras += 1
            fresh.era = self._eras
        self._spent.add(token)
        yield from self._keep(fresh)
        return fresh

    def _keep(self, fresh: _Held) -> Steps[None]:
        """Memory first, so that this run goes on when the store fails; then the store; only then is the access token handed out."""
        self._held = fresh
        self._failure = None
        try:
            yield partial(self._store.save, fresh.refresh_token)
        except BaseException:
            # What the store still has is a used token, or another session's. Left there, the
            # next start would send it. The failure to save is the one worth reporting.
            with contextlib.suppress(Exception):
                yield from self._clear_store()
            raise
        fresh.saved = True
        self._store_is_ours()

    def _end(self, token: str, cause: ChabiApiError | None) -> Steps[SignedOutError]:
        """Forgets a session that Chabi ended. A store that cannot be cleared changes nothing about that."""
        self._forget(token)
        # A token that stays behind is dead, and _spent keeps this session from sending it.
        with contextlib.suppress(Exception):
            yield from self._clear_store()
        error = SignedOutError()
        if cause is not None:
            error.__cause__ = cause
        self._failure = _Failure(_again(error))
        return error

    def _forget(self, token: str | None) -> None:
        self._held = None
        self._failure = None
        if token is not None:
            self._spent.add(token)

    def _clear_store(self) -> Steps[None]:
        """Empties the store. When it cannot be, what stays in it is not this session's, and is not taken from it later."""
        try:
            yield self._store.clear
        except BaseException:
            self._store_unknown = True
            with contextlib.suppress(Exception):
                left: object = yield self._store.load
                if isinstance(left, str) and (self._held is None or left != self._held.refresh_token):
                    self._spent.add(left)
                self._store_unknown = False
            raise
        self._store_is_ours()

    def _store_is_ours(self) -> None:
        """The store was written: it holds what this session put there, or nothing."""
        self._spent.clear()
        self._store_unknown = False

    def _refresh_token(self) -> Steps[str | None]:
        """The current refresh token.

        Under a lock another holder may have exchanged the one in memory, so the store says,
        and memory only when the store could not save. What a store that could not be written
        still held at that moment is never used.
        """
        held = self._held
        if held is not None and (self._lock is None or self._store_unknown):
            return held.refresh_token
        if self._store_unknown:
            return None
        kept: object = yield self._store.load
        if isinstance(kept, str) and kept and kept not in self._spent:
            return kept
        return held.refresh_token if held is not None and not held.saved else None


class Session(SessionRules):
    """The session of one user on one device. All its methods can be called from any thread.

    ``api`` makes the calls to Chabi; ``PublicClient.session`` makes a session with the
    client itself. ``store`` keeps the refresh token, by default in memory. There must be
    one ``Session`` for a store: two that do not share a ``lock`` would each use the same
    refresh token, and the second use ends the session. The same goes for a process that
    forks while it is signed in.

    An access token with ``refresh_skew`` seconds left or fewer is refreshed. Keep that well
    below the token's lifetime: otherwise every call refreshes.

    ``allowed_origins`` are the origins ``fetch`` may send the access token to, such as
    ``https://api.example.com``; by default none. Plain ``http`` is accepted only for a
    loopback host or with ``allow_insecure_http``.

    ``timeout`` is that of ``fetch``, in seconds. As in the clients, it is for each wait on
    the socket and not for the whole call: an answer that trickles in can take longer. All
    that needs the tokens waits for a running refresh, so a slow one holds up ``sign_out`` too.

    ``lock`` is for several sessions over one store (in several processes, say): a context
    manager they share, which can be entered again and again, as a ``threading.Lock`` can
    and a ``@contextmanager`` generator cannot. It has to stay held for longer than a
    refresh can take. It is entered for everything that reads or changes the tokens, never
    while ``fetch`` waits for an answer, and is not told of an error. With it, the store
    says who is signed in: ``access_token`` and ``sign_out`` act on the session whose refresh
    token is in it, also when another process has signed another user in since. An access
    token already in memory is used until it is about to expire or is refused, also when
    another process has signed out.

    ``now`` gives the seconds since the epoch, on the clock that ``Tokens.expires_at`` was
    worked out with.

    A refresh is never tried again by itself. After a failure that does not end the session
    (no connection, a time-out, 429, 5xx) the session is kept as it was, and the next call
    of ``access_token`` sends the same refresh token again. The limit of that: when Chabi did
    exchange the token and only its answer was lost, the next call is a second use, and the
    user has to sign in again. A success from Chabi without a usable access token or
    refresh token ends the session at once: the token is used up.

    Do not call a session from inside its own store, lock or api, or from a signal handler:
    the call would wait for itself.
    """

    def __init__(
        self,
        api: SessionApi,
        *,
        store: TokenStore | None = None,
        refresh_skew: float = 30.0,
        allowed_origins: Sequence[str] = (),
        lock: ContextManager[Any] | None = None,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        now: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(
            api,
            MemoryTokenStore() if store is None else store,
            lock,
            ("__enter__", "__exit__"),
            refresh_skew=refresh_skew,
            allowed_origins=allowed_origins,
            timeout=timeout,
            allow_insecure_http=allow_insecure_http,
            now=now,
        )
        self._mutex = threading.Lock()

    def adopt(self, tokens: Tokens) -> None:
        """Starts the session with the tokens of a sign-in, in place of the one before.

        The one before is not signed out. When the store cannot save, this raises the
        store's error and the new session works from memory. When the ``lock`` cannot be
        entered, the new tokens are not taken.
        """
        self._exclusive(self._adopting(tokens))

    def access_token(self, *, rejected: str | None = None) -> str:
        """An access token that is good for a while yet, refreshed when it has to be.

        Pass the token an API just refused as ``rejected`` to get another one.

        Raises ``SignedOutError`` when there is no session, or when Chabi ended it: the user
        has to sign in again. Any other error leaves the session as it was. Callers that
        were waiting for a refresh that failed all get its error.
        """
        return self._current(rejected).access_token

    def has_session(self) -> bool:
        """Whether there is a session to go on with, for example after a restart. Does not ask Chabi."""
        return self._exclusive(self._asking())

    def sign_out(self) -> None:
        """Ends the session here first, and then at Chabi.

        A refresh that is running is waited for: its new token is the one to revoke. When a
        step fails the others are still taken, and a failure is raised at the end: when
        Chabi cannot be reached, the tokens are gone from here all the same. That holds for
        the ``lock`` too: when it cannot be entered, the steps are taken without it. When
        several steps fail, the first error is raised and the others follow it as its
        ``__cause__``, one behind the other.

        A slow refresh is waited for without a limit of its own: see ``timeout``.
        """
        self._exclusive(self._ending())

    def fetch(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> Response:
        """Sends a request with the access token, to a URL whose origin is in ``allowed_origins``.

        Any other URL is a ``ValueError`` before anything is sent, and so is a header that is
        not the caller's to set: ``Authorization``, ``Host``, ``Content-Length``,
        ``Transfer-Encoding`` and ``Connection``. After a 401 the token is refreshed and the
        request sent again, once. The answer is returned whatever its status: ``status``,
        ``headers`` (lower-case names) and ``body`` (bytes). A ``body`` without a
        ``Content-Type`` header is labelled ``application/x-www-form-urlencoded`` by ``urllib``.

        A redirect (any 3xx answer) is not followed, wherever it leads, and raises
        ``ChabiUnavailableError``, as no answer does. So does an answer of more than 1 MiB:
        this is for API calls, not for downloads.

        These errors have the same class whether the API failed or Chabi did, when a refresh
        was needed: the message names the origin for the API, and the path for Chabi. A
        request that changes something may have been carried out although no answer came.

        The request is sent as the session held when ``fetch`` was called, or not at all:
        when another one has taken its place by the time there is a token (``adopt`` was
        called, or another process signed another user in), this raises ``SignedOutError``
        before anything is sent. So does a request that was made while this session was
        signing out. When nothing is held at the call (after a restart, say), there is no
        session to compare with: the store says who the request is sent as.
        """
        return run_steps(self._fetching(method, url, headers, body))

    def _exclusive(self, steps: Steps[_T]) -> _T:
        with self._mutex:
            return run_steps(steps)

    def _current(self, rejected: str | None = None) -> _Held:
        return self._exclusive(self._having(rejected))

    def _send(self, url: str, request: Request, where: str) -> Response:
        return send(url, request, self._timeout, where=where)


class _Outcome(Protocol):
    """What a refresh comes to: a future of either kind."""

    def done(self) -> bool: ...

    def result(self) -> Tokens | None: ...

    def exception(self) -> BaseException | None: ...

    def set_result(self, result: Any, /) -> None: ...

    def set_exception(self, exception: Any, /) -> None: ...


@dataclass(repr=False, eq=False)
class Shared:
    """One refresh of the gate. It is running until ``outcome`` is done, which the gate's lock guards."""

    outcome: _Outcome
    session_id: str | None
    """The session as the caller named it."""
    until: float = math.inf
    """When it is to be dropped, once it has ended."""
    published: bool = False
    """Whether other calls can have found it. Its outcome has to come then."""
    forgotten: set[str] = field(default_factory=set)
    """The sessions forgotten while it ran: the answer can still name one of them."""

    def is_of(self, session_id: str) -> bool:
        if self.session_id == session_id:
            return True
        tokens = self.outcome.result() if self.outcome.done() else None
        return tokens is not None and tokens.session_id == session_id


def check_session_id(session_id: object) -> None:
    if session_id is not None and not isinstance(session_id, str):
        raise TypeError("session_id must be a string")


class GateRules:
    """What a gate remembers and decides, for threads and for ``asyncio``. Only ``_ask`` leads out of it."""

    def __init__(self, refresh: Callable[..., Any], *, remember: float, now: Callable[[], float]) -> None:
        if not callable(refresh):
            raise TypeError("refresh must be a function that takes a refresh token")
        if not _number(remember):
            raise TypeError("remember must be a number of seconds")
        if not 0 <= remember < math.inf:
            raise ValueError("remember must be a number of seconds, 0 or more")
        if not callable(now):
            raise TypeError("now must be a function that returns seconds")
        self._call = refresh
        self._remember = remember
        self._now = now
        # By the SHA-256 of the refresh token. Those that have ended are in the order they did.
        self._entries: dict[str, Shared] = {}

    @staticmethod
    def _key(refresh_token: str, session_id: str | None) -> str:
        # A token that is not valid text is one for Chabi to refuse; an encoding error would hold it.
        text = need(refresh_token, "refresh_token").encode("utf-8", "surrogatepass")
        check_session_id(session_id)
        return hashlib.sha256(text).hexdigest()

    def _ask(self, refresh_token: str, forwarded: Forwarded | None) -> Any:
        # Without the keyword, so that a function that knows only the token will do.
        options = {} if forwarded is None else {"forwarded": forwarded}
        return self._call(refresh_token, **options)

    @staticmethod
    def _answer(shared: Shared, own: bool) -> Tokens | None:
        """What a call returns or raises for a refresh that has ended, its ``own`` or another's."""
        failure = shared.outcome.exception()
        try:
            if failure is None:
                return shared.outcome.result()
            raise failure if own or not isinstance(failure, Exception) else _again(failure)
        finally:
            # The error that is raised holds this frame. Were the frame to lead back to the
            # error, both would stay, and the token with them, until the garbage collector runs.
            del shared, failure

    # -- only with the gate's lock held, where there is one ---------------

    def _join(self, key: str, mine: Shared, forwarded: Forwarded | None) -> Shared:
        """The refresh for this key. When it is ``mine``, the caller has to make it, and to settle it."""
        self._drop_old()
        shared = self._entries.get(key)
        if shared is None:
            forwarded_headers(forwarded)  # raises before there is anything to join
            mine.published = True  # said before it is so: an interrupt can come in between
            shared = self._entries[key] = mine
        return shared

    def _forget(self, session_id: str) -> None:
        self._drop_old()
        if not session_id:
            return  # an entry without a session is not one of the session ""
        for key, entry in list(self._entries.items()):
            if entry.is_of(session_id):
                del self._entries[key]
            elif not entry.outcome.done():
                entry.forgotten.add(session_id)

    def _interrupted(self, key: str, entry: Shared) -> None:
        """Settles a refresh that was broken off: for those who wait, the answer is lost."""
        if entry.published and not entry.outcome.done():
            self._fail(key, entry, ChabiUnavailableError("unavailable", "the refresh was interrupted"))

    def _settle(self, key: str, entry: Shared, tokens: object, failure: Exception | None) -> None:
        """Records how a refresh ended: with new tokens, with a refusal, or with a failure."""
        if ends_session(failure):
            tokens = None
        elif failure is not None:
            self._fail(key, entry, failure)
            return
        elif not isinstance(tokens, Tokens):
            # None above all: it would read as a refusal.
            self._fail(key, entry, TypeError("the refresh function of a RefreshGate must return Tokens"))
            return
        elif not isinstance(tokens.refresh_token, str) or not tokens.refresh_token:
            # As for a session: the token is used up and there is no next one. Handed out, the
            # application would keep the old one and send it again.
            tokens = None
        entry.until = self._now() + self._remember
        # After a `forget` the key can be that of a newer refresh, which stays where it is.
        if self._entries.get(key) is entry:
            del self._entries[key]
            if not (tokens is not None and tokens.session_id in entry.forgotten):
                self._entries[key] = entry
        entry.outcome.set_result(tokens)

    def _fail(self, key: str, entry: Shared, error: Exception) -> None:
        if self._entries.get(key) is entry:
            del self._entries[key]
        entry.outcome.set_exception(error)

    def _drop_old(self) -> None:
        """Drops the refreshes whose time is over.

        One that is running stays: a second one would end the session. Those that have ended
        are in the order they did and are kept equally long, so behind the first of them that
        has time left there is nothing to drop.
        """
        now = self._now()
        old: list[str] = []
        for key, entry in self._entries.items():
            if not entry.outcome.done():
                continue
            if entry.until > now:
                break
            old.append(key)
        for key in old:
            del self._entries[key]


class RefreshGate(GateRules):
    """One refresh per refresh token, for a server that holds the sessions of many users.

    Such a server is a backend for a web frontend, with the tokens in a sealed cookie or a
    session store. A browser sends several requests at once, all with the same expiring
    session. They would race to refresh, and the second use of a token ends the session. The
    gate shares one refresh among all of them: those that come while it runs, and for
    ``remember`` seconds those that come after it with the old token.

    ``refresh`` is the call to Chabi: ``ConfidentialClient(...).refresh``, or a function that
    takes the token and, when the gate was given one, the keyword ``forwarded``. It has to
    end at some time, because every call with the same token waits for a running one. The
    clients' ``timeout`` sees to that except for an answer that trickles in: it is for each
    wait on the socket and not for the whole call.
    It must not call the gate with the same token: it would wait for itself.

    ``remember`` counts from the end of a refresh. With 0 only a running refresh is shared.
    ``now`` gives seconds, and is ``time.monotonic`` by default, so that a wall clock that is
    set forward does not make the gate forget. Any clock that only moves forward will do.

    Make one gate for the whole process, after it has forked, and use it from any thread. It
    does not know of the refreshes of other processes or machines: send all requests of a
    session to the same one, or the second use of a token ends the session.

    What it holds in memory: the new tokens, for ``remember`` seconds and from then on until
    the next call of any kind. Whoever has the old refresh token gets them in that time. The
    old token itself is not kept, only its SHA-256.
    """

    def __init__(
        self,
        refresh: Callable[..., Tokens],
        *,
        remember: float = 30.0,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(refresh, remember=remember, now=now)
        # Never held while `refresh` runs, nor while a call waits for the outcome.
        self._lock = threading.Lock()

    def refresh(
        self, refresh_token: str, session_id: str | None = None, *, forwarded: Forwarded | None = None
    ) -> Tokens | None:
        """The new tokens for this refresh token, or ``None`` when the user has to sign in again.

        ``None`` means that Chabi refused the token (``invalid_refresh_token``,
        ``refresh_token_reused`` or ``invalid_grant``) or has disabled the account
        (``account_disabled``), or answered with success and no usable access token and next
        refresh token, which uses the token up as well; all as for a ``Session``. Tokens from
        ``refresh`` without a refresh token are ``None`` too. Any other failure is raised, to all who
        waited for it, and not remembered: keep the session as it is, and the next call asks
        Chabi again. A wrong client secret (``invalid_client``) is one of these. The limit of
        that: after a time-out, a lost answer or a 5xx, Chabi may have used the token up
        already. Then the next call is a second use, and the user has to sign in again.

        All who share a refresh get the same ``Tokens``: do not change what is in its ``raw``.

        Pass the ``session_id`` that belongs to the token when it is known, for ``forget``.

        Pass the user as ``forwarded``, which a ``ConfidentialClient`` takes and a
        ``PublicClient`` does not. Without it Chabi sees every refresh come from this server:
        all users share its rate limit for one address, and their devices are recorded with
        this server's address and agent. A value that cannot be sent is an error of this call
        alone. Callers that join a refresh share the request of the first of them: their own
        ``forwarded`` is not used, and not looked at.
        """
        key = self._key(refresh_token, session_id)
        mine = Shared(Future(), session_id)  # known here before others can find it
        shared: Shared | None = None
        try:
            with self._lock:
                shared = self._join(key, mine, forwarded)
            if shared is mine:
                self._run(key, mine, refresh_token, forwarded)
            return self._answer(shared, shared is mine)  # waits for the outcome
        finally:
            # Ctrl-C is this thread's own, wherever it lands.
            if mine.published and not mine.outcome.done():
                with self._lock:
                    self._interrupted(key, mine)
            del mine, shared  # see `_answer`

    def forget(self, session_id: str) -> None:
        """Drops what is remembered of a session. Call it at sign-out and when a session was revoked.

        Otherwise a request with a copy of the old refresh token could still collect the new
        tokens. A refresh that is running is not remembered when it ends, but the calls that
        already wait for it get its tokens. So this alone signs nobody out: the session must
        be ended at Chabi too (``logout``). Call ``logout`` first, and this after it, also
        when it failed. The other way round, a request between the two can start a new
        refresh, whose tokens are then remembered.
        """
        check_session_id(session_id)
        with self._lock:
            self._forget(session_id)

    def _run(self, key: str, entry: Shared, refresh_token: str, forwarded: Forwarded | None) -> None:
        """Makes the refresh and settles its outcome, which only an interrupt leaves open."""
        failure: Exception | None = None
        tokens: object = None
        try:
            tokens = self._ask(refresh_token, forwarded)
        except Exception as error:  # noqa: BLE001
            failure = error
        try:
            with self._lock:
                self._settle(key, entry, tokens, failure)
        finally:
            del entry, failure  # the traceback of the failure holds this frame
