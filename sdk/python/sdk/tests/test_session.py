"""The session: one refresh at a time, whatever the threads do.

No test sleeps. A request is held by the fake until the test lets it go, and
``Turnstile`` tells how many calls have come to a session's lock.
"""

from __future__ import annotations

import contextlib
import random
import socket
import threading
import unittest
from collections import Counter
from dataclasses import replace
from typing import Any, Callable, Iterator
from unittest import mock

from chabi import ChabiApiError, ChabiUnavailableError, SignedOutError, Tokens
from chabi._http import TransportFailure, UrllibTransport
from chabi._wire import MAX_BODY_BYTES, Request, Response
from chabi.client import PublicClient
from chabi.session import MemoryTokenStore, Session, steps_ended
from tests.fake_chabi import FakeChabi
from tests.test_client import EMAIL, LOGOUT, ME, PASSWORD, REDIRECT, REFRESH, body_of, sent, shown
from tests.test_http import CUT_SHORT, answering

EVE = "eve@example.com"
INTROSPECT = "/api/v1/auth/introspect"
# The codes after which a refresh token is worth nothing, which ends the session.
REFUSALS = ("invalid_refresh_token", "refresh_token_reused", "invalid_grant", "account_disabled")
WAIT = 10.0


class Broken(Exception):
    """What a store or a lock of the application raises."""


class Call(threading.Thread):
    """A call on a thread of its own. ``result()`` gives what it returned, or raises what it raised."""

    def __init__(self, run: Callable[[], Any]) -> None:
        super().__init__(daemon=True)
        self._work = run
        self._value: Any = None
        self._error: BaseException | None = None
        self.start()

    def run(self) -> None:
        try:
            self._value = self._work()
        except BaseException as error:  # noqa: BLE001
            self._error = error

    def _settle(self) -> None:
        self.join(WAIT)
        if self.is_alive():
            raise AssertionError("the call did not end")

    def result(self) -> Any:
        self._settle()
        if self._error is not None:
            raise self._error
        return self._value

    def error(self) -> BaseException | None:
        self._settle()
        return self._error


class Turnstile:
    """Stands in for a session's mutex and tells how many calls have come to it."""

    def __init__(self) -> None:
        self._mutex = threading.Lock()
        self._changed = threading.Condition()
        self._arrivals = 0

    def __enter__(self) -> None:
        with self._changed:
            self._arrivals += 1
            self._changed.notify_all()
        self._mutex.acquire()

    def __exit__(self, *exc: object) -> None:
        self._mutex.release()

    def wait_for(self, count: int) -> bool:
        with self._changed:
            return self._changed.wait_for(lambda: self._arrivals >= count, WAIT)


def watch(session: Session) -> Turnstile:
    turnstile = Turnstile()
    session._mutex = turnstile  # type: ignore[assignment]
    return turnstile


class Store(MemoryTokenStore):
    """A store that notes what it is given, and whose methods can be broken by name."""

    def __init__(self, broken: tuple[str, ...] = ()) -> None:
        super().__init__()
        self.broken = set(broken)
        self.given: list[str] = []
        self.clears = 0

    def _check(self, name: str) -> None:
        if name in self.broken:
            raise Broken(name)

    def load(self) -> str | None:
        self._check("load")
        return super().load()

    def save(self, refresh_token: str) -> None:
        self.given.append(refresh_token)
        self._check("save")
        super().save(refresh_token)

    def clear(self) -> None:
        self.clears += 1
        self._check("clear")
        super().clear()

    def kept(self) -> str | None:
        """What is in it, broken or not."""
        return super().load()


class AppLock:
    """A lock of the application: ``enter`` and ``leave`` can be broken, and ``swallow`` hides errors."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.broken: set[str] = set()
        self.swallow = False
        self.told: list[object] = []

    def __enter__(self) -> None:
        if "enter" in self.broken:
            raise Broken("enter")
        self._lock.acquire()

    def __exit__(self, kind: object, error: object, trace: object) -> bool:
        self._lock.release()
        self.told.append(error)
        if "leave" in self.broken:
            raise Broken("leave")
        return self.swallow

    def held(self) -> bool:
        return self._lock.locked()


def repeated_refresh(requests: list[dict[str, Any]], by_test: tuple[int, ...] = ()) -> str | None:
    """The rule for a refresh token, over the requests the fake received.

    It is sent again only when the attempt before it ended in a failure that was not a
    refusal (429, 5xx, an answer that never arrived). After an answer with new tokens,
    after a refusal, and while an attempt is still running, it is never sent again.
    ``by_test`` holds the positions of the requests a test made behind the session's back.
    """
    before: dict[str, dict[str, Any]] = {}
    for position, request in enumerate(requests):
        if request["path"] != REFRESH or position in by_test:
            continue
        token = body_of(request)["refresh_token"]
        previous = before.get(token)
        if previous is not None:
            answer = previous["answer"]
            if answer is None or request["overlaps"]:
                return "sent again while the first attempt was still running"
            if answer["delivered"] and 200 <= answer["status"] < 300:
                return "sent again after it was exchanged"
            if answer["delivered"] and answer["code"] in REFUSALS:
                return f"sent again after {answer['code']}"
        before[token] = request
    return None


class Rig:
    """A fake Chabi, a client on it, and a clock that moves only when told to. It is the sessions' api."""

    def __init__(self, fake: FakeChabi) -> None:
        self.fake = fake
        self.time = 1_800_000_000.0
        self.down = False
        self.by_test: list[int] = []
        with socket.socket() as probe:  # a port that nothing listens on
            probe.bind(("127.0.0.1", 0))
            closed = f"http://127.0.0.1:{probe.getsockname()[1]}"
        up, gone = UrllibTransport(fake.url), UrllibTransport(closed)

        def transport(request: Request) -> Response:
            return gone(request) if self.down else up(request)

        self.client = PublicClient(fake.url, fake.client_id, transport=transport)

    def now(self) -> float:
        return self.time

    def expire(self) -> None:
        self.time += 3600

    def _stamp(self, tokens: Tokens) -> Tokens:
        # The client works expires_at out with the real clock; the clock of the test takes its place.
        return replace(tokens, expires_at=self.time + tokens.expires_in)

    def refresh(self, refresh_token: str) -> Tokens:
        return self._stamp(self.client.refresh(refresh_token))

    def logout(self, refresh_token: str) -> None:
        self.client.logout(refresh_token)

    def sign_in(self, email: str = EMAIL) -> Tokens:
        return self._stamp(self.client.login(email, PASSWORD))

    def spend(self, refresh_token: str) -> None:
        """Uses a refresh token behind the session's back."""
        self.by_test.append(len(self.fake.requests))
        self.client.refresh(refresh_token)

    def session(self, **options: Any) -> Session:
        return Session(**{"api": self, "now": self.now, "allowed_origins": (self.fake.url,), **options})

    def refreshes(self) -> int:
        return len(sent(self.fake, REFRESH))

    def refresh_tokens(self) -> list[str]:
        return [body_of(request)["refresh_token"] for request in sent(self.fake, REFRESH)]

    def revoked(self) -> list[str]:
        return [body_of(request)["refresh_token"] for request in sent(self.fake, LOGOUT)]


@contextlib.contextmanager
def rig() -> Iterator[Rig]:
    """Every test ends with the rule above checked over everything the fake received."""
    with FakeChabi() as fake:
        fake.add_user(EMAIL, PASSWORD)
        fake.add_user(EVE, PASSWORD)
        made = Rig(fake)
        yield made
        problem = repeated_refresh(fake.requests, tuple(made.by_test))
        if problem is not None:
            raise AssertionError(f"a refresh token was {problem}")


class Bare:
    """An api that leaves the session's ID out of its answers."""

    def __init__(self, api: Rig) -> None:
        self._api = api

    def refresh(self, refresh_token: str) -> Tokens:
        return replace(self._api.refresh(refresh_token), session_id=None)

    def logout(self, refresh_token: str) -> None:
        self._api.logout(refresh_token)


def without_access_token(value: object) -> Callable[[Any], Any]:
    return lambda data: {**data, "access_token": value}


# What Chabi's envelope can hold in place of a usable access token.
UNUSABLE_ANSWERS: dict[str, Callable[[Any], Any]] = {
    "missing": lambda data: {name: value for name, value in data.items() if name != "access_token"},
    "null": without_access_token(None),
    "empty": without_access_token(""),
    "not a string": without_access_token(7),
    "an empty object": lambda data: {},
    # An access token, in an answer that cannot be used for another reason.
    "no expires_in": lambda data: {name: value for name, value in data.items() if name != "expires_in"},
    "another kind of token": lambda data: {**data, "token_type": "mac"},
    "a user that is none": lambda data: {**data, "user": "x"},
    "a bad refresh_expires_in": lambda data: {**data, "refresh_expires_in": "soon"},
}

# Answers with status 200 that do not say Chabi used the token.
NOT_CHABIS: dict[str, bytes] = {
    "a gateway's page": b"<html><body>Sign in to the network</body></html>",
    "a cut body": b'{"data":{"access_token":"a',
    "other JSON": b'{"status":"ok"}',
    "no data object": b'{"data":null,"meta":{}}',
    "nothing": b"",
}


class Gateway:
    """An api on a client whose first refresh is answered by something on the way, not by Chabi."""

    def __init__(self, api: Rig, body: bytes) -> None:
        answers = [Response(200, {}, body)]
        up = UrllibTransport(api.fake.url)

        def transport(request: Request) -> Response:
            if request.path == REFRESH and answers:
                return answers.pop()
            return up(request)

        self._client = PublicClient(api.fake.url, api.fake.client_id, transport=transport)

    def refresh(self, refresh_token: str) -> Tokens:
        return self._client.refresh(refresh_token)

    def logout(self, refresh_token: str) -> None:
        self._client.logout(refresh_token)


class SessionTest(unittest.TestCase):
    def assert_clean(self, error: BaseException, *markers: str | None) -> None:
        text = shown(error)
        for marker in markers:
            assert marker is not None and len(marker) >= 6
            self.assertNotIn(marker, text)

    def signed_out(self, call: Callable[[], Any], cause: str | None = None) -> SignedOutError:
        with self.assertRaises(SignedOutError) as caught:
            call()
        why = caught.exception.__cause__
        self.assertEqual(why.code if isinstance(why, ChabiApiError) else why, cause)
        return caught.exception

    def broken(self, call: Callable[[], Any], name: str) -> None:
        with self.assertRaises(Broken) as caught:
            call()
        self.assertEqual(caught.exception.args, (name,))

    def test_the_access_token_is_reused_until_it_is_about_to_expire(self) -> None:
        with rig() as r:
            store = MemoryTokenStore()
            session = r.session(store=store)
            tokens = r.sign_in()
            session.adopt(tokens)
            self.assertEqual(store.load(), tokens.refresh_token)
            for _ in range(10):
                self.assertEqual(session.access_token(), tokens.access_token)
            r.time = tokens.expires_at - 31
            self.assertEqual(session.access_token(), tokens.access_token)
            self.assertEqual(r.refreshes(), 0)

            r.time = tokens.expires_at - 29
            fresh = session.access_token()
            self.assertNotEqual(fresh, tokens.access_token)
            self.assertEqual(session.access_token(), fresh)
            self.assertEqual(r.refreshes(), 1)
            self.assertNotIn(store.load(), (None, tokens.refresh_token))

            wide = r.session(refresh_skew=120)
            more = r.sign_in()
            wide.adopt(more)
            r.time = more.expires_at - 119
            self.assertNotEqual(wide.access_token(), more.access_token)

    def test_the_options_and_the_adopted_tokens_are_checked(self) -> None:
        with rig() as r:
            wrong: list[tuple[str, tuple[Any, ...]]] = [
                ("api", (None, 7, object(), PublicClient)),
                ("store", (7, {}, object(), MemoryTokenStore)),
                ("lock", (7, "x", object(), threading.Lock)),
                ("now", (None, 7, 12.5)),
                ("allowed_origins", ("https://a.example", b"x", None, 7)),
                ("refresh_skew", ("30", None, True)),
                ("timeout", ("10", None, True)),
            ]
            for name, values in wrong:
                for value in values:
                    with self.subTest(name=name, value=value):
                        with self.assertRaises(TypeError) as caught:
                            r.session(**{name: value})
                        self.assertTrue(str(caught.exception).startswith(name), str(caught.exception))
            for name, numbers in (
                ("refresh_skew", (-1, float("nan"), float("inf"))),
                ("timeout", (0, -1, float("nan"), float("inf"))),
            ):
                for number in numbers:
                    with self.subTest(name=name, value=number), self.assertRaises(ValueError):
                        r.session(**{name: number})
            for origin in (
                "a.example", "https://a.example/path", "https://a.example/?", "https://a.example?q",
                "https://a.example#", "https://u:p@a.example", "ftp://a.example", "null", "*", "",
                "https://*.example", "https://\u00e4.example", "https://a%2eexample", 7,
            ):  # fmt: skip
                with self.subTest(origin=origin), self.assertRaises(ValueError):
                    r.session(allowed_origins=[origin])

            session = r.session()
            tokens = r.sign_in()
            for bad in (
                replace(tokens, refresh_token=None),
                replace(tokens, refresh_token=""),
                replace(tokens, access_token=""),
                replace(tokens, expires_at=float("nan")),
                None,
                dict(tokens.raw),
            ):
                with self.assertRaises(ValueError) as refused:
                    session.adopt(bad)  # type: ignore[arg-type]
                self.assert_clean(refused.exception, tokens.access_token, tokens.refresh_token)
            self.assertFalse(session.has_session())
            self.signed_out(session.access_token)
            self.assertEqual(r.refreshes(), 0)

            session.adopt(tokens)
            printed = repr(session) + repr(vars(session))
            self.assertNotIn(tokens.refresh_token, printed)
            self.assertNotIn(tokens.access_token, printed)

    def test_concurrent_callers_share_one_refresh(self) -> None:
        with rig() as r:
            session = r.session()
            old = r.sign_in()
            session.adopt(old)

            def together(call: Callable[[], str]) -> list[str]:
                turnstile = watch(session)
                r.fake.hold(REFRESH)
                barrier = threading.Barrier(20)

                def run() -> str:
                    barrier.wait(WAIT)
                    return call()

                calls = [Call(run) for _ in range(20)]
                # All of them want a token before the first gets one.
                self.assertTrue(turnstile.wait_for(20))
                r.fake.release(REFRESH)
                return [one.result() for one in calls]

            r.expire()
            got = together(session.access_token)
            self.assertEqual(len(set(got)), 1)
            self.assertNotEqual(got[0], old.access_token)
            self.assertEqual(r.refreshes(), 1)

            again = together(lambda: session.access_token(rejected=got[0]))
            self.assertEqual(len(set(again)), 1)
            self.assertNotEqual(again[0], got[0])
            self.assertEqual(r.refreshes(), 2)
            # A token that is no longer held needs no refresh.
            self.assertEqual(session.access_token(rejected=old.access_token), again[0])
            self.assertEqual(r.refreshes(), 2)

    def test_callers_that_waited_for_a_refresh_that_failed_share_the_failure(self) -> None:
        with rig() as r:
            session = r.session()
            store = session._store

            def together(count: int) -> list[BaseException | None]:
                r.expire()
                turnstile = watch(session)
                r.fake.hold(REFRESH)
                calls = [Call(session.access_token) for _ in range(count)]
                self.assertTrue(turnstile.wait_for(count))
                r.fake.release(REFRESH)
                return [one.error() for one in calls]

            # Were each of them to try, the second would send the token again right after an
            # answer that may have been lost.
            session.adopt(r.sign_in())
            kept = store.load()
            r.fake.drop_next(REFRESH)
            errors = together(20)
            self.assertEqual(r.refreshes(), 1)
            for error in errors:
                assert isinstance(error, ChabiUnavailableError)
                self.assertIsInstance(error.__cause__, TransportFailure)
            # Raising an exception changes it, so no two threads get the same one.
            self.assertEqual(len({id(error) for error in errors}), 20)
            self.assertEqual(store.load(), kept)

            session.adopt(r.sign_in())
            r.fake.fail_next(REFRESH, 429, {"Retry-After": "7"})
            for error in together(5):
                assert isinstance(error, ChabiApiError)
                self.assertEqual((error.status, error.code, error.retry_after), (429, "rate_limited", 7))
                self.assertEqual((error.message, dict(error.details)), ("injected failure", {}))
                self.assertEqual(str(error), "429 rate_limited: injected failure")
            self.assertEqual(r.refreshes(), 2)
            # The failure belongs to those who waited. The next call tries.
            session.access_token()
            self.assertEqual(r.refreshes(), 3)

            # A refusal is shared as well: everyone learns why.
            r.fake.fail_next(REFRESH, 401, code="invalid_refresh_token")
            for error in together(5):
                assert isinstance(error, SignedOutError) and isinstance(error.__cause__, ChabiApiError)
                self.assertEqual(error.__cause__.code, "invalid_refresh_token")
            self.assertEqual(r.refreshes(), 4)

    def test_an_interrupted_refresh_is_not_tried_again_by_those_who_waited(self) -> None:
        with rig() as r:
            entered, go = threading.Event(), threading.Event()
            attempts: list[str] = []

            class Interrupted(Bare):
                def refresh(self, refresh_token: str) -> Tokens:
                    attempts.append(refresh_token)
                    if len(attempts) > 1:
                        return super().refresh(refresh_token)
                    entered.set()
                    go.wait(WAIT)
                    raise KeyboardInterrupt

            session = r.session(api=Interrupted(r))
            session.adopt(r.sign_in())
            r.expire()
            turnstile = watch(session)
            first = Call(session.access_token)
            self.assertTrue(entered.wait(WAIT))
            others = [Call(session.access_token) for _ in range(3)]
            self.assertTrue(turnstile.wait_for(4))
            go.set()
            self.assertIsInstance(first.error(), KeyboardInterrupt)
            for other in others:
                self.assertIsInstance(other.error(), ChabiUnavailableError)
            self.assertEqual(len(attempts), 1)
            session.access_token()
            self.assertEqual(len(attempts), 2)

    def test_an_interrupt_between_the_steps_leaves_the_lock(self) -> None:
        with rig() as r:
            lock = AppLock()
            session = r.session(lock=lock)
            session.adopt(r.sign_in())
            r.expire()
            r.fake.fail_next(REFRESH, 503)
            looks: list[None] = []

            def interrupted(steps: Any) -> bool:
                # Ctrl-C while the failure of a call is on its way to the steps.
                looks.append(None)
                if len(looks) == 1:
                    raise KeyboardInterrupt
                return steps_ended(steps)

            with mock.patch("chabi.session.steps_ended", interrupted):
                try:
                    session.access_token()
                except KeyboardInterrupt:
                    self.assertFalse(lock.held())
                else:
                    self.fail("the interrupt was lost")
            session.access_token()
            self.assertEqual(r.refreshes(), 2)

    def test_a_refused_refresh_signs_out_and_a_failed_one_does_not(self) -> None:
        with rig() as r:
            store = MemoryTokenStore()
            session = r.session(store=store)
            session.adopt(r.sign_in())

            def fail(status: int, code: str | None = None) -> Callable[[], None]:
                return lambda: r.fake.fail_next(REFRESH, status, code=code)

            failures: list[tuple[str, Callable[[], None], int]] = [
                ("internal_error", fail(503), 1),
                ("internal_error", fail(500), 1),
                ("rate_limited", fail(429), 1),
                ("invalid_client", fail(401, "invalid_client"), 1),
                ("unavailable", lambda: setattr(r, "down", True), 0),
            ]
            for code, prepare, arrived in failures:
                with self.subTest(code=code):
                    r.expire()
                    kept, count = store.load(), r.refreshes()
                    prepare()
                    with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                        session.access_token()
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(r.refreshes(), count + arrived, "not tried again by itself")
                    self.assertTrue(session.has_session())
                    self.assertEqual(store.load(), kept)
                    r.down = False
                    session.access_token()
                    self.assertEqual(r.refreshes(), count + arrived + 1)
                    self.assertEqual(r.refresh_tokens()[-1], kept)

            for code in REFUSALS:
                with self.subTest(code=code):
                    session.adopt(r.sign_in())
                    r.expire()
                    kept = store.load()
                    assert kept is not None
                    if code == "refresh_token_reused":
                        r.spend(kept)
                    elif code == "account_disabled":
                        r.fake.disable_user(EMAIL)
                    else:
                        r.fake.fail_next(REFRESH, 401, code=code)
                    over = self.signed_out(session.access_token, code)
                    self.assert_clean(over, kept)
                    self.assertFalse(session.has_session())
                    self.assertIsNone(store.load())
                    count = r.refreshes()
                    self.signed_out(session.access_token)
                    self.assertEqual(r.refreshes(), count, "nothing is left to send")

    def test_a_disabled_account_ends_the_session(self) -> None:
        # Chabi spends the refresh token before it answers account_disabled. Sent again, it
        # would look stolen, and Chabi would record a theft that did not happen.
        with rig() as r:
            store = Store(broken=("clear",))  # the worst store: the spent token stays in it
            session = r.session(store=store)
            session.adopt(r.sign_in())
            r.expire()
            r.fake.disable_user(EMAIL)
            self.signed_out(session.access_token, "account_disabled")
            for _ in range(3):
                self.signed_out(session.access_token)
            self.signed_out(lambda: session.fetch("GET", r.fake.url + ME))
            self.assertFalse(session.has_session())
            self.assertEqual(r.refreshes(), 1)

    def test_a_lost_answer_to_a_refresh_ends_the_session_at_the_next_one(self) -> None:
        # The limit of keeping the token after a failure: Chabi spent it and the new one never came.
        with rig() as r:
            store = MemoryTokenStore()
            session = r.session(store=store)
            tokens = r.sign_in()
            session.adopt(tokens)
            r.expire()
            r.fake.drop_next(REFRESH)
            with self.assertRaises(ChabiUnavailableError) as lost:
                session.access_token()
            self.assert_clean(lost.exception, tokens.refresh_token, tokens.access_token)
            self.assertEqual(r.refreshes(), 1)
            self.assertEqual(store.load(), tokens.refresh_token)
            self.signed_out(session.access_token, "refresh_token_reused")
            self.assertIsNone(store.load())

    def test_a_refresh_token_is_never_sent_twice(self) -> None:
        # The check itself: which repeats it lets through and which it reports.
        def attempt(answer: Any, token: str = "rt_1", overlaps: bool = False) -> dict[str, Any]:
            return {
                "path": REFRESH,
                "headers": {"content-type": "application/json"},
                "body": b'{"refresh_token": "%s"}' % token.encode(),
                "answer": answer,
                "overlaps": overlaps,
            }

        def answered(status: int, code: str | None = None, delivered: bool = True) -> dict[str, Any]:
            return {"status": status, "code": code, "delivered": delivered}

        ok = answered(200)
        for failed in (answered(503, "internal_error"), answered(429, "rate_limited"), answered(200, None, False)):
            self.assertIsNone(repeated_refresh([attempt(failed), attempt(ok)]))
            self.assertIn("exchanged", repeated_refresh([attempt(failed), attempt(ok), attempt(ok)]) or "")
        self.assertIn("exchanged", repeated_refresh([attempt(ok), attempt(ok, "rt_2"), attempt(ok)]) or "")
        self.assertIn("running", repeated_refresh([attempt(None), attempt(ok)]) or "")
        self.assertIn("running", repeated_refresh([attempt(answered(503)), attempt(ok, overlaps=True)]) or "")
        for code in REFUSALS:
            self.assertIn(code, repeated_refresh([attempt(answered(401, code)), attempt(ok)]) or "")

        # 200 steps on 8 threads, in an order that the threads mix.
        with rig() as r:
            store = Store()
            session = r.session(store=store)
            session.adopt(r.sign_in())
            barrier = threading.Barrier(8)
            clock = threading.Lock()
            kinds = ("reuse", "expired", "rejected", "fetch", "fetch 401", "failed", "has")

            def work(seed: int) -> list[str]:
                choose = random.Random(seed)
                taken = []
                barrier.wait(WAIT)
                for _ in range(25):
                    step = choose.choice(kinds)
                    try:
                        if step == "has":
                            self.assertTrue(session.has_session())
                        elif step == "rejected":
                            session.access_token(rejected=session.access_token())
                        elif step.startswith("fetch"):
                            if step == "fetch 401":
                                r.fake.fail_next(ME, 401)
                            self.assertIn(session.fetch("GET", r.fake.url + ME).status, (200, 401))
                        else:
                            if step == "failed":
                                r.fake.fail_next(REFRESH, choose.choice((429, 500, 503)))
                            if step != "reuse":
                                with clock:
                                    r.expire()
                            session.access_token()
                    except ChabiApiError as error:
                        self.assertIn(error.status, (429, 500, 503))
                    taken.append(step)
                return taken

            def start(seed: int) -> Call:
                return Call(lambda: work(seed))

            done: Counter[str] = Counter()
            for call in [start(seed) for seed in range(8)]:
                done.update(call.result())
            self.assertEqual(sum(done.values()), 200)
            self.assertEqual(set(done), set(kinds), "every kind of step was taken")
            self.assertTrue(session.has_session())
            self.assertGreater(r.refreshes(), 25)

            # And the endings, one after another: each leaves the session signed out.
            r.fake._fail_next.clear()
            for _ in range(3):
                session.adopt(r.sign_in())
                r.expire()
                r.fake.drop_next(REFRESH)
                with self.assertRaises(ChabiUnavailableError):
                    session.access_token()
                self.signed_out(session.access_token, "refresh_token_reused")
                session.adopt(r.sign_in())
                kept = store.load()
                assert kept is not None
                r.spend(kept)
                r.expire()
                self.signed_out(session.access_token, "refresh_token_reused")

    def test_the_rotated_token_is_saved_before_it_is_used(self) -> None:
        with rig() as r:
            events: list[tuple[str, str | None]] = []

            class Noted(MemoryTokenStore):
                def save(self, refresh_token: str) -> None:
                    super().save(refresh_token)
                    events.append(("save", refresh_token))

            class Recording(Bare):
                def refresh(self, refresh_token: str) -> Tokens:
                    fresh = super().refresh(refresh_token)
                    events.append(("refresh returned", fresh.refresh_token))
                    return fresh

            session = r.session(api=Recording(r), store=Noted())
            session.adopt(r.sign_in())
            events.clear()
            r.expire()
            session.access_token()
            events.append(("access_token returned", None))
            new = events[0][1]
            self.assertEqual(
                events, [("refresh returned", new), ("save", new), ("access_token returned", None)]
            )

            # A store that cannot save: the spent token must not stay in it, and this run goes on from memory.
            extra: tuple[tuple[str, ...], ...] = ((), ("clear",), ("clear", "load"))
            for also in extra:
                with self.subTest(also=also):
                    store = Store()
                    session = r.session(store=store)
                    session.adopt(r.sign_in())
                    r.expire()
                    count = r.refreshes()
                    store.broken = {"save", *also}
                    self.broken(session.access_token, "save")
                    self.assertEqual(store.clears, 1)
                    if not also:
                        self.assertIsNone(store.kept())
                    held = session.access_token()
                    self.assertEqual(session.access_token(), held)
                    self.assertEqual(r.refreshes(), count + 1)
                    self.assertTrue(session.has_session())
                    store.broken.clear()
                    r.expire()
                    session.access_token()
                    self.assertEqual(r.refreshes(), count + 2)
                    self.assertEqual(r.refresh_tokens()[-1], store.given[-2], "the token in memory")
                    self.assertEqual(store.kept(), store.given[-1], "saved once the store works again")

    def test_a_store_that_does_not_forget_cannot_bring_a_used_token_back(self) -> None:
        with rig() as r:
            store = Store(broken=("clear",))
            session = r.session(store=store)
            session.adopt(r.sign_in())
            r.expire()
            r.fake.fail_next(REFRESH, 401, code="invalid_refresh_token")
            # The end of the session is what is reported, not the store.
            self.signed_out(session.access_token, "invalid_refresh_token")
            count = r.refreshes()
            self.assertIsNotNone(store.kept())
            self.assertFalse(session.has_session())
            self.signed_out(session.access_token)
            self.assertEqual(r.refreshes(), count)

            tokens = r.sign_in()
            session.adopt(tokens)
            self.broken(session.sign_out, "clear")
            self.assertEqual(r.revoked(), [tokens.refresh_token], "what stayed behind is worth nothing")
            self.assertFalse(session.has_session())

    def test_a_refresh_answer_without_a_refresh_token_ends_the_session(self) -> None:
        with rig() as r:

            class Last(Bare):
                def refresh(self, refresh_token: str) -> Tokens:
                    return replace(super().refresh(refresh_token), refresh_token=None)

            store = MemoryTokenStore()
            session = r.session(api=Last(r), store=store)
            session.adopt(r.sign_in())
            r.expire()
            self.signed_out(session.access_token)
            self.assertIsNone(store.load(), "the token was used: it must not be sent again")
            self.assertFalse(session.has_session())
            self.assertEqual(r.refreshes(), 1)

    def test_a_refresh_answer_without_an_access_token_ends_the_session(self) -> None:
        for name, change in UNUSABLE_ANSWERS.items():
            with self.subTest(name), rig() as r:
                store = MemoryTokenStore()
                session = r.session(store=store)
                session.adopt(r.sign_in())
                r.expire()
                r.fake.alter_next(REFRESH, change)
                self.signed_out(session.access_token)
                self.assertIsNone(store.load(), "the token was used: it must not be sent again")
                self.assertFalse(session.has_session())
                self.signed_out(session.access_token)
                self.assertEqual(r.refreshes(), 1)

    def test_an_answer_to_a_refresh_that_is_not_chabis_keeps_the_session(self) -> None:
        for name, body in NOT_CHABIS.items():
            with self.subTest(name), rig() as r:
                store = MemoryTokenStore()
                session = Session(Gateway(r, body), store=store, now=r.now)
                tokens = r.sign_in()
                session.adopt(tokens)
                r.expire()
                with self.assertRaises(ChabiUnavailableError) as caught:
                    session.access_token()
                self.assertEqual(caught.exception.code, "invalid_response")
                self.assertTrue(session.has_session())
                self.assertEqual(store.load(), tokens.refresh_token)
                session.access_token()
                self.assertEqual(r.refresh_tokens(), [tokens.refresh_token])

    def test_a_request_made_during_a_sign_out_never_goes_out_as_the_next_user(self) -> None:
        class InTurn(Turnstile):
            """A mutex that lets the calls in one by one, in the order they came."""

            def __init__(self) -> None:
                super().__init__()
                self._turn = 0

            def __enter__(self) -> None:
                with self._changed:
                    ticket = self._arrivals
                    self._arrivals += 1
                    self._changed.notify_all()
                    if not self._changed.wait_for(lambda: self._turn == ticket, WAIT):
                        raise AssertionError("no turn")

            def __exit__(self, *exc: object) -> None:
                with self._changed:
                    self._turn += 1
                    self._changed.notify_all()

        with rig() as r:
            session = r.session()
            session.adopt(r.sign_in())
            eve = r.sign_in(EVE)
            turns = InTurn()
            session._mutex = turns  # type: ignore[assignment]
            r.fake.hold(LOGOUT)
            out = Call(session.sign_out)
            self.assertTrue(r.fake.wait_for(LOGOUT))  # nothing is held by now
            other = Call(lambda: session.adopt(eve))
            self.assertTrue(turns.wait_for(2))
            asked = Call(lambda: session.fetch("POST", r.fake.url + ME, body=b"x"))
            self.assertTrue(turns.wait_for(3))
            r.fake.release(LOGOUT)
            out.result()
            other.result()
            self.assertIsInstance(asked.error(), SignedOutError)
            self.assertEqual(sent(r.fake, ME), [], "nothing was sent")
            self.assertEqual(session.fetch("GET", r.fake.url + ME).status, 200)

    def test_a_request_made_during_a_sign_out_never_goes_out_as_who_another_session_signs_in(self) -> None:
        class SecondWaits(Turnstile):
            """A mutex whose second caller comes to it, and takes it only when told to."""

            def __init__(self) -> None:
                super().__init__()
                self.go = threading.Event()

            def __enter__(self) -> None:
                with self._changed:
                    self._arrivals += 1
                    self._changed.notify_all()
                    second = self._arrivals == 2
                if second and not self.go.wait(WAIT):
                    raise AssertionError("never told to go")
                self._mutex.acquire()

        with rig() as r:
            shared = {"store": MemoryTokenStore(), "lock": threading.Lock()}
            ada, other = r.session(**shared), r.session(**shared)
            ada.adopt(r.sign_in())
            eve = r.sign_in(EVE)
            mutex = SecondWaits()
            ada._mutex = mutex  # type: ignore[assignment]
            r.fake.hold(LOGOUT)
            out = Call(ada.sign_out)
            self.assertTrue(r.fake.wait_for(LOGOUT))  # nothing is held by now
            asked = Call(lambda: ada.fetch("POST", r.fake.url + ME, body=b"x"))
            self.assertTrue(mutex.wait_for(2))
            signing_in = Call(lambda: other.adopt(eve))
            r.fake.release(LOGOUT)
            out.result()
            signing_in.result()  # the store holds the next user before the request goes on
            mutex.go.set()
            self.assertIsInstance(asked.error(), SignedOutError)
            self.assertEqual(sent(r.fake, ME), [], "nothing was sent")
            # A request made from here on is the next user's.
            self.assertEqual(ada.fetch("GET", r.fake.url + ME).status, 200)

    def test_sign_out_revokes_the_newest_refresh_token(self) -> None:
        with rig() as r:
            store = MemoryTokenStore()
            session = r.session(store=store)
            old = r.sign_in()
            session.adopt(old)
            r.expire()
            turnstile = watch(session)
            r.fake.hold(REFRESH)
            running = Call(session.access_token)
            self.assertTrue(r.fake.wait_for(REFRESH))
            over = Call(session.sign_out)
            queued = turnstile.wait_for(2)
            r.fake.release(REFRESH)
            over.result()
            running.result()
            self.assertEqual(len(r.revoked()), 1)
            self.assertTrue(r.revoked()[0].startswith("rt_"))
            self.assertNotEqual(r.revoked()[0], old.refresh_token)
            self.assertTrue(queued)
            self.assertFalse(session.has_session())
            self.assertIsNone(store.load())
            self.signed_out(session.access_token)

            session.sign_out()
            self.assertEqual(len(r.revoked()), 1, "no session: nothing to revoke")

            # Out of the store alone, as after a restart.
            kept = r.sign_in()
            assert kept.refresh_token is not None
            store.save(kept.refresh_token)
            r.session(store=store).sign_out()
            self.assertEqual(r.revoked()[-1], kept.refresh_token)
            self.assertIsNone(store.load())

            last = r.sign_in()
            session.adopt(last)
            r.down = True
            with self.assertRaises(ChabiUnavailableError) as caught:
                session.sign_out()
            self.assert_clean(caught.exception, last.refresh_token)
            self.assertIsNone(store.load())
            self.assertFalse(session.has_session())

    def test_the_default_store_is_memory_and_gets_only_refresh_tokens(self) -> None:
        with rig() as r, mock.patch("builtins.open", side_effect=AssertionError("a file was opened")):
            self.assertIsInstance(r.client.session()._store, MemoryTokenStore)
            store = Store()
            for session in (r.client.session(), r.client.session(store=store)):
                session.adopt(r.client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD))
                for _ in range(3):
                    session.access_token(rejected=session.access_token())
                self.assertEqual(session.fetch("GET", r.fake.url + ME).status, 200)
                session.sign_out()
            self.assertEqual(len(store.given), 4)
            self.assertEqual(store.given, r.refresh_tokens()[-3:] + r.revoked()[-1:])
            self.assertLessEqual(set(store.given), set(r.fake._refresh))

    def test_the_access_token_goes_only_to_allowed_origins(self) -> None:
        with rig() as r:
            own = r.client.session()
            own.adopt(r.client.login(EMAIL, PASSWORD))
            answer = own.fetch("GET", r.fake.url + ME)
            self.assertEqual(answer.status, 200)
            self.assertIn(EMAIL.encode(), answer.body)

            tokens = r.sign_in()
            origins = ["https://API.example.com:443/", "http://127.0.0.1:8080", "http://[::1]:8080"]
            session = r.session(allowed_origins=origins)
            origins.append("https://evil.example")  # the list is read once
            session.adopt(tokens)
            with mock.patch("chabi.session.send", return_value=Response(200, {}, b"")) as send:
                refused: tuple[Any, ...] = (
                    "https://evil.example/x",
                    "https://api.example.com@evil.example/x",  # a user name that looks like the host
                    "https://user:pw@api.example.com/x",  # the right origin, with credentials in the URL
                    "https://user@api.example.com/x",
                    "https://@api.example.com/x",
                    "http://api.example.com/x",  # another scheme
                    "https://api.example.com:8443/x",  # another port
                    "https://api.example.com:x/x",
                    "http://127.0.0.1:8081/x",
                    "https://api.example.com.evil.example/x",
                    "https://api.example.com%2eevil.example/x",  # urllib decodes the host
                    "https://api.example.com./x",
                    "https://evil.example\\@api.example.com/x",
                    "https://evil.example#@api.example.com/x",
                    "<URL:https://api.example.com/x>",  # urllib unwraps this
                    " https://api.example.com/x",
                    "https://api.example.com/x\n",
                    "https://api.example.com/\u00e4",
                    "file:///etc/passwd",
                    "ftp://api.example.com/x",
                    "//api.example.com/x",
                    "/x",
                    "x",
                    "",
                    None,
                    b"https://api.example.com/x",
                )
                for url in refused:
                    with self.subTest(url=url):
                        with self.assertRaises(ValueError) as caught:
                            session.fetch("GET", url)
                        self.assert_clean(caught.exception, tokens.access_token, "user:pw")
                for none in (Session(r, now=r.now), Session(r, now=r.now, allowed_origins=())):
                    none.adopt(r.sign_in())
                    with self.assertRaises(ValueError):
                        none.fetch("GET", r.fake.url + ME)
                for name in ("Authorization", "authorization", "AUTHORIZATION"):
                    with self.assertRaises(ValueError):
                        session.fetch("GET", "https://api.example.com/x", headers={name: "x"})
                for method in ("", "GET /x", "G\u00cbT", None):
                    with self.assertRaises(ValueError):
                        session.fetch(method, "https://api.example.com/x")  # type: ignore[arg-type]
                bodies: tuple[Any, ...] = ("text", iter([b"x"]), {"a": 1}, bytearray(b"x"))
                for body in bodies:
                    with self.assertRaises(TypeError):
                        session.fetch("POST", "https://api.example.com/x", body=body)
                send.assert_not_called()

                for url, expected in (
                    ("HTTPS://api.EXAMPLE.com?y=1#part", "https://api.example.com/?y=1"),
                    ("https://api.example.com:443/a?u=//evil.example", "https://api.example.com/a?u=//evil.example"),
                    ("http://[::1]:8080/x", "http://[::1]:8080/x"),
                    ("http://127.0.0.1:8080", "http://127.0.0.1:8080/"),
                ):
                    session.fetch("get", url)
                    self.assertEqual(send.call_args.args[0], expected)
                    outgoing = send.call_args.args[1]
                    self.assertEqual(outgoing.method, "GET")
                    self.assertEqual(outgoing.headers, {"Authorization": f"Bearer {tokens.access_token}"})
            self.assertEqual(r.refreshes(), 0)

    def test_an_http_origin_is_allowed_only_for_a_loopback_host(self) -> None:
        with rig() as r:
            for origin in (
                "http://api.example.com",
                "http://10.0.0.7:8080",
                "http://127.0.0.1.example.com",
                "http://localhost.example.com",
            ):
                with self.subTest(origin=origin):
                    with self.assertRaisesRegex(ValueError, "allow_insecure_http"):
                        r.session(allowed_origins=[origin])
                    with self.assertRaises(ValueError):
                        r.session(allowed_origins=["https://api.example.com", origin])
                    with self.assertRaises(ValueError):
                        r.session(allowed_origins=[origin], allow_insecure_http="yes")
                    r.session(allowed_origins=[origin], allow_insecure_http=True)
            for origin in ("http://localhost:3000", "http://127.0.0.1", "http://[::1]:3000", "http://app.localhost"):
                r.session(allowed_origins=[origin])

    def test_a_client_passes_its_settings_to_its_session(self) -> None:
        client = PublicClient("http://id.example.com/chabi", "app_test", timeout=3.0, allow_insecure_http=True)
        lock = threading.Lock()
        store = MemoryTokenStore()
        session = client.session(store=store, refresh_skew=5, lock=lock, now=lambda: 0.0)
        self.assertIs(session._api, client)
        self.assertIs(session._store, store)
        self.assertIs(session._lock, lock)
        self.assertEqual(session._skew, 5)
        self.assertEqual(session._timeout, 3.0)
        self.assertEqual(session._now(), 0.0)
        self.assertEqual(session._origins, frozenset({"http://id.example.com"}))
        self.assertIsNot(client.session()._store, client.session()._store)

    def test_a_client_can_name_other_origins_for_its_session(self) -> None:
        with rig() as r:
            other = "https://api.example.com"
            tokens = r.client.login(EMAIL, PASSWORD)
            with mock.patch("chabi.session.send", return_value=Response(200, {}, b"")) as send:
                # The list takes the place of the client's own origin, which can be in it.
                for origins, allowed, refused in (
                    ([other], [other], [r.fake.url]),
                    ([other, r.client.origin], [other, r.fake.url], ["https://evil.example"]),
                    ((), [], [r.fake.url, other]),
                    (None, [r.fake.url], [other]),
                ):
                    with self.subTest(origins=origins):
                        session = r.client.session(allowed_origins=origins)
                        session.adopt(tokens)
                        for origin in allowed:
                            session.fetch("GET", origin + "/x")
                            self.assertEqual(send.call_args.args[0], origin + "/x")
                        send.reset_mock()
                        for origin in refused:
                            with self.assertRaises(ValueError):
                                session.fetch("GET", origin + "/x")
                        send.assert_not_called()
                # Checked as Session does: http for another host needs the client's allow_insecure_http.
                with self.assertRaisesRegex(ValueError, "allow_insecure_http"):
                    r.client.session(allowed_origins=["http://api.example.com"])
                with self.assertRaises(TypeError):
                    r.client.session(allowed_origins=other)
                loose = PublicClient(r.fake.url, "app_test", allow_insecure_http=True)
                loose.session(allowed_origins=["http://api.example.com"])

    def test_fetch_does_not_follow_a_redirect(self) -> None:
        with rig() as r, FakeChabi() as other:  # the same host, another port: another origin
            session = r.session()
            tokens = r.sign_in()
            session.adopt(tokens)
            stolen = {"Location": f"{other.url}/stolen?code=LOCATION-MARKER"}
            for status in (301, 302, 303, 307, 308):
                for location in (stolen, {"Location": r.fake.url + "/elsewhere"}, {"Location": "/elsewhere"}):
                    for method, body in (("GET", None), ("POST", b"x=1")):
                        with self.subTest(status=status, location=location, method=method):
                            r.fake.fail_next(ME, status, location)
                            with self.assertRaisesRegex(ChabiUnavailableError, "redirect") as caught:
                                session.fetch(method, r.fake.url + ME, body=body)
                            self.assertEqual(caught.exception.code, "unavailable")
                            self.assert_clean(caught.exception, tokens.access_token, "LOCATION-MARKER")
            # The second attempt, after a 401, is held to the same rule.
            r.fake.fail_next(ME, 401)
            r.fake.fail_next(ME, 307, stolen)
            with self.assertRaisesRegex(ChabiUnavailableError, "redirect"):
                session.fetch("GET", r.fake.url + ME)
            self.assertEqual(r.refreshes(), 1)
            self.assertEqual(other.requests, [])
            self.assertEqual(sent(r.fake, "/elsewhere"), [])

    def test_fetch_retries_once_after_a_401(self) -> None:
        with rig() as r:
            session = r.session()
            tokens = r.sign_in()
            session.adopt(tokens)
            r.fake.fail_next(ME, 401)
            answer = session.fetch("GET", r.fake.url + ME, headers={"X-Mine": "1"})
            self.assertEqual(answer.status, 200)
            one, two = sent(r.fake, ME)
            self.assertEqual(one["headers"]["authorization"], f"Bearer {tokens.access_token}")
            self.assertEqual(two["headers"]["authorization"], f"Bearer {session.access_token()}")
            self.assertNotEqual(one["headers"]["authorization"], two["headers"]["authorization"])
            self.assertEqual(two["headers"]["x-mine"], "1")
            self.assertEqual(r.refreshes(), 1)

            for _ in range(2):
                r.fake.fail_next(ME, 401)
            answer = session.fetch("GET", r.fake.url + ME)
            self.assertEqual(answer.status, 401)
            self.assertIn(b"injected failure", answer.body)
            self.assertEqual(len(sent(r.fake, ME)), 4)
            self.assertEqual(r.refreshes(), 2)

            r.fake.fail_next(INTROSPECT, 401)
            session.fetch("POST", r.fake.url + INTROSPECT, body=b"{}", headers={"Content-Type": "application/json"})
            self.assertEqual([request["body"] for request in sent(r.fake, INTROSPECT)], [b"{}", b"{}"])
            self.assertEqual(r.refreshes(), 3)
            for status in (403, 503):
                count = len(sent(r.fake, INTROSPECT))
                r.fake.fail_next(INTROSPECT, status)
                self.assertEqual(session.fetch("POST", r.fake.url + INTROSPECT).status, status)
                self.assertEqual(len(sent(r.fake, INTROSPECT)), count + 1)
            self.assertEqual(r.refreshes(), 3)

    def test_fetch_does_not_hold_the_lock(self) -> None:
        with rig() as r:
            lock = AppLock()
            session = r.session(lock=lock)
            tokens = r.sign_in()
            session.adopt(tokens)
            r.fake.hold(ME)
            slow = Call(lambda: session.fetch("GET", r.fake.url + ME))
            self.assertTrue(r.fake.wait_for(ME))
            self.assertFalse(lock.held())
            # Answered while the other request is still waiting for its answer.
            self.assertEqual(Call(session.access_token).result(), tokens.access_token)
            self.assertTrue(slow.is_alive())
            r.fake.release(ME)
            self.assertEqual(slow.result().status, 200)

    def test_fetch_never_sends_a_request_as_another_session(self) -> None:
        # An api may leave the session's ID out: then only a session's own refresh token is known to be its own.
        for named in (True, False):
            with self.subTest(named=named), rig() as r:
                self._never_as_another(r, named)

    def _never_as_another(self, r: Rig, named: bool) -> None:
        url = r.fake.url + ME

        def sign_in(email: str = EMAIL) -> Tokens:
            tokens = r.sign_in(email)
            return tokens if named else replace(tokens, session_id=None)

        def options() -> dict[str, Any]:
            return {"api": r if named else Bare(r), "store": MemoryTokenStore(), "lock": threading.Lock()}

        shared = options()
        a, b = r.session(**shared), r.session(**shared)
        a.adopt(sign_in())
        b.sign_out()
        b.adopt(sign_in(EVE))
        r.expire()
        count = len(sent(r.fake, ME))
        self.signed_out(lambda: a.fetch("POST", url, body=b"transfer=1"))
        self.assertEqual(len(sent(r.fake, ME)), count, "nothing was sent")
        # From here on the session that the store names is the one held.
        self.assertIn(EVE.encode(), a.fetch("GET", url).body)
        # A session that held nothing takes the store's.
        self.assertEqual(r.session(**shared).fetch("GET", url).status, 200)

        # Another user signs in while fetch waits for a token.
        session = r.session(**options())
        session.adopt(sign_in())
        eve = sign_in(EVE)
        turnstile = watch(session)
        count = len(sent(r.fake, ME))
        with turnstile:
            waiting = Call(lambda: session.fetch("POST", url, body=b"transfer=1"))
            self.assertTrue(turnstile.wait_for(2))
            session._mutex = threading.Lock()  # lets this thread in while the other waits
            session.adopt(eve)
        self.signed_out(waiting.result)
        self.assertEqual(len(sent(r.fake, ME)), count)

        # The session's own refresh changes nothing, before the request and after a 401.
        r.expire()
        self.assertEqual(session.fetch("GET", url).status, 200)
        r.fake.fail_next(ME, 401)
        self.assertEqual(session.fetch("GET", url).status, 200)

        # Somebody else has signed in when the 401 comes: the answer is handed back.
        ada = sign_in()
        count, refreshed = len(sent(r.fake, ME)), r.refreshes()
        r.fake.fail_next(ME, 401)
        r.fake.hold(ME)
        waiting = Call(lambda: session.fetch("GET", url))
        self.assertTrue(r.fake.wait_for(ME, count + 1))
        session.adopt(ada)
        r.fake.release(ME)
        self.assertEqual(waiting.result().status, 401)
        self.assertEqual(len(sent(r.fake, ME)), count + 1)
        self.assertEqual(session.access_token(), ada.access_token)
        self.assertEqual(r.refreshes(), refreshed)

        if named:
            # Another process that refreshed the same session has not changed it.
            shared = options()
            a, b = r.session(**shared), r.session(**shared)
            a.adopt(sign_in())
            r.expire()
            b.access_token()
            self.assertEqual(a.fetch("GET", url).status, 200)

    def test_an_answer_that_is_too_large_is_not_handed_out_cut_off(self) -> None:
        with rig() as r:
            session = r.session()
            session.adopt(r.sign_in())
            r.fake.garbage = b"x" * MAX_BODY_BYTES
            self.assertEqual(len(session.fetch("GET", r.fake.url + "/garbage").body), MAX_BODY_BYTES)
            r.fake.garbage += b"x"
            with self.assertRaises(ChabiUnavailableError) as caught:
                session.fetch("GET", r.fake.url + "/garbage")
            self.assertEqual(caught.exception.code, "invalid_response")

    def test_an_answer_that_was_cut_short_is_not_handed_out(self) -> None:
        with rig() as r:
            tokens = r.sign_in()
            for what, raw in CUT_SHORT.items():
                with self.subTest(what=what), answering(raw) as url:
                    session = r.session(allowed_origins=[url])
                    session.adopt(tokens)
                    with self.assertRaises(ChabiUnavailableError) as caught:
                        session.fetch("GET", url + "/x")
                    self.assertEqual(caught.exception.code, "unavailable")
                    self.assert_clean(caught.exception, tokens.access_token, "BODY-MARKER")

    def test_fetch_refuses_the_headers_that_say_where_a_request_goes_and_ends(self) -> None:
        with rig() as r:
            session = r.session()
            session.adopt(r.sign_in())
            count = len(r.fake.requests)
            for name in ("Host", "Content-Length", "Transfer-Encoding", "Connection"):
                for written in (name, name.lower(), name.upper(), name.swapcase()):
                    with self.subTest(name=written):
                        with self.assertRaises(ValueError) as caught:
                            session.fetch("POST", r.fake.url + ME, headers={written: "VALUE-MARKER"}, body=b"x")
                        self.assert_clean(caught.exception, "VALUE-MARKER")
            self.assertEqual(len(r.fake.requests), count)
            self.assertEqual(session.fetch("GET", r.fake.url + ME, headers={"X-Host": "x"}).status, 200)

    def test_the_sessions_errors_do_not_carry_secrets(self) -> None:
        with rig() as r:
            session = r.session()
            tokens = r.sign_in()
            session.adopt(tokens)
            r.fake.drop_next("/reset/PATH-MARKER")
            r.fake.fail_next("/moved/PATH-MARKER", 307)
            for path in ("/reset/PATH-MARKER?t=QUERY-MARKER", "/moved/PATH-MARKER?t=QUERY-MARKER"):
                with self.assertRaises(ChabiUnavailableError) as caught:
                    session.fetch("GET", r.fake.url + path)
                self.assertIn(r.fake.url, str(caught.exception))
                self.assert_clean(
                    caught.exception, tokens.access_token, tokens.refresh_token, "PATH-MARKER", "QUERY-MARKER"
                )
            count = len(r.fake.requests)
            with self.assertRaises(ValueError) as refused:
                session.fetch("GET", r.fake.url + ME, headers={"X-Key": "HEADER-MARKER\nx"})
            self.assert_clean(refused.exception, "HEADER-MARKER")
            session.adopt(replace(tokens, access_token="AT-MARKER\nX: y"))
            with self.assertRaises(ValueError) as refused:
                session.fetch("GET", r.fake.url + ME)
            self.assert_clean(refused.exception, "AT-MARKER")
            self.assertEqual(len(r.fake.requests), count)

    def test_a_session_resumes_from_the_store(self) -> None:
        with rig() as r:
            store = MemoryTokenStore()
            tokens = r.sign_in()
            assert tokens.refresh_token is not None
            store.save(tokens.refresh_token)
            session = r.session(store=store)
            self.assertTrue(session.has_session())
            self.assertEqual(r.refreshes(), 0)
            token = session.access_token()
            self.assertEqual(session.access_token(), token)
            self.assertEqual(r.refresh_tokens(), [tokens.refresh_token])
            self.assertNotIn(store.load(), (None, tokens.refresh_token))
            # A request made while nothing is held yet is sent as whom the store says.
            again = r.sign_in()
            assert again.refresh_token is not None
            resumed = MemoryTokenStore()
            resumed.save(again.refresh_token)
            self.assertEqual(r.session(store=resumed).fetch("GET", r.fake.url + ME).status, 200)

            for nothing in (None, "", 7):
                empty = r.session(store=mock.Mock(**{"load.return_value": nothing}))
                self.assertFalse(empty.has_session())
                self.signed_out(empty.access_token)
            self.assertEqual(r.refreshes(), 2)

    def test_with_a_lock_the_refresh_token_is_read_from_the_store(self) -> None:
        with rig() as r:
            shared = {"store": MemoryTokenStore(), "lock": threading.Lock()}
            a, b = r.session(**shared), r.session(**shared)
            a.adopt(r.sign_in())
            b.access_token()
            self.assertEqual(r.refreshes(), 1, "b had the refresh token only")
            r.expire()
            barrier = threading.Barrier(2)

            def run(session: Session) -> str:
                barrier.wait(WAIT)
                return session.access_token()

            calls = [Call(lambda: run(a)), Call(lambda: run(b))]
            self.assertEqual(len({call.result() for call in calls}), 2)
            self.assertEqual(len(set(r.refresh_tokens())), 3)
            self.assertEqual(r.refreshes(), 3)
            self.assertTrue(a.has_session() and b.has_session())

            # One signs out: the other does not fall back to the spent token it remembers.
            b.sign_out()
            r.expire()
            self.assertFalse(a.has_session())
            self.signed_out(a.access_token)
            self.assertEqual(r.refreshes(), 3)

            # A store that could not save leaves memory with the only copy, also when it kept the spent one.
            extra: tuple[tuple[str, ...], ...] = ((), ("clear",))
            for also in extra:
                with self.subTest(also=also):
                    store = Store()
                    session = r.session(store=store, lock=threading.Lock())
                    session.adopt(r.sign_in())
                    store.broken = {"save", *also}
                    for _ in range(2):  # twice: the store is two tokens behind
                        r.expire()
                        self.broken(session.access_token, "save")
                    store.broken.clear()
                    r.expire()
                    self.assertTrue(session.has_session())
                    session.access_token()

    def test_a_session_that_could_not_be_saved_does_not_turn_into_the_one_before(self) -> None:
        # How Ada's token came to be in the store: this session put it there, another process
        # has rotated it since, or this session is new and has never seen it.
        def own(r: Rig, options: dict[str, Any]) -> Session:
            session = r.session(**options)
            session.adopt(r.sign_in())
            return session

        def rotated(r: Rig, options: dict[str, Any]) -> Session:
            session = own(r, options)
            r.session(**options).access_token()
            return session

        def earlier(r: Rig, options: dict[str, Any]) -> Session:
            own(r, options)
            return r.session(**options)

        for start in (own, rotated, earlier):
            for broken in ({"save", "clear"}, {"save", "clear", "load"}):
                for end in ("access_token", "sign_out", "sign_out, still broken"):
                    with self.subTest(start=start.__name__, broken=broken, end=end), rig() as r:
                        self._not_the_one_before(r, start, broken, end)

    def _not_the_one_before(
        self, r: Rig, start: Callable[[Rig, dict[str, Any]], Session], broken: set[str], end: str
    ) -> None:
        store = Store()
        session = start(r, {"store": store, "lock": threading.Lock()})
        adas = store.kept()
        self.assertIsNotNone(adas)
        eve = r.sign_in(EVE)
        store.broken = set(broken)
        self.broken(lambda: session.adopt(eve), "save")
        self.assertEqual(store.kept(), adas, "the store still has Ada's")
        if end == "sign_out, still broken":
            with self.assertRaises(Broken):
                session.sign_out()
        store.broken.clear()

        if end == "access_token":
            self.assertTrue(session.has_session())
            for _ in range(2):
                r.expire()
                self.assertEqual(r.client.profile(session.access_token()).email, EVE)
            self.assertEqual(r.refresh_tokens()[-2], eve.refresh_token)
            self.assertNotEqual(store.kept(), adas, "saved, now that the store works")
            return
        if end == "sign_out":
            session.sign_out()
        self.assertEqual(r.revoked(), [eve.refresh_token])
        count = r.refreshes()
        self.assertFalse(session.has_session())
        self.signed_out(session.access_token)
        self.assertEqual(r.refreshes(), count, "Ada's token was not used")

    def test_sign_out_takes_every_step_when_the_lock_fails(self) -> None:
        with rig() as r:
            for name in ("enter", "leave"):
                for down in (False, True):
                    with self.subTest(name=name, down=down):
                        lock, store = AppLock(), Store()
                        session = r.session(store=store, lock=lock)
                        tokens = r.sign_in()
                        session.adopt(tokens)
                        count = len(r.revoked())
                        lock.broken = {name}
                        r.down = down
                        self.broken(session.sign_out, name)
                        r.down = False
                        self.assertIsNone(store.kept())
                        self.assertEqual(store.clears, 1)
                        self.assertEqual(r.revoked()[count:], [] if down else [tokens.refresh_token])
                        lock.broken.clear()
                        self.assertFalse(session.has_session())
                        self.signed_out(session.access_token)

            # Only sign-out goes on without the lock: what uses or takes a token does not.
            lock, store = AppLock(), Store()
            session = r.session(store=store, lock=lock)
            before, other = r.sign_in(), r.sign_in(EVE)
            session.adopt(before)
            lock.broken = {"enter"}
            count = r.refreshes()
            self.broken(lambda: session.adopt(other), "enter")
            self.broken(lambda: session.access_token(rejected=before.access_token), "enter")
            self.broken(session.has_session, "enter")
            self.assertEqual(r.refreshes(), count)
            lock.broken.clear()
            self.assertEqual(session.access_token(), before.access_token)
            self.assertEqual(store.kept(), before.refresh_token)

    def test_sign_out_tells_of_every_step_that_failed(self) -> None:
        def causes(error: BaseException) -> list[BaseException]:
            found = [error]
            while found[-1].__cause__ is not None:
                found.append(found[-1].__cause__)
            return found

        def sign_out_while_handling_another_error(session: Session) -> None:
            try:
                raise KeyError("something else")
            except KeyError:
                session.sign_out()

        cases: tuple[tuple[set[str], set[str], list[str]], ...] = (
            (set(), {"clear"}, ["clear"]),
            (set(), {"load", "clear"}, ["load", "clear"]),
            ({"enter"}, set(), ["enter"]),
            ({"leave"}, set(), ["leave"]),
            ({"enter"}, {"load", "clear"}, ["enter", "load", "clear"]),
        )
        with rig() as r:
            for lock_breaks, store_breaks, names in cases:
                for call in (Session.sign_out, sign_out_while_handling_another_error):
                    with self.subTest(names=names, call=call.__name__):
                        lock, store = AppLock(), Store()
                        session = r.session(store=store, lock=lock)
                        tokens = r.sign_in()
                        session.adopt(tokens)
                        lock.broken, store.broken = lock_breaks, store_breaks
                        r.down = True
                        with self.assertRaises(Broken) as caught:
                            call(session)
                        r.down = False
                        *before, logout, transport = causes(caught.exception)
                        self.assertEqual([str(error) for error in before], names)
                        assert isinstance(logout, ChabiUnavailableError)
                        self.assertIsInstance(transport, TransportFailure)
                        self.assertIn(LOGOUT, shown(caught.exception))
                        self.assert_clean(caught.exception, tokens.access_token, tokens.refresh_token)

            # What a store's error came out of is told too, and the caller's own error is left as it was.
            class Wrapping(Store):
                def load(self) -> str | None:
                    try:
                        raise OSError("load: disk")
                    except OSError:
                        raise Broken("load")

                def clear(self) -> None:
                    try:
                        raise OSError("clear: disk")
                    except OSError:
                        raise Broken("clear")

            for handling in (False, True):
                with self.subTest(handling=handling):
                    session = r.session(store=Wrapping(), lock=AppLock())
                    session.adopt(r.sign_in())
                    own = KeyError("something else")
                    r.down = True
                    with self.assertRaises(Broken) as caught:
                        if handling:
                            try:
                                raise own
                            except KeyError:
                                session.sign_out()
                        else:
                            session.sign_out()
                    r.down = False
                    *before, logout, transport = causes(caught.exception)
                    self.assertEqual([str(error) for error in before], ["load", "load: disk", "clear", "clear: disk"])
                    self.assertIsInstance(logout, ChabiUnavailableError)
                    self.assertIsInstance(transport, TransportFailure)
                    self.assertIsNone(own.__cause__)
                    self.assertIsNone(own.__context__)

            # A cause that an error came with is kept, and one error raised twice makes no ring.
            class Same(Store):
                error = Broken("the same")

                def load(self) -> str | None:
                    raise self.error from OSError("disk")

                def clear(self) -> None:
                    raise self.error

            session = r.session(store=Same(), lock=AppLock())
            session.adopt(r.sign_in())
            r.down = True
            with self.assertRaises(Broken) as caught:
                session.sign_out()
            r.down = False
            self.assertEqual(
                [type(error) for error in causes(caught.exception)],
                [Broken, OSError, ChabiUnavailableError, TransportFailure],
            )

    def test_the_lock_cannot_hide_how_a_call_ended(self) -> None:
        with rig() as r:
            lock = AppLock()
            lock.swallow = True
            session = r.session(lock=lock)
            self.signed_out(session.access_token)
            session.adopt(r.sign_in())
            r.expire()
            r.fake.fail_next(REFRESH, 503)
            with self.assertRaises(ChabiApiError):
                session.access_token()
            # A lock that undoes what was done when it is told of an error would undo a sign-out.
            self.assertEqual(set(lock.told), {None})

    def test_a_failed_action_does_not_hold_up_the_ones_after_it(self) -> None:
        with rig() as r:
            store, lock = Store(), AppLock()
            session = r.session(store=store, lock=lock)
            for broken, target in (
                ("load", store.broken),
                ("save", store.broken),
                ("clear", store.broken),
                ("enter", lock.broken),
                ("leave", lock.broken),
            ):
                with self.subTest(broken=broken):
                    tokens = r.sign_in()
                    target.add(broken)
                    calls: tuple[Callable[[], Any], ...] = (
                        lambda: session.adopt(tokens),
                        session.has_session,
                        lambda: session.access_token(rejected=tokens.access_token),
                        session.sign_out,
                    )
                    errors = [Call(call).error() for call in calls]
                    self.assertIn((broken,), [error.args for error in errors if isinstance(error, Broken)])
                    target.clear()
                    self.assertFalse(lock.held(), "the lock was given back")
                    fresh = r.sign_in()
                    Call(lambda: session.adopt(fresh)).result()
                    self.assertEqual(Call(session.access_token).result(), fresh.access_token)


if __name__ == "__main__":
    unittest.main()
