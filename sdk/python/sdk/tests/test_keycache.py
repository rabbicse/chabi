"""The key cache with threads, against the fake Chabi. Time is injected; nothing sleeps to move it."""

from __future__ import annotations

import json
import threading
import time
import traceback
import unittest
from typing import Any, Callable, Mapping
from unittest import mock

import jwt

from chabi import KeysUnavailableError
from chabi._wire import MAX_BODY_BYTES, Response
from chabi.jwks import FETCH_GRACE, KeyCache

from tests.fake_chabi import FakeChabi

JWKS_PATH = "/.well-known/jwks.json"


class Clock:
    """The time the cache sees. A test moves it by hand."""

    def __init__(self) -> None:
        self.t = 1_000_000.0

    def __call__(self) -> float:
        return self.t


def make(fake: FakeChabi, clock: Clock, *, path: str = JWKS_PATH, **options: Any) -> KeyCache:
    settings: dict[str, Any] = {
        "cache_ttl": 300.0,
        "timeout": 5.0,
        "stale_wait": 1.0,
        "allow_insecure_http": False,
        "now": clock,
    }
    settings.update(options)
    return KeyCache(fake.url + path, **settings)


def wait_until(condition: Callable[[], bool], limit: float = 5.0) -> bool:
    """Wait for the fake to see something. Real time: it is another thread, not the clock."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.005)
    return condition()


class Skew:
    """The cache's clock for its real waits, which a test moves ahead without waiting."""

    def __init__(self) -> None:
        self.by = 0.0

    def __call__(self) -> float:
        return time.monotonic() + self.by


def fetch_threads() -> list[threading.Thread]:
    """The threads that are fetching a key set now."""
    return [thread for thread in threading.enumerate() if thread.name == "chabi-jwks"]


def ended(threads: list[threading.Thread], limit: float = 10.0) -> bool:
    for thread in threads:
        thread.join(limit)
    return not any(thread.is_alive() for thread in threads)


def idle(cache: KeyCache) -> bool:
    """Wait until the cache has no fetch running and has recorded how the last one ended."""

    def done() -> bool:
        with cache._lock:  # the end of a fetch is recorded under it
            return cache._current is None

    return wait_until(done)


def key_set_requests(fake: FakeChabi) -> int:
    """Every request for the key set, also those answered by ``fail_next``."""
    return sum(1 for request in list(fake.requests) if request["path"] == JWKS_PATH)


class KeyCacheTest(unittest.TestCase):
    def assert_key(self, key: Mapping[str, Any] | None, kid: str, alg: str = "RS256") -> None:
        assert key is not None
        self.assertEqual((key["kid"], key["alg"], key["kty"]), (kid, alg, "RSA"))

    def assert_unavailable(self, cache: KeyCache, kid: str = "key-1") -> None:
        with self.assertRaises(KeysUnavailableError) as caught:
            cache.key(kid, "RS256")
        error = caught.exception
        self.assertEqual((error.status, error.code), (503, "identity_unavailable"))
        # Nothing of the transport's or the parser's own error comes along.
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        self.assertNotIn("urllib", "".join(traceback.format_exception(error)))

    def test_keys_are_fetched_once_and_cached(self) -> None:
        with FakeChabi() as fake:
            cache = make(fake, Clock())
            for _ in range(50):
                self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assert_key(cache.key("key-1-rs512", "RS512"), "key-1-rs512", "RS512")
            self.assertEqual(fake.jwks.fetches, 1)
            request = fake.requests[0]
            self.assertEqual((request["method"], request["path"]), ("GET", JWKS_PATH))
            self.assertNotIn("authorization", request["headers"])

    def test_a_key_change_is_picked_up(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            new = fake.jwks.rotate()
            clock.t += 31
            self.assert_key(cache.key(new, "RS256"), new)
            self.assertEqual(fake.jwks.fetches, 2)
            # The old key is still published, and still found.
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assertEqual(fake.jwks.fetches, 2)

    def test_made_up_key_ids_cannot_hammer_the_jwks_endpoint(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            start = clock.t
            cache = make(fake, clock)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assertEqual(fake.jwks.fetches, 1)
            for i in range(100):
                clock.t = start + i * 0.299
                self.assertIsNone(cache.key(f"made-up-{i}", "RS256"))
            # The fetch at the start was the one for this half minute.
            self.assertEqual(fake.jwks.fetches, 1)
            clock.t = start + 30
            self.assertIsNone(cache.key("made-up", "RS256"))
            self.assertEqual(fake.jwks.fetches, 2)
            for i in range(100):
                clock.t = start + 30 + i * 0.299
                self.assertIsNone(cache.key(f"again-{i}", "RS256"))
            self.assertEqual(fake.jwks.fetches, 2)
            # A fetch that fails counts the same as one that works.
            fake.jwks.fail(True)
            clock.t = start + 60
            self.assert_unavailable(cache, "made-up")
            self.assertEqual(fake.jwks.fetches, 3)
            for i in range(100):
                clock.t = start + 60 + i * 0.299
                self.assert_unavailable(cache, f"third-{i}")
            self.assertEqual(fake.jwks.fetches, 3)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")

    def test_concurrent_verifications_share_one_jwks_fetch(self) -> None:
        with FakeChabi() as fake:
            cache = make(fake, Clock())
            fake.jwks.stall(True)
            found: list[Any] = []

            def ask() -> None:
                try:
                    found.append(cache.key("key-1", "RS256"))
                except BaseException as error:  # noqa: BLE001
                    found.append(error)

            threads = [threading.Thread(target=ask, daemon=True) for _ in range(20)]
            for thread in threads:
                thread.start()
            self.assertTrue(wait_until(lambda: fake.jwks.fetches >= 1))
            # Time for a second fetch to arrive, if any caller had started one.
            time.sleep(0.2)
            self.assertEqual(found, [])
            fake.jwks.stall(False)
            for thread in threads:
                thread.join(10)
            self.assertEqual(len(found), 20)
            for key in found:
                self.assert_key(key, "key-1")
            self.assertEqual(fake.jwks.fetches, 1)

    def test_an_outage_does_not_turn_valid_tokens_into_invalid_ones(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock, stale_wait=0.02)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            fake.jwks.fail(True)
            for step in (301, 1, 1, 31, 1, 3600):
                clock.t += step
                began = time.monotonic()
                self.assert_key(cache.key("key-1", "RS256"), "key-1")
                self.assertLess(time.monotonic() - began, 0.02 + 0.5)
                # The fetch may outlast the short wait. Let it end before the clock
                # moves, or the next step would find it running and start none.
                self.assertTrue(idle(cache))
            # It did try, and not on every call: 301, 301 + 33 and the hour later.
            self.assertEqual(fake.jwks.fetches, 4)

            # With no key at all there is nothing to fall back on: 503, never 401.
            empty = make(fake, clock, stale_wait=0.02)
            self.assert_unavailable(empty)
            self.assertEqual(fake.jwks.fetches, 5)
            # And the next call tries again at once: there is no floor without keys.
            self.assert_unavailable(empty)
            self.assertEqual(fake.jwks.fetches, 6)
            fake.jwks.fail(False)
            self.assert_key(empty.key("key-1", "RS256"), "key-1")
            self.assertEqual(fake.jwks.fetches, 7)

        # Nobody answering at all is the same outage.
        gone = KeyCache(
            fake.url + JWKS_PATH,
            cache_ttl=300.0,
            timeout=2.0,
            stale_wait=0.02,
            allow_insecure_http=False,
            now=clock,
        )
        self.assert_unavailable(gone)
        clock.t += 301
        self.assert_key(empty.key("key-1", "RS256"), "key-1")

    def test_a_key_that_could_not_be_asked_for_is_an_outage_and_not_an_unknown_key(self) -> None:
        # The key may have been published since the last fetch that worked: nobody can say
        # that the token is bad.
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assertIsNone(cache.key("made-up", "RS256"))
            new = fake.jwks.rotate()
            fake.jwks.fail(True)
            clock.t += 30
            self.assert_unavailable(cache, new)
            self.assertEqual(fake.jwks.fetches, 2)
            # Neither the new key nor made-up ones cause a fetch each, and the known one works.
            for number in range(50):
                self.assert_unavailable(cache, f"made-up-{number}")
            self.assert_unavailable(cache, new)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assertEqual(fake.jwks.fetches, 2)
            # Once a fetch works again, what it does not have is unknown.
            fake.jwks.fail(False)
            clock.t += 30
            self.assert_key(cache.key(new, "RS256"), new)
            self.assertIsNone(cache.key("made-up", "RS256"))
            self.assertEqual(fake.jwks.fetches, 3)

    def test_a_stale_key_waits_only_briefly_for_a_slow_fetch(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock, stale_wait=0.05)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            fake.jwks.stall(True)
            clock.t += 301
            for _ in range(3):
                began = time.monotonic()
                self.assert_key(cache.key("key-1", "RS256"), "key-1")
                self.assertLess(time.monotonic() - began, 0.05 + 0.3)
            # Another key ID that is known and stale is in no other position.
            began = time.monotonic()
            self.assert_key(cache.key("key-1-rs512", "RS512"), "key-1-rs512", "RS512")
            self.assertLess(time.monotonic() - began, 0.05 + 0.3)
            self.assertEqual(fake.jwks.fetches, 2)
            # When the fetch does end, its keys are the cache's.
            new = fake.jwks.rotate()
            fake.jwks.stall(False)
            self.assertTrue(wait_until(lambda: _known(cache, new)))
            self.assertEqual(fake.jwks.fetches, 2)

    def test_the_stale_wait_is_counted_from_the_start_of_the_fetch(self) -> None:
        # As src/guard: while one fetch hangs, only the callers of its first moments
        # wait. One that comes later gets the old key at once, not after a wait of its own.
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock, stale_wait=0.5)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            fake.jwks.stall(True)
            clock.t += 301
            began = time.monotonic()
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            first = time.monotonic() - began
            self.assertGreaterEqual(first, 0.4)
            self.assertLess(first, 0.5 + 0.3)
            for _ in range(5):
                began = time.monotonic()
                self.assert_key(cache.key("key-1", "RS256"), "key-1")
                self.assertLess(time.monotonic() - began, 0.2)
            self.assertEqual(fake.jwks.fetches, 2)

    def test_a_fetch_that_never_returns_ends_at_the_time_limit(self) -> None:
        release = threading.Event()
        calls: list[float] = []
        with FakeChabi() as fake:
            late = json.dumps(fake.jwks.document()).encode()

            def hung(url: str, request: Any, timeout: float) -> Response:
                calls.append(timeout)
                release.wait(30)
                return Response(200, {}, late)

            clock = Clock()
            skew = Skew()
            try:
                with mock.patch("chabi.jwks._monotonic", skew):
                    # No keys: the caller is answered at the limit, and the next one fetches
                    # again. Every fetch of this cache hangs, so its short time limit is
                    # never the limit of a real fetch.
                    empty = make(fake, clock, timeout=0.2)
                    with mock.patch("chabi.jwks.send", hung):
                        began = time.monotonic()
                        self.assert_unavailable(empty)
                        waited = time.monotonic() - began
                        self.assertGreaterEqual(waited, 0.2 + FETCH_GRACE - 0.05)
                        self.assertLess(waited, 0.2 + FETCH_GRACE + 3.0)
                        self.assertTrue(wait_until(lambda: calls == [0.2]))
                        self.assert_unavailable(empty)
                        self.assertTrue(wait_until(lambda: calls == [0.2, 0.2]))

                    # With keys: the old key keeps working, the hung fetch counts as a
                    # failed one, and the next fetch starts when the floor allows it.
                    cache = make(fake, clock, stale_wait=0.05)
                    self.assert_key(cache.key("key-1", "RS256"), "key-1")
                    new = fake.jwks.rotate(keep_old=False)
                    clock.t += 301
                    del calls[:]
                    with mock.patch("chabi.jwks.send", hung):
                        self.assert_key(cache.key("key-1", "RS256"), "key-1")
                        self.assertTrue(wait_until(lambda: len(calls) == 1))
                        hanging = fetch_threads()
                        self.assertGreaterEqual(len(hanging), 3)
                        # Just short of the limit it is still the fetch that is running.
                        clock.t += 5.0 + FETCH_GRACE - 3.0
                        skew.by += 5.0 + FETCH_GRACE - 3.0
                        self.assert_key(cache.key("key-1", "RS256"), "key-1")
                        self.assertIsNotNone(cache._current)
                        # Past the limit, the fetch is over: this call marks it failed.
                        clock.t += 3.0
                        skew.by += 3.0
                        self.assert_key(cache.key("key-1", "RS256"), "key-1")
                        self.assertIsNone(cache._current)
                        self.assert_unavailable(cache, new)
                        self.assertEqual(len(calls), 1)
                    # The floor is counted from the limit.
                    clock.t += 29.9
                    self.assert_unavailable(cache, new)
                    clock.t += 0.1
                    self.assert_key(cache.key(new, "RS256"), new)
                    self.assertIsNone(cache.key("key-1", "RS256"))
                    # The hung fetch answers at last, with the old keys, while another fetch
                    # runs: nobody is listening, and it does not end the fetch that runs.
                    fake.jwks.stall(True)
                    clock.t += 301
                    before = fake.jwks.fetches
                    self.assert_key(cache.key(new, "RS256"), new)
                    self.assertTrue(wait_until(lambda: fake.jwks.fetches == before + 1))
                    running = cache._current
                    self.assertIsNotNone(running)
                    release.set()
                    self.assertTrue(ended(hanging))
                    self.assertIs(cache._current, running)
                    fake.jwks.stall(False)
                    self.assertTrue(idle(cache))
                    self.assert_key(cache.key(new, "RS256"), new)
                    self.assertIsNone(cache.key("key-1", "RS256"))
            finally:
                release.set()

    def test_a_fetch_given_up_on_failed_at_its_time_limit_not_when_that_was_noticed(self) -> None:
        # As src/guard, where a hung fetch ends at its time limit whether or not anybody
        # asks: after an idle hour the floor is long over, and a new key is fetched at once.
        release = threading.Event()
        calls: list[float] = []

        def hung(url: str, request: Any, timeout: float) -> Response:
            calls.append(timeout)
            release.wait(30)
            return Response(503, {}, b"")

        with FakeChabi() as fake:
            clock = Clock()
            skew = Skew()
            try:
                with mock.patch("chabi.jwks._monotonic", skew):
                    cache = make(fake, clock, stale_wait=0.02)
                    self.assert_key(cache.key("key-1", "RS256"), "key-1")
                    clock.t += 301
                    with mock.patch("chabi.jwks.send", hung):
                        self.assert_key(cache.key("key-1", "RS256"), "key-1")
                        self.assertTrue(wait_until(lambda: len(calls) == 1))
                    # Nobody asks for an hour, and the fetch never answers.
                    clock.t += 3600
                    skew.by += 3600
                    new = fake.jwks.rotate()
                    self.assert_key(cache.key(new, "RS256"), new)
                    self.assertEqual(fake.jwks.fetches, 2)
            finally:
                release.set()

    def test_an_answer_after_the_time_limit_is_a_failed_fetch(self) -> None:
        # What a slow fetch does to the cache must not depend on whether somebody
        # happened to ask while it ran: past its limit it has failed, whatever it brings.
        release = threading.Event()
        calls: list[float] = []
        with FakeChabi() as fake:
            clock = Clock()
            skew = Skew()
            late: list[bytes] = []

            def slow(url: str, request: Any, timeout: float) -> Response:
                calls.append(timeout)
                release.wait(30)
                return Response(200, {}, late[0])

            try:
                with mock.patch("chabi.jwks._monotonic", skew):
                    cache = make(fake, clock, stale_wait=0.02)
                    self.assert_key(cache.key("key-1", "RS256"), "key-1")
                    new = fake.jwks.rotate(keep_old=False)
                    late.append(json.dumps(fake.jwks.document()).encode())
                    clock.t += 301
                    with mock.patch("chabi.jwks.send", slow):
                        self.assert_key(cache.key("key-1", "RS256"), "key-1")
                        self.assertTrue(wait_until(lambda: len(calls) == 1))
                        running = fetch_threads()
                        self.assertGreaterEqual(len(running), 1)
                        # The limit passes with nobody asking, and then the answer comes.
                        clock.t += 5.0 + FETCH_GRACE
                        skew.by += 5.0 + FETCH_GRACE
                        release.set()
                        self.assertTrue(ended(running))
                    self.assertIsNone(cache._current)
                    self.assert_key(cache.key("key-1", "RS256"), "key-1")
                    self.assert_unavailable(cache, new)
                    self.assertEqual(fake.jwks.fetches, 1)
                    # It failed at its limit: the floor runs from there.
                    clock.t += 29.9
                    self.assert_unavailable(cache, new)
                    clock.t += 0.1
                    self.assert_key(cache.key(new, "RS256"), new)
                    self.assertEqual(fake.jwks.fetches, 2)

                    # An answer inside the limit is taken as before.
                    release.clear()
                    del calls[:]
                    newer = fake.jwks.rotate(keep_old=False)
                    late[0] = json.dumps(fake.jwks.document()).encode()
                    clock.t += 301
                    with mock.patch("chabi.jwks.send", slow):
                        self.assert_key(cache.key(new, "RS256"), new)
                        self.assertTrue(wait_until(lambda: len(calls) == 1))
                        running = fetch_threads()
                        skew.by += 5.0 + FETCH_GRACE - 3.0
                        release.set()
                        self.assertTrue(ended(running))
                    self.assert_key(cache.key(newer, "RS256"), newer)
                    self.assertIsNone(cache.key(new, "RS256"))
            finally:
                release.set()

    def test_keys_are_not_fetched_over_plain_http(self) -> None:
        def build(url: str, allow: bool = False) -> KeyCache:
            return KeyCache(
                url, cache_ttl=300.0, timeout=1.0, stale_wait=1.0, allow_insecure_http=allow, now=Clock()
            )

        for url in (
            "http://id.example.com/.well-known/jwks.json",
            "http://10.0.0.5:8080/.well-known/jwks.json",
            "http://localhost.example.com/.well-known/jwks.json",
            "ftp://id.example.com/.well-known/jwks.json",
            "file:///etc/hosts",
            "//id.example.com/.well-known/jwks.json",
            "",
        ):
            with self.assertRaises(ValueError, msg=url) as caught:
                build(url)
            self.assertIn("jwks_url", str(caught.exception))
            self.assertNotIn("example.com", str(caught.exception))
        for url in (
            "https://id.example.com/.well-known/jwks.json",
            "http://127.0.0.1:8080/.well-known/jwks.json",
            "http://localhost:8080/.well-known/jwks.json",
            "http://[::1]:8080/.well-known/jwks.json",
            "http://chabi.localhost/.well-known/jwks.json",
        ):
            build(url)
        build("http://id.example.com/.well-known/jwks.json", allow=True)

    def test_a_jwks_answer_that_is_too_large_or_not_json_is_a_failed_fetch(self) -> None:
        with FakeChabi() as fake:
            good = json.dumps(fake.jwks.document()).encode()
            for bad in (
                b"not json",
                b"",
                b"\xff\xfe",
                b"[" * 100_000,
                b"[]",
                b"null",
                b'"keys"',
                b"7",
                b'{"keys": "key-1"}',
                b'{"keys": [7]}',
                b'{"keys": [{"kty": "RSA", "kid": 7}]}',
                # What Go's decoder refuses and Python's reads when asked nicely: a byte
                # order mark, UTF-16 and UTF-32, and numbers that are not JSON.
                b"\xef\xbb\xbf" + good,
                good.decode().encode("utf-16"),
                good.decode().encode("utf-16-le"),
                good.decode().encode("utf-32"),
                good[:-1] + b', "x": NaN}',
                good[:-1] + b', "x": Infinity}',
                good[:-1] + b', "x": -Infinity}',
                # A real key set, one byte over the limit: only its size is wrong.
                good + b" " * (MAX_BODY_BYTES + 1 - len(good)),
            ):
                fake.garbage = bad
                self.assert_unavailable(make(fake, Clock(), path="/garbage"))
            # The same key set at exactly the limit is read.
            fake.garbage = good + b" " * (MAX_BODY_BYTES - len(good))
            self.assert_key(make(fake, Clock(), path="/garbage").key("key-1", "RS256"), "key-1")
            # An answer that is not 200 is not a key set, whatever its body.
            self.assert_unavailable(make(fake, Clock(), path="/redirect?status=302"))
            fake.fail_next(JWKS_PATH, 404)
            self.assert_unavailable(make(fake, Clock()))

    def test_only_a_failed_fetch_keeps_the_old_keys(self) -> None:
        # As src/guard: an answer that is not a JSON object is a failed fetch; a JSON
        # object is a key set, also when it holds no usable key.
        with FakeChabi() as fake:
            clock = Clock()
            good = json.dumps(fake.jwks.document()).encode()
            fake.garbage = good
            cache = make(fake, clock, path="/garbage")
            token = fake.sign_access_token()
            head = jwt.get_unverified_header(token)

            def verify() -> None:
                key = cache.key(head["kid"], head["alg"])
                assert key is not None
                public = jwt.algorithms.RSAAlgorithm.from_jwk(dict(key))
                claims = jwt.decode(
                    token, public, algorithms=["RS256"], audience=fake.client_id, issuer=fake.issuer
                )
                self.assertEqual(claims["sub"], "usr_1")

            verify()
            self.assertEqual(len(fake.requests), 1)
            # Stale, and the answers are 200 with no JSON object in them: the keys stay.
            wrong_type = good.replace(b'"use": "sig"', b'"use": 7', 1)
            self.assertNotEqual(wrong_type, good)
            for number, bad in enumerate(
                (b"[]", b"not json", good + b" " * MAX_BODY_BYTES, b'{"keys": "key-1"}', wrong_type),
                start=2,
            ):
                clock.t += 301
                fake.garbage = bad
                verify()
                self.assertEqual(len(fake.requests), number)
                # The floor applies as after any failed fetch.
                clock.t += 29
                verify()
                self.assert_unavailable(cache, "made-up")
                self.assertEqual(len(fake.requests), number)
            # A key set without a usable key replaces the keys: the token's key is gone,
            # which is an unknown key and not an outage.
            for number, empty in enumerate(
                (b"{}", b'{"keys": []}', b'{"keys": [{"kty": "EC", "kid": "key-1"}]}', b'{"keys": null}'),
                start=7,
            ):
                clock.t += 30
                fake.garbage = empty
                self.assertIsNone(cache.key("key-1", "RS256"))
                self.assertEqual(len(fake.requests), number)
                clock.t += 29
                self.assertIsNone(cache.key("key-1", "RS256"))
                self.assertEqual(len(fake.requests), number)
            # A cache whose first answer is such a key set has fetched: no outage either.
            self.assertIsNone(make(fake, Clock(), path="/garbage").key("key-1", "RS256"))
            fake.garbage = good
            clock.t += 30
            verify()

    def test_the_lock_is_not_held_during_a_fetch(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            clock.t += 31
            fake.jwks.stall(True)
            waiter = threading.Thread(target=lambda: cache.key("made-up", "RS256"), daemon=True)
            waiter.start()
            self.assertTrue(wait_until(lambda: fake.jwks.fetches == 2))
            found: list[Any] = []
            asker = threading.Thread(target=lambda: found.append(cache.key("key-1", "RS256")), daemon=True)
            asker.start()
            asker.join(0.2)
            answered = not asker.is_alive()
            fake.jwks.stall(False)
            asker.join(10)
            waiter.join(10)
            self.assertTrue(answered, "a fresh key waited for the fetch")
            self.assert_key(found[0], "key-1")
            self.assertEqual(fake.jwks.fetches, 2)

    def test_a_waiter_never_leaves_a_fetch_marked_that_nobody_runs(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock, timeout=2.0)
            fake.jwks.fail(True)
            errors: list[Any] = []

            def ask() -> None:
                try:
                    errors.append(cache.key("key-1", "RS256"))
                except BaseException as error:  # noqa: BLE001
                    errors.append(error)

            threads = [threading.Thread(target=ask, daemon=True) for _ in range(20)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
            self.assertEqual([type(error) for error in errors], [KeysUnavailableError] * 20)
            # Were a fetch still marked, this call would wait for it and find nothing.
            fake.jwks.fail(False)
            began = time.monotonic()
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assertLess(time.monotonic() - began, 1.0)

            # The same with keys: an unknown key ID after a failed fetch marks nothing.
            fake.jwks.fail(True)
            clock.t += 30
            self.assert_unavailable(cache, "made-up")
            fake.jwks.fail(False)
            new = fake.jwks.rotate()
            clock.t += 30
            began = time.monotonic()
            self.assert_key(cache.key(new, "RS256"), new)
            self.assertLess(time.monotonic() - began, 1.0)

            # Nor when the clock passes the floor while a caller waits: after the wait
            # the cache is read, not asked again, so no fetch is marked without a runner.
            class Leaping(Clock):
                def __call__(self) -> float:
                    self.t += 31
                    return self.t

            leaping = make(fake, Leaping())
            self.assert_key(leaping.key("key-1", "RS256"), "key-1")
            for _ in range(3):
                self.assertIsNone(leaping.key("made-up", "RS256"))
                new = fake.jwks.rotate()
                self.assert_key(leaping.key(new, "RS256"), new)

    def test_a_fetch_that_cannot_start_is_a_failed_fetch(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            cache = make(fake, clock)
            with mock.patch("chabi.jwks.threading.Thread", side_effect=RuntimeError("can't start new thread")):
                self.assert_unavailable(cache)
            self.assertEqual(fake.jwks.fetches, 0)
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            clock.t += 301
            with mock.patch("chabi.jwks.threading.Thread", side_effect=RuntimeError("can't start new thread")):
                self.assert_key(cache.key("key-1", "RS256"), "key-1")
            # That was a failed fetch: the floor applies, then fetching works again.
            clock.t += 30
            self.assert_key(cache.key("key-1", "RS256"), "key-1")
            self.assertEqual(fake.jwks.fetches, 2)


def _known(cache: KeyCache, kid: str) -> bool:
    return cache.key(kid, "RS256") is not None


if __name__ == "__main__":
    unittest.main()
