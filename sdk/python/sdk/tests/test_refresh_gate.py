"""The refresh gate: many sessions on a server, and one refresh per token.

No test sleeps. A refresh is held until the test lets it go, and ``Door`` tells how many
calls have looked for a running one.
"""

from __future__ import annotations

import contextlib
import gc
import inspect
import threading
import time
import types
import unittest
import weakref
from dataclasses import replace
from typing import Any, Callable

from chabi import ChabiApiError, ChabiUnavailableError, Forwarded, Tokens
from chabi.client import ConfidentialClient, PublicClient
from chabi.session import RefreshGate
from tests.fake_chabi import FakeChabi
from tests.test_client import EMAIL, PASSWORD, REFRESH, last, sent, shown
from tests.test_confidential import OWN_AGENT, server_side
from tests.test_session import UNUSABLE_ANSWERS, REFUSALS, WAIT, Call

THREADS = 20


class Door:
    """Stands in for the gate's lock, and tells how often it was left."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._changed = threading.Condition()
        self._left = 0

    def __enter__(self) -> None:
        self._lock.acquire()

    def __exit__(self, *exc: object) -> None:
        self._lock.release()
        with self._changed:
            self._left += 1
            self._changed.notify_all()

    def wait_for(self, count: int) -> None:
        with self._changed:
            if not self._changed.wait_for(lambda: self._left >= count, WAIT):
                raise AssertionError("the calls did not come")


def watch(gate: RefreshGate) -> Door:
    door = Door()
    gate._lock = door  # type: ignore[assignment]
    return door


class Clock:
    def __init__(self) -> None:
        self.seconds = 1_000_000.0

    def __call__(self) -> float:
        return self.seconds


def tokens_of(name: str, session_id: str | None = None) -> Tokens:
    return Tokens(
        access_token=f"at-{name}",
        token_type="Bearer",
        expires_in=900,
        expires_at=0.0,
        refresh_token=f"rt-{name}",
        refresh_expires_in=None,
        session_id=session_id,
        scope=None,
        id_token=None,
        device=None,
        user=None,
        raw={},
    )


class ByHand:
    """A refresh function whose every call waits until the test settles it."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._outcomes: dict[int, Tokens | BaseException] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, refresh_token: str, **options: Any) -> Tokens:
        with self._changed:
            number = len(self.calls)
            self.calls.append((refresh_token, options))
            self._changed.notify_all()
            if not self._changed.wait_for(lambda: number in self._outcomes, WAIT):
                raise AssertionError("the test did not settle the refresh")
            outcome = self._outcomes[number]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def wait_for(self, count: int) -> None:
        with self._changed:
            if not self._changed.wait_for(lambda: len(self.calls) >= count, WAIT):
                raise AssertionError("the refresh was not called")

    def settle(self, number: int, outcome: Tokens | BaseException) -> None:
        with self._changed:
            self._outcomes[number] = outcome
            self._changed.notify_all()


def reachable(root: object) -> list[Any]:
    """Every object that is held through ``root``, not looking into code."""
    code = (type, types.ModuleType, types.FunctionType, types.BuiltinFunctionType, types.MethodType)
    seen: dict[int, Any] = {}
    left: list[Any] = [root]
    while left:
        one = left.pop()
        if id(one) in seen or isinstance(one, code):
            continue
        seen[id(one)] = one
        left.extend(gc.get_referents(one))
    return list(seen.values())


class RefreshGateTest(unittest.TestCase):
    def test_the_refresh_gate_shares_one_refresh_per_token(self) -> None:
        with server_side() as (fake, client):
            clock = Clock()
            gate = RefreshGate(client.refresh, now=clock)
            door = watch(gate)
            old = client.login(EMAIL, PASSWORD).refresh_token
            assert old is not None
            token: str = old
            start = threading.Barrier(THREADS)

            def refresh() -> Tokens | None:
                start.wait(WAIT)
                return gate.refresh(token)

            fake.hold(REFRESH)
            calls = [Call(refresh) for _ in range(THREADS)]
            door.wait_for(THREADS)  # every call has looked, and Chabi has not answered
            self.assertTrue(fake.wait_for(REFRESH))
            fake.release(REFRESH)
            results = [call.result() for call in calls]
            self.assertEqual(len(sent(fake, REFRESH)), 1)
            self.assertIsInstance(results[0], Tokens)
            self.assertTrue(all(result == results[0] for result in results))

            clock.seconds += 10
            self.assertEqual(gate.refresh(token), results[0])
            self.assertEqual(len(sent(fake, REFRESH)), 1)

            clock.seconds += 21
            self.assertIsNone(gate.refresh(token))
            self.assertEqual(len(sent(fake, REFRESH)), 2)
            self.assertEqual(fake.requests[-1]["answer"]["code"], "refresh_token_reused")

    def test_the_gate_works_with_a_public_client(self) -> None:
        with FakeChabi() as fake:
            fake.add_user(EMAIL, PASSWORD)
            client = PublicClient(fake.url, fake.client_id)
            token = client.login(EMAIL, PASSWORD).refresh_token
            assert token is not None
            self.assertIsInstance(RefreshGate(client.refresh).refresh(token), Tokens)

    def test_a_refused_token_is_none_and_a_failed_refresh_is_raised_and_not_remembered(self) -> None:
        with server_side() as (fake, client):
            gate = RefreshGate(client.refresh)
            self.assertIsNone(gate.refresh("rt_unknown"))
            self.assertIsNone(gate.refresh("rt_unknown"))
            self.assertEqual(len(sent(fake, REFRESH)), 1)  # a refusal is remembered

            for status, code in ((503, "internal_error"), (429, "rate_limited"), (400, "invalid_request")):
                with self.subTest(status=status):
                    token = client.login(EMAIL, PASSWORD).refresh_token
                    assert token is not None
                    count = len(sent(fake, REFRESH))
                    fake.fail_next(REFRESH, status)
                    with self.assertRaises(ChabiApiError) as caught:
                        gate.refresh(token)
                    self.assertEqual((caught.exception.status, caught.exception.code), (status, code))
                    self.assertIsInstance(gate.refresh(token), Tokens)
                    self.assertEqual(len(sent(fake, REFRESH)), count + 2)

            # An answer that was lost: the gate asks again when it is called again, and not by itself.
            token = client.login(EMAIL, PASSWORD).refresh_token
            assert token is not None
            count = len(sent(fake, REFRESH))
            fake.drop_next(REFRESH)
            with self.assertRaises(ChabiUnavailableError):
                gate.refresh(token)
            self.assertEqual(len(sent(fake, REFRESH)), count + 1)
            self.assertIsNone(gate.refresh(token))
            self.assertEqual(len(sent(fake, REFRESH)), count + 2)

    def test_a_wrong_client_secret_signs_nobody_out(self) -> None:
        with server_side() as (fake, client):
            token = client.login(EMAIL, PASSWORD).refresh_token
            assert token is not None
            wrong = ConfidentialClient(fake.url, fake.client_id, "another-secret")
            clients = [wrong, client]
            gate = RefreshGate(lambda refresh_token: clients.pop(0).refresh(refresh_token))
            with self.assertRaises(ChabiApiError) as caught:
                gate.refresh(token)
            self.assertEqual((caught.exception.status, caught.exception.code), (401, "invalid_client"))
            self.assertIsInstance(gate.refresh(token), Tokens)

    def test_a_disabled_account_is_a_refusal_and_its_token_is_not_sent_again(self) -> None:
        # Chabi spends the token before it looks at the account.
        with server_side() as (fake, client):
            token = client.login(EMAIL, PASSWORD).refresh_token
            assert token is not None
            fake.disable_user(EMAIL)
            gate = RefreshGate(client.refresh)
            self.assertIsNone(gate.refresh(token))
            self.assertEqual(fake.requests[-1]["answer"]["code"], "account_disabled")
            self.assertIsNone(gate.refresh(token))
            self.assertEqual(len(sent(fake, REFRESH)), 1)

    def test_only_the_session_ending_codes_are_a_refusal(self) -> None:
        def gate_of(failure: Exception) -> tuple[RefreshGate, list[str]]:
            asked: list[str] = []

            def refresh(refresh_token: str) -> Tokens:
                asked.append(refresh_token)
                raise failure

            return RefreshGate(refresh), asked

        for code in REFUSALS:
            for status in (400, 401, 403):
                with self.subTest(code=code, status=status):
                    gate, asked = gate_of(ChabiApiError(status, code, ""))
                    self.assertEqual((gate.refresh("a"), gate.refresh("a")), (None, None))
                    self.assertEqual(len(asked), 1)

        class Foreign(Exception):
            status, code = 401, "invalid_grant"

        others: list[Exception] = [
            ChabiApiError(status, code, "")
            for status, code in (
                (400, "invalid_request"),
                (401, "invalid_client"),
                (401, "unauthenticated"),
                (403, "forbidden"),
                (404, "not_found"),
                (423, "account_locked"),
                (429, "rate_limited"),
                (500, "internal_error"),
            )
        ]
        for failure in [*others, ChabiUnavailableError("unavailable"), Foreign()]:
            with self.subTest(failure=repr(failure)):
                gate, asked = gate_of(failure)
                for _ in range(2):
                    with self.assertRaises(type(failure)) as caught:
                        gate.refresh("a")
                    self.assertIs(caught.exception, failure)
                self.assertEqual(len(asked), 2)
                self.assertEqual(len(gate._entries), 0)

    def test_tokens_without_a_next_refresh_token_are_none_for_the_gate(self) -> None:
        with server_side() as (fake, client):
            gate = RefreshGate(client.refresh)
            changes: tuple[Callable[[Any], Any], ...] = (
                lambda data: {name: value for name, value in data.items() if name != "refresh_token"},
                lambda data: {**data, "refresh_token": ""},
                lambda data: {**data, "refresh_token": None},
            )
            for count, change in enumerate(changes, start=1):
                token = client.login(EMAIL, PASSWORD).refresh_token
                assert token is not None
                fake.alter_next(REFRESH, change)
                self.assertIsNone(gate.refresh(token))
                self.assertIsNone(gate.refresh(token))
                self.assertEqual(len(sent(fake, REFRESH)), count, "the token is used up")

            # Also from a function of the application's own.
            signed_in = client.login(EMAIL, PASSWORD)
            for missing in (None, ""):
                own = RefreshGate(lambda _: replace(signed_in, refresh_token=missing))
                self.assertIsNone(own.refresh("rt_own"))

    def test_a_refresh_answer_without_an_access_token_is_none_for_the_gate(self) -> None:
        with server_side() as (fake, client):
            gate = RefreshGate(client.refresh)
            for count, (name, change) in enumerate(UNUSABLE_ANSWERS.items(), start=1):
                with self.subTest(name):
                    token = client.login(EMAIL, PASSWORD).refresh_token
                    assert token is not None
                    fake.alter_next(REFRESH, change)
                    self.assertIsNone(gate.refresh(token))
                    self.assertIsNone(gate.refresh(token))
                    self.assertEqual(len(sent(fake, REFRESH)), count, "the token is used up")

    def test_all_who_wait_for_a_failed_refresh_get_its_error(self) -> None:
        by_hand = ByHand()
        gate = RefreshGate(by_hand)
        door = watch(gate)
        calls = [Call(lambda: gate.refresh("a")) for _ in range(THREADS)]
        door.wait_for(THREADS)
        by_hand.wait_for(1)
        reason = OSError("no route")
        failure = ChabiUnavailableError("unavailable", "no answer")
        failure.__cause__ = reason
        by_hand.settle(0, failure)
        errors = [call.error() for call in calls]
        self.assertEqual(len(by_hand.calls), 1)
        for error in errors:
            assert isinstance(error, ChabiUnavailableError)
            self.assertEqual((error.code, error.message), ("unavailable", "no answer"))
            self.assertIs(error.__cause__, reason)
        # Threads do not share an error: raising one changes it.
        self.assertEqual(len({id(error) for error in errors}), THREADS)

        by_hand.settle(1, tokens_of("new"))
        self.assertEqual(gate.refresh("a"), tokens_of("new"))

    def test_an_interrupted_refresh_leaves_nobody_waiting(self) -> None:
        by_hand = ByHand()
        gate = RefreshGate(by_hand)
        door = watch(gate)
        first = Call(lambda: gate.refresh("a"))
        by_hand.wait_for(1)
        second = Call(lambda: gate.refresh("a"))
        door.wait_for(2)
        by_hand.settle(0, KeyboardInterrupt())
        self.assertIsInstance(first.error(), KeyboardInterrupt)
        self.assertIsInstance(second.error(), ChabiUnavailableError)
        by_hand.settle(1, tokens_of("new"))
        self.assertEqual(gate.refresh("a"), tokens_of("new"))

    def test_an_interrupt_around_the_refresh_leaves_nobody_waiting(self) -> None:
        # Ctrl-C can land between any two steps: right after the entry is there for others to
        # find, or after the answer came and before the others were told.
        class Interrupting(Door):
            def __init__(self, leaving: int = 0, entering: int = 0) -> None:
                super().__init__()
                self.entered = 0
                self.leaving, self.entering = leaving, entering

            def __enter__(self) -> None:
                self.entered += 1
                if self.entered == self.entering:
                    raise KeyboardInterrupt
                super().__enter__()

            def __exit__(self, *exc: object) -> None:
                super().__exit__(*exc)
                if self._left == self.leaving:
                    raise KeyboardInterrupt

        for name, door, asks in (
            ("before the refresh", Interrupting(leaving=1), 0),
            ("after the answer", Interrupting(entering=2), 1),
        ):
            with self.subTest(name=name):
                asked: list[str] = []

                def refresh(refresh_token: str) -> Tokens:
                    asked.append(refresh_token)
                    return tokens_of("new")

                gate = RefreshGate(refresh)
                gate._lock = door  # type: ignore[assignment]
                self.assertIsInstance(Call(lambda: gate.refresh("a")).error(), KeyboardInterrupt)
                self.assertEqual(len(asked), asks)
                self.assertEqual(len(gate._entries), 0)
                self.assertEqual(Call(lambda: gate.refresh("a")).result(), tokens_of("new"))

        # And those who were waiting already are told.
        by_hand = ByHand()
        gate = RefreshGate(by_hand)
        door = Interrupting(entering=3)
        gate._lock = door  # type: ignore[assignment]
        first = Call(lambda: gate.refresh("a"))
        by_hand.wait_for(1)
        second = Call(lambda: gate.refresh("a"))
        door.wait_for(2)
        by_hand.settle(0, tokens_of("new"))
        self.assertIsInstance(first.error(), KeyboardInterrupt)
        self.assertIsInstance(second.error(), ChabiUnavailableError)

    def test_the_raw_token_is_let_go_after_a_failed_refresh(self) -> None:
        # Not when the garbage collector next runs, which can be much later, or never.
        class Raw(str):
            """A token that can be looked for."""

        class Foreign(Exception):
            """An error of the application's own refresh function."""

        def foreign(refresh_token: str) -> Tokens:
            raise Foreign

        def nothing(refresh_token: str) -> Any:
            return None

        with server_side() as (fake, client):
            fake.fail_next(REFRESH, 503)
            fake.fail_next(REFRESH, 401, code="invalid_refresh_token")
            fake.fail_next(REFRESH, 429)
            nobody = ConfidentialClient("http://127.0.0.1:1", fake.client_id, "another-secret")
            gc.collect()
            gc.disable()
            try:
                for name, call in (
                    ("503", client.refresh),
                    ("refused", client.refresh),
                    ("429", client.refresh),
                    ("no answer", nobody.refresh),
                    ("an error of its own", foreign),
                    ("not tokens", nothing),
                ):
                    with self.subTest(name=name):
                        gate = RefreshGate(call)
                        token = Raw("rt_raw")
                        trace = weakref.ref(token)
                        with contextlib.suppress(ChabiApiError, ChabiUnavailableError, Foreign, TypeError):
                            gate.refresh(token)
                        del token
                        self.assertIsNone(trace(), "the token is still in memory")

                # The same for those who waited for the refresh.
                for make in (lambda: ChabiUnavailableError("unavailable"), Foreign):
                    with self.subTest(waiting=type(make()).__name__):
                        go = threading.Event()

                        def fail(refresh_token: str) -> Tokens:
                            go.wait(WAIT)
                            raise make()

                        gate = RefreshGate(fail)
                        door = watch(gate)
                        tokens = [Raw("rt_raw"), Raw("rt_raw")]
                        traces = [weakref.ref(token) for token in tokens]

                        def ask(token: str) -> None:
                            with contextlib.suppress(ChabiUnavailableError, Foreign):
                                gate.refresh(token)

                        calls = [threading.Thread(target=ask, args=(token,), daemon=True) for token in tokens]
                        for number, call_ in enumerate(calls, start=1):
                            call_.start()
                            door.wait_for(number)
                        go.set()
                        for call_ in calls:
                            call_.join(WAIT)
                        del tokens, calls, call_
                        self.assertEqual([trace() for trace in traces], [None, None])
            finally:
                gc.enable()

    def test_the_tokens_are_remembered_from_the_end_of_the_refresh(self) -> None:
        # Counted from the start, a slow refresh would be forgotten as soon as it ended, and
        # a request with the old token would use it a second time.
        by_hand = ByHand()
        clock = Clock()
        gate = RefreshGate(by_hand, now=clock)
        slow = Call(lambda: gate.refresh("slow"))
        by_hand.wait_for(1)
        clock.seconds += 100
        by_hand.settle(1, tokens_of("quick"))
        gate.refresh("quick")
        clock.seconds += 20
        by_hand.settle(0, tokens_of("slow"))
        self.assertEqual(slow.result(), tokens_of("slow"))
        clock.seconds += 10  # 30 after the quick one ended, 10 after the slow one
        self.assertEqual(gate.refresh("slow"), tokens_of("slow"))
        self.assertEqual(len(gate._entries), 1)
        clock.seconds += 19.9
        self.assertEqual(gate.refresh("slow"), tokens_of("slow"))
        self.assertEqual(len(by_hand.calls), 2)
        clock.seconds += 0.1
        gate.forget("")
        self.assertEqual(len(gate._entries), 0)

        # What ended first goes first, whatever was asked first.
        gate = RefreshGate(by_hand, now=clock)
        one, two = Call(lambda: gate.refresh("one")), None
        by_hand.wait_for(3)
        two = Call(lambda: gate.refresh("two"))
        by_hand.wait_for(4)
        by_hand.settle(3, tokens_of("two"))
        two.result()
        clock.seconds += 10
        by_hand.settle(2, tokens_of("one"))
        one.result()
        clock.seconds += 20
        gate.forget("")
        self.assertEqual(len(gate._entries), 1)
        self.assertEqual(gate.refresh("one"), tokens_of("one"))

        # A refusal is remembered for as long.
        asked: list[str] = []

        def refuse(refresh_token: str) -> Tokens:
            asked.append(refresh_token)
            clock.seconds += 100
            raise ChabiApiError(401, "invalid_grant", "")

        gate = RefreshGate(refuse, now=clock)
        self.assertEqual((gate.refresh("a"), gate.refresh("a")), (None, None))
        self.assertEqual(len(asked), 1)

    def test_the_gate_does_not_follow_the_wall_clock(self) -> None:
        # Set forward, it would drop everything at once; set back, it would keep the tokens.
        self.assertIs(inspect.signature(RefreshGate.__init__).parameters["now"].default, time.monotonic)

    def test_an_answer_that_is_not_tokens_is_an_error_and_no_refusal(self) -> None:
        answers: list[Any] = [None, {"access_token": "AT-MARKER"}, tokens_of("new")]
        gate = RefreshGate(lambda refresh_token: answers.pop(0))
        for _ in range(2):
            with self.assertRaises(TypeError) as caught:
                gate.refresh("RT-MARKER")
            self.assertNotIn("MARKER", str(caught.exception) + repr(caught.exception))
        self.assertEqual(gate.refresh("RT-MARKER"), tokens_of("new"))

    def test_two_tokens_refresh_in_parallel(self) -> None:
        by_hand = ByHand()
        gate = RefreshGate(by_hand)
        slow = Call(lambda: gate.refresh("slow"))
        by_hand.wait_for(1)
        by_hand.settle(1, tokens_of("quick"))
        quick = Call(lambda: gate.refresh("quick"))
        self.assertEqual(quick.result(), tokens_of("quick"))
        Call(lambda: gate.forget("another")).result()
        self.assertTrue(slow.is_alive())
        by_hand.settle(0, tokens_of("slow"))
        self.assertEqual(slow.result(), tokens_of("slow"))

    def test_forget_drops_a_sessions_entries(self) -> None:
        asked: list[str] = []

        def refresh(refresh_token: str) -> Tokens:
            asked.append(refresh_token)
            return tokens_of(refresh_token, {"b": "ses_1", "c": "ses_2"}.get(refresh_token))

        gate = RefreshGate(refresh)

        def refreshed() -> list[str]:
            asked.clear()
            gate.refresh("a", "ses_1")  # named by the caller
            gate.refresh("b")  # named by the answer
            gate.refresh("c", "ses_2")
            gate.refresh("d")  # named by nobody
            return list(asked)

        self.assertEqual(refreshed(), ["a", "b", "c", "d"])
        self.assertEqual(refreshed(), [])
        gate.forget("ses_1")
        self.assertEqual(refreshed(), ["a", "b"])
        for other in ("ses_3", ""):
            gate.forget(other)
            self.assertEqual(refreshed(), [])

    def test_a_refresh_is_not_remembered_when_its_session_was_forgotten_meanwhile(self) -> None:
        for named in ("ses_1", None):  # by the caller, or only by the answer that is still to come
            with self.subTest(named=named):
                by_hand = ByHand()
                gate = RefreshGate(by_hand)
                door = watch(gate)
                first = Call(lambda: gate.refresh("a", named))
                by_hand.wait_for(1)
                second = Call(lambda: gate.refresh("a", named))
                door.wait_for(2)
                gate.forget("ses_1")
                by_hand.settle(0, tokens_of("new", "ses_1"))
                # Those who wait get the tokens: only a logout at Chabi ends the session.
                self.assertEqual((first.result(), second.result()), (tokens_of("new", "ses_1"),) * 2)
                self.assertEqual(len(gate._entries), 0)

    def test_a_forgotten_refresh_does_not_drop_the_one_after_it(self) -> None:
        for outcome in (ChabiUnavailableError("unavailable"), tokens_of("first", "ses_2")):
            with self.subTest(outcome=type(outcome).__name__):
                by_hand = ByHand()
                gate = RefreshGate(by_hand)
                first = Call(lambda: gate.refresh("a", "ses_1"))
                by_hand.wait_for(1)
                gate.forget("ses_2")
                gate.forget("ses_1")
                by_hand.settle(1, tokens_of("second"))
                self.assertEqual(gate.refresh("a"), tokens_of("second"))
                by_hand.settle(0, outcome)
                first.error()
                self.assertEqual(gate.refresh("a"), tokens_of("second"))
                self.assertEqual(len(by_hand.calls), 2)

    def test_a_refresh_that_runs_longer_than_it_is_remembered_is_still_shared(self) -> None:
        by_hand = ByHand()
        clock = Clock()
        gate = RefreshGate(by_hand, now=clock)
        door = watch(gate)
        first = Call(lambda: gate.refresh("slow"))
        by_hand.wait_for(1)
        by_hand.settle(1, tokens_of("old"))
        by_hand.settle(2, tokens_of("young"))
        gate.refresh("old")
        clock.seconds += 10
        gate.refresh("young")
        self.assertEqual(len(gate._entries), 3)
        clock.seconds += 20
        gate.forget("")
        self.assertEqual(len(gate._entries), 2)  # what is behind the running one is let go in time
        clock.seconds += 20
        before = door._left
        second = Call(lambda: gate.refresh("slow"))
        door.wait_for(before + 1)
        self.assertEqual(len(gate._entries), 1)
        by_hand.settle(0, tokens_of("slow"))
        self.assertEqual((first.result(), second.result()), (tokens_of("slow"),) * 2)
        self.assertEqual(len(by_hand.calls), 3)
        clock.seconds += 30
        gate.forget("")
        self.assertEqual(len(gate._entries), 0)

    def test_the_raw_token_is_not_kept(self) -> None:
        with server_side() as (fake, client):
            gate = RefreshGate(client.refresh)
            old = client.login(EMAIL, PASSWORD).refresh_token
            assert old is not None
            fresh = gate.refresh(old, forwarded=Forwarded(user_agent="AGENT-MARKER"))
            assert fresh is not None and fresh.refresh_token is not None
            self.assertIsNone(gate.refresh("rt_unknown"))
            self.assertEqual(len(gate._entries), 2)
            for key in gate._entries:
                self.assertRegex(key, r"\A[0-9a-f]{64}\Z")
            for token in (old, fresh.refresh_token, fresh.access_token):
                self.assertFalse(token in repr(gate) or token in repr(gate._entries), "repr shows a token")
            # A failure text must not show a token either, so only the outcome is asserted.
            texts = [one for one in reachable(gate._entries) if isinstance(one, str)]
            self.assertTrue(any(fresh.refresh_token == text for text in texts), "the walk finds what is held")
            for given in (old, "rt_unknown", "AGENT-MARKER"):
                self.assertFalse(any(given in text for text in texts), "what a caller gave is kept")

    def test_the_users_address_and_agent_reach_chabi_with_the_refresh(self) -> None:
        with server_side() as (fake, client):
            gate = RefreshGate(client.refresh)

            def token() -> str:
                got = client.login(EMAIL, PASSWORD).refresh_token
                assert got is not None
                return got

            def seen() -> tuple[str | None, str | None]:
                headers = sent(fake, REFRESH)[-1]["headers"]
                return headers.get("x-forwarded-for"), headers.get("user-agent")

            # Two users of one server: each refresh is made for its own.
            for ip, agent in (("203.0.113.7", "Browser/1"), ("2001:db8::9", "Browser/2")):
                gate.refresh(token(), "ses", forwarded=Forwarded(ip, agent))
                self.assertEqual(seen(), (ip, agent))
            gate.refresh(token())
            self.assertEqual(seen(), (None, OWN_AGENT))

    def test_those_who_join_a_refresh_do_not_change_its_request(self) -> None:
        by_hand = ByHand()
        gate = RefreshGate(by_hand)
        door = watch(gate)
        one, two = Forwarded("203.0.113.7", "Browser/1"), Forwarded("203.0.113.8", "Browser/2")
        first = Call(lambda: gate.refresh("a", forwarded=one))
        by_hand.wait_for(1)
        # What a caller that joins was given is not used, so it is not looked at either.
        joining = [two, None, Forwarded(ip="not an address")]
        others = [Call(lambda given=given: gate.refresh("a", forwarded=given)) for given in joining]  # type: ignore[misc]
        door.wait_for(4)
        by_hand.settle(0, ChabiUnavailableError("unavailable"))
        for call in (first, *others):
            self.assertIsInstance(call.error(), ChabiUnavailableError)
        self.assertEqual(by_hand.calls, [("a", {"forwarded": one})])
        # After a failure the next call brings its own.
        by_hand.settle(1, tokens_of("new"))
        gate.refresh("a", forwarded=two)
        self.assertEqual(by_hand.calls[1:], [("a", {"forwarded": two})])

    def test_a_forwarded_that_cannot_be_sent_is_that_callers_error_only(self) -> None:
        with server_side() as (fake, client):
            token = client.login(EMAIL, PASSWORD).refresh_token
            assert token is not None
            untyped: Any = {"ip": "203.0.113.7"}
            asked: list[str] = []

            def refresh(refresh_token: str, **options: Any) -> Tokens:
                asked.append(refresh_token)
                return client.refresh(refresh_token, **options)

            gate = RefreshGate(refresh)
            for bad, kind in (
                (Forwarded(ip="IP-MARKER"), ValueError),
                (Forwarded(user_agent="UA-MARKER\r\nX: y"), ValueError),
                (untyped, TypeError),
            ):
                with self.assertRaises(kind) as caught:
                    gate.refresh(token, forwarded=bad)
                self.assertNotIn("MARKER", shown(caught.exception))
                self.assertEqual(len(gate._entries), 0)
            # It is found before there is a refresh that another caller could join.
            self.assertEqual(len(asked), 0)
            self.assertIsInstance(gate.refresh(token, forwarded=Forwarded("203.0.113.7")), Tokens)
            self.assertEqual(len(sent(fake, REFRESH)), 1)
            self.assertTrue(last(fake, REFRESH)["refresh_token"] == token, "another token was sent")

    def test_the_refresh_gate_checks_what_it_is_given(self) -> None:
        make: Any = RefreshGate

        def refresh(refresh_token: str) -> Tokens:
            return tokens_of("new")

        wrong: tuple[tuple[type[Exception], Callable[[], Any]], ...] = (
            (TypeError, lambda: make(None)),
            (TypeError, lambda: make(refresh, remember="30")),
            (TypeError, lambda: make(refresh, remember=True)),
            (ValueError, lambda: make(refresh, remember=-1)),
            (ValueError, lambda: make(refresh, remember=float("inf"))),
            (ValueError, lambda: make(refresh, remember=float("nan"))),
            (TypeError, lambda: make(refresh, now=5)),
            (TypeError, lambda: make(refresh).refresh(None)),
            (ValueError, lambda: make(refresh).refresh("")),
            (TypeError, lambda: make(refresh).refresh("a", 5)),
            (TypeError, lambda: make(refresh).forget(5)),
        )
        for number, (kind, call) in enumerate(wrong):
            with self.subTest(number=number), self.assertRaises(kind):
                call()

        # A cookie can hold what is not UTF-8. It is a token like another, and not a good one.
        with server_side() as (_, client):
            self.assertIsNone(RefreshGate(client.refresh).refresh("rt_\ud800"))


if __name__ == "__main__":
    unittest.main()
