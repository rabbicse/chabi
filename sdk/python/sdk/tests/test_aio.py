"""``chabi.aio``: the rules of the blocking classes hold for ``asyncio``, and a cancelled caller breaks none.

The tests with ``_async`` at the end of their names are those of the blocking classes.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import gc
import hashlib
import hmac
import os
import random
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
import weakref
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Any, AsyncIterator, Awaitable, Callable
from unittest import mock

import httpx
from cryptography.hazmat.primitives import serialization

import chabi.aio
from chabi import (
    ChabiApiError,
    ChabiUnavailableError,
    Forwarded,
    KeysUnavailableError,
    MfaRequiredError,
    SignedOutError,
    TokenError,
    Tokens,
)
from chabi._http import TransportFailure
from chabi._wire import MAX_BODY_BYTES, Request, Response, build
from chabi.aio import (
    AsyncConfidentialClient,
    AsyncMemoryTokenStore,
    AsyncPublicClient,
    AsyncRefreshGate,
    AsyncSession,
    AsyncVerifier,
    HttpxTransport,
)
from chabi.pkce import create_pkce
from tests.fake_chabi import FakeChabi
from tests.test_client import (
    AUTHORIZE,
    CONFIRM,
    EMAIL,
    LOGIN,
    LOGIN_MFA,
    LOGOUT,
    ME,
    MFA_EMAIL,
    PAIR,
    PASSWORD,
    REDIRECT,
    REFRESH,
    REGISTER,
    TOKEN,
    body_of,
    having,
    last,
    sent,
    shown,
    signed_up,
    without,
)
from tests.test_confidential import INTROSPECT, OWN_AGENT, SECRET, basic, server_side
from tests.test_http import CUT_SHORT, answering, closed_port
from tests.test_refresh_gate import tokens_of
from tests.test_session import EVE, NOT_CHABIS, UNUSABLE_ANSWERS, REFUSALS, Broken, repeated_refresh
from tests.test_verify import as_bytes, b64, compact, payload_of

WAIT = 10.0


class Clock:
    """A clock that a test moves by hand."""

    def __init__(self) -> None:
        self.t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t


async def arrived(fake: FakeChabi, path: str, count: int = 1) -> None:
    """Returns when the fake has this many requests, without holding up the event loop."""
    if not await asyncio.to_thread(fake.wait_for, path, count, WAIT):
        raise AssertionError(f"no request for {path}")


async def turns(count: int = 10) -> None:
    """Lets every other task go on as far as it can without an answer from outside."""
    for _ in range(count):
        await asyncio.sleep(0)


async def soon(call: Awaitable[Any]) -> Any:
    """What the call returns, or an error in place of a test that never ends."""
    return await asyncio.wait_for(call, WAIT)


class Store(AsyncMemoryTokenStore):
    """A store that notes what it is given, and whose methods can be broken by name."""

    def __init__(self) -> None:
        super().__init__()
        self.broken: set[str] = set()
        self.given: list[str] = []

    async def _check(self, name: str) -> None:
        await asyncio.sleep(0)  # as a real one: others get a turn
        if name in self.broken:
            raise Broken(name)

    async def load(self) -> str | None:
        await self._check("load")
        return await super().load()

    async def save(self, refresh_token: str) -> None:
        self.given.append(refresh_token)
        await self._check("save")
        await super().save(refresh_token)

    async def clear(self) -> None:
        await self._check("clear")
        await super().clear()

    def kept(self) -> str | None:
        return self._kept


class Rig:
    """A fake Chabi, a client on it, and a clock that moves only when told to. It is the sessions' api."""

    def __init__(self, fake: FakeChabi) -> None:
        self.fake = fake
        self.now = Clock()
        self.down = False
        self.by_test: list[int] = []
        up, gone = HttpxTransport(fake.url), HttpxTransport(f"http://127.0.0.1:{closed_port()}")

        async def transport(request: Request) -> Response:
            return await (gone if self.down else up)(request)

        self.client = AsyncPublicClient(fake.url, fake.client_id, transport=transport)

    def expire(self) -> None:
        self.now.t += 3600

    def _stamp(self, tokens: Tokens) -> Tokens:
        return replace(tokens, expires_at=self.now.t + tokens.expires_in)

    async def refresh(self, refresh_token: str) -> Tokens:
        return self._stamp(await self.client.refresh(refresh_token))

    async def logout(self, refresh_token: str) -> None:
        await self.client.logout(refresh_token)

    async def sign_in(self, email: str = EMAIL) -> Tokens:
        return self._stamp(await self.client.login(email, PASSWORD))

    async def spend(self, refresh_token: str) -> None:
        """Uses a refresh token behind the session's back."""
        self.by_test.append(len(self.fake.requests))
        await self.client.refresh(refresh_token)

    def session(self, **options: Any) -> AsyncSession:
        return AsyncSession(
            **{"api": self, "now": self.now, "allowed_origins": (self.fake.url,), **options}
        )

    def refreshes(self) -> int:
        return len(sent(self.fake, REFRESH))

    def refresh_tokens(self) -> list[str]:
        return [body_of(request)["refresh_token"] for request in sent(self.fake, REFRESH)]

    def revoked(self) -> list[str]:
        return [body_of(request)["refresh_token"] for request in sent(self.fake, LOGOUT)]


@contextlib.asynccontextmanager
async def rig() -> AsyncIterator[Rig]:
    """Every test ends with the rule for refresh tokens checked over everything the fake received."""
    with FakeChabi() as fake:
        fake.add_user(EMAIL, PASSWORD)
        fake.add_user(EVE, PASSWORD)
        made = Rig(fake)
        yield made
        problem = repeated_refresh(fake.requests, tuple(made.by_test))
        if problem is not None:
            raise AssertionError(f"a refresh token was {problem}")


class AioCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        loop = asyncio.get_running_loop()
        loop.slow_callback_duration = 60  # the fake server is stopped on the loop
        # What asyncio reports when nobody looked at an error, or a callback failed.
        self.reported: list[dict[str, Any]] = []
        loop.set_exception_handler(lambda _, what: self.reported.append(what))

    async def asyncTearDown(self) -> None:
        gc.collect()
        await turns()
        self.assertEqual(self.reported, [])

    async def refused(self, call: Awaitable[Any], code: str) -> ChabiApiError:
        with self.assertRaises(ChabiApiError) as caught:
            await call
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    async def signed_out(self, call: Awaitable[Any], cause: str | None = None) -> None:
        with self.assertRaises(SignedOutError) as caught:
            await call
        why = caught.exception.__cause__
        self.assertEqual(why.code if isinstance(why, ChabiApiError) else why, cause)


class AsyncClientTest(AioCase):
    async def test_register_login_profile_logout_async(self) -> None:
        with signed_up() as (fake, _):
            client = AsyncPublicClient(fake.url, fake.client_id)
            self.assertEqual(client.origin, fake.url)
            user = await client.register("new@example.com", PASSWORD, "New")
            self.assertEqual((user.email, user.name), ("new@example.com", "New"))
            self.assertEqual(
                last(fake, REGISTER),
                {"email": "new@example.com", "password": PASSWORD, "name": "New", "client_id": fake.client_id},
            )
            await self.refused(client.register("new@example.com", PASSWORD), "email_taken")

            before = time.time()
            tokens = await client.login(EMAIL, PASSWORD, device_token="dev_1")
            self.assertTrue(before + 900 <= tokens.expires_at <= time.time() + 900)
            self.assertEqual(
                last(fake, LOGIN), {**PAIR, "device_token": "dev_1", "client_id": fake.client_id}
            )
            await self.refused(client.login(EMAIL, "not the password"), "invalid_credentials")

            profile = await client.profile(tokens.access_token)
            self.assertEqual((profile.email, profile.roles), (EMAIL, ("member",)))
            me = sent(fake, ME)[-1]
            self.assertEqual((me["method"], me["body"]), ("GET", b""))
            self.assertEqual(me["headers"]["authorization"], f"Bearer {tokens.access_token}")
            data = await client.request("GET", ME, bearer=tokens.access_token)
            self.assertEqual(data["email"], EMAIL)

            fresh = await client.refresh(str(tokens.refresh_token))
            self.assertNotEqual(fresh.refresh_token, tokens.refresh_token)
            await client.logout(str(fresh.refresh_token))
            await self.refused(client.profile(fresh.access_token), "invalid_token")
            await self.refused(client.refresh(str(fresh.refresh_token)), "invalid_refresh_token")

            for request in fake.requests:
                # Nothing of httpx's own: no agent that names it, no compression.
                self.assertEqual(request["headers"].get("accept-encoding"), "identity")
                self.assertNotIn("httpx", str(request["headers"]))
                if request["path"] != ME:
                    self.assertEqual(body_of(request)["client_id"], fake.client_id)
                    self.assertNotIn("authorization", request["headers"])
            with self.assertRaises(ValueError):
                await client.request("POST", CONFIRM, body={"client_secret": "x"})

    async def test_a_second_step_is_reported_as_mfa_required_error_async(self) -> None:
        with signed_up() as (fake, _):
            client = AsyncPublicClient(fake.url, fake.client_id)
            with self.assertRaises(MfaRequiredError) as caught:
                await client.login(MFA_EMAIL, PASSWORD)
            step = caught.exception
            self.assertEqual((step.code, step.status, step.expires_in), ("mfa_required", 401, 300))
            await self.refused(client.login_mfa(step.mfa_token, "000000"), "invalid_mfa_code")
            tokens = await client.login_mfa(
                step.mfa_token, fake.mfa_code, device_token="dev_1", remember_device=False
            )
            self.assertEqual(
                last(fake, LOGIN_MFA),
                {
                    "mfa_token": step.mfa_token,
                    "mfa_code": fake.mfa_code,
                    "device_token": "dev_1",
                    "remember_device": False,
                    "client_id": fake.client_id,
                },
            )
            self.assertEqual((await client.profile(tokens.access_token)).email, MFA_EMAIL)

    async def test_pkce_sign_in_async(self) -> None:
        with signed_up() as (fake, _):
            client = AsyncPublicClient(fake.url, fake.client_id)
            tokens = await client.sign_in_with_pkce(
                REDIRECT, email=EMAIL, password=PASSWORD, scope="openid"
            )
            self.assertTrue(tokens.id_token)
            self.assertEqual((await client.profile(tokens.access_token)).email, EMAIL)
            asked, exchanged = (body_of(request) for request in fake.requests[:2])
            self.assertEqual([r["path"] for r in fake.requests[:2]], [AUTHORIZE, TOKEN])
            self.assertEqual((asked["code_challenge_method"], asked["scope"]), ("S256", "openid"))
            digest = hashlib.sha256(exchanged["code_verifier"].encode()).digest()
            self.assertEqual(
                base64.urlsafe_b64encode(digest).rstrip(b"=").decode(), asked["code_challenge"]
            )
            self.assertNotIn(exchanged["code_verifier"], str(asked))

    async def test_the_authorization_answer_must_match_the_request_async(self) -> None:
        cases: dict[str, Callable[[Any], Any]] = {
            "another state": having(state="another-state"),
            "no state": without("state"),
            "another issuer": having(iss="https://id.attacker.example"),
            "no issuer": without("iss"),
        }
        with server_side() as (fake, _):
            for client in (
                AsyncPublicClient(fake.url, fake.client_id),
                AsyncConfidentialClient(fake.url, fake.client_id, SECRET),
            ):
                for what, change in cases.items():
                    with self.subTest(what=what, client=type(client).__name__):
                        fake.alter_next(AUTHORIZE, change)
                        with self.assertRaises(ChabiUnavailableError) as caught:
                            await client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)
                        self.assertEqual(caught.exception.code, "invalid_response")
                        self.assertNotIn(PASSWORD, shown(caught.exception))
            self.assertEqual(sent(fake, TOKEN), [])
            fake.issuer = "https://id.example.com"
            named = AsyncConfidentialClient(
                fake.url, fake.client_id, SECRET, issuer="https://id.example.com"
            )
            await named.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD)

    async def test_the_client_secret_stays_in_the_authorization_header_async(self) -> None:
        encoded = basic("app_test", SECRET).removeprefix("Basic ")
        errors: list[BaseException] = []

        async def fails(call: Awaitable[Any]) -> None:
            with self.assertRaises((ChabiApiError, ChabiUnavailableError)) as caught:
                await call
            errors.append(caught.exception)

        with server_side() as (fake, _):
            client = AsyncConfidentialClient(fake.url, fake.client_id, SECRET)
            user = Forwarded(ip="203.0.113.7", user_agent="Br\u00f6wser/1")

            async def everything(**options: Any) -> None:
                await client.register(f"n{len(fake.requests)}@example.com", PASSWORD, **options)
                first = await client.login(EMAIL, PASSWORD, **options)
                with self.assertRaises(MfaRequiredError) as step:
                    await client.login(MFA_EMAIL, PASSWORD, **options)
                await client.login_mfa(step.exception.mfa_token, fake.mfa_code, **options)
                second = await client.refresh(str(first.refresh_token), **options)
                await client.profile(second.access_token, **options)
                await client.sign_in_with_pkce(REDIRECT, email=EMAIL, password=PASSWORD, **options)
                await client.request("POST", LOGIN, body=PAIR, **options)
                await client.request("GET", ME, bearer=second.access_token, **options)
                await client.logout(str(second.refresh_token), **options)

            await everything()
            alone = len(fake.requests)
            await everything(forwarded=user)
            for position, request in enumerate(fake.requests):
                agent, address = (request["headers"].get(n) for n in ("user-agent", "x-forwarded-for"))
                expected = (OWN_AGENT, None) if position < alone else (user.user_agent, user.ip)
                self.assertEqual((agent, address), expected, request["path"])

            machine = await client.client_credentials()
            self.assertTrue((await client.introspect(machine.access_token)).active)
            self.assertFalse((await client.introspect("none")).active)

            pkce = create_pkce()
            calls: tuple[tuple[str, Callable[[], Awaitable[Any]]], ...] = (
                (REGISTER, lambda: client.register("other@example.com", PASSWORD)),
                (LOGIN, lambda: client.login(EMAIL, PASSWORD)),
                (LOGIN_MFA, lambda: client.login_mfa("none", "000000")),
                (REFRESH, lambda: client.refresh("none")),
                (LOGOUT, lambda: client.logout("none")),
                (ME, lambda: client.profile("none")),
                (AUTHORIZE, lambda: client.authorize(REDIRECT, pkce, email=EMAIL, password=PASSWORD)),
                (TOKEN, lambda: client.exchange_code("none", REDIRECT, pkce.verifier)),
                (TOKEN, client.client_credentials),
                (INTROSPECT, lambda: client.introspect("none")),
                (LOGIN, lambda: client.request("POST", LOGIN, body=PAIR)),
            )
            for path, call in calls:
                fake.fail_next(path, 503)
                await fails(call())
            for request in fake.requests:
                path, headers = request["path"], dict(request["headers"])
                header = headers.pop("authorization", None)
                if path == ME:
                    self.assertRegex(str(header), r"\ABearer ")
                else:
                    self.assertEqual(header, None if path == AUTHORIZE else basic(fake.client_id, SECRET))
                for place in (path, request["body"].decode(), str(headers)):
                    self.assertNotIn(SECRET, place)
                    self.assertNotIn(encoded, place)
            with self.assertRaises(ValueError):
                await client.request("POST", LOGIN, body={**PAIR, "note": SECRET})
            with self.assertRaises(ValueError):
                await client.request("GET", f"/x?y={SECRET}")

        for _, call in calls:  # the fake has stopped
            await fails(call())

        async def loud(request: Request) -> Response:
            raise OSError(f"cannot send {request.body!r} with {dict(request.headers)}")

        await fails(
            AsyncConfidentialClient("https://id.example.com", "app_test", SECRET, transport=loud).login(
                EMAIL, PASSWORD
            )
        )
        for error in errors:
            for secret in (SECRET, encoded, PASSWORD):
                self.assertNotIn(secret, shown(error))
        self.assertEqual(
            repr(client), f"AsyncConfidentialClient(base_url={fake.url!r}, client_id='app_test')"
        )


class HttpxTransportTest(AioCase):
    async def test_a_redirect_is_an_error_not_followed_async(self) -> None:
        with FakeChabi() as fake:
            async with httpx.AsyncClient(follow_redirects=True) as eager:
                for transport in (HttpxTransport(fake.url), HttpxTransport(fake.url, client=eager)):
                    for method, path in (
                        ("POST", "/redirect"),
                        ("POST", "/redirect?status=302"),
                        ("POST", "/redirect?status=303"),
                        ("POST", "/redirect?status=308"),
                        ("GET", "/redirect?status=301"),
                        ("GET", "/redirect?status=300"),
                        ("GET", "/redirect?status=304"),
                    ):
                        with self.subTest(path=path):
                            fake.requests.clear()
                            body = {"password": "PW-MARKER"} if method == "POST" else None
                            with self.assertRaises(ChabiUnavailableError) as caught:
                                await transport(build(method, path, body=body, bearer="AT-MARKER"))
                            self.assertEqual(caught.exception.code, "unavailable")
                            said = str(caught.exception)
                            self.assertIn(f"unexpected redirect answering {method} /redirect", said)
                            self.assertNotIn("status=", said)
                            self.assertEqual([r["path"] for r in fake.requests], [path])
                            self.assertNotIn("-MARKER", shown(caught.exception))

            session = AsyncPublicClient(fake.url, fake.client_id).session()
            fake.add_user(EMAIL, PASSWORD)
            await session.adopt(await AsyncPublicClient(fake.url, fake.client_id).login(EMAIL, PASSWORD))
            fake.requests.clear()
            with self.assertRaises(ChabiUnavailableError) as caught:
                await session.fetch("GET", fake.url + "/redirect?token=QUERY-MARKER")
            self.assertNotIn("-MARKER", shown(caught.exception))
            self.assertEqual(len(fake.requests), 1)

    async def test_an_answer_that_was_cut_short_is_no_answer_async(self) -> None:
        for what, raw in CUT_SHORT.items():
            with self.subTest(what=what), answering(raw) as url:
                with self.assertRaises(ChabiUnavailableError) as caught:
                    await HttpxTransport(url)(build("POST", "/x", body={"password": "PW-MARKER"}))
                self.assertEqual(caught.exception.code, "unavailable")
                self.assertIsInstance(caught.exception.__cause__, TransportFailure)
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn("-MARKER", shown(caught.exception))
        for method, raw, body in (
            ("GET", b"HTTP/1.1 204 No Content\r\n\r\n", b""),
            ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", b""),
            ("GET", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", b""),
            ("GET", b"HTTP/1.1 503 Unavailable\r\nContent-Length: 5\r\n\r\nhello", b"hello"),
            ("GET", b"HTTP/1.1 200 OK\r\n\r\nhello", b"hello"),
            ("GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", b"hello"),
            # Not decompressed: a small answer cannot become a huge one.
            ("GET", b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello", b"hello"),
        ):
            with self.subTest(method=method, raw=raw), answering(raw) as url:
                self.assertEqual((await HttpxTransport(url)(build(method, "/x"))).body, body)

    async def test_no_more_than_the_limit_is_read_of_an_answer(self) -> None:
        size = 3 * MAX_BODY_BYTES
        raw = b"HTTP/1.1 200 OK\r\nX-Twice: a\r\nX-Twice: b\r\nContent-Length: %d\r\n\r\n" % size
        with answering(raw + b"x" * size) as url:
            answer = await HttpxTransport(url)(build("GET", "/x"))
            self.assertEqual(len(answer.body), MAX_BODY_BYTES + 1)
            self.assertEqual(answer.headers["x-twice"], "b")  # as in the blocking transport
            with self.assertRaises(ChabiUnavailableError) as caught:
                await AsyncPublicClient(url, "app_test").profile("AT-MARKER")
            self.assertEqual(caught.exception.code, "invalid_response")

    async def test_no_answer_in_time_is_unavailable(self) -> None:
        with FakeChabi() as fake:
            fake.hold(LOGIN)
            client = AsyncPublicClient(fake.url, fake.client_id, timeout=0.5)
            with self.assertRaises(ChabiUnavailableError) as caught:
                await client.login(EMAIL, PASSWORD)
            fake.release(LOGIN)
            self.assertEqual(caught.exception.code, "unavailable")
            cause = caught.exception.__cause__
            assert isinstance(cause, TransportFailure)
            self.assertEqual(cause.name, "ReadTimeout")

    async def test_the_certificates_and_the_proxy_are_read_off_the_event_loop(self) -> None:
        here = threading.get_ident()
        go = threading.Event()
        built: list[int] = []
        looked: list[int] = []
        clients: list[httpx.AsyncClient] = []
        make, look, client_class = ssl.create_default_context, chabi.aio.proxy_for, httpx.AsyncClient

        def certificates(*args: Any, **kwargs: Any) -> ssl.SSLContext:
            built.append(threading.get_ident())
            go.wait(2)  # reading them takes a while
            return make(*args, **kwargs)

        def proxy(url: str) -> str | None:
            looked.append(threading.get_ident())
            return look(url)

        class Client(client_class):  # type: ignore[misc, valid-type]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                clients.append(self)

        chabi.aio._tls.cache_clear()
        self.addCleanup(chabi.aio._tls.cache_clear)
        with (
            FakeChabi() as fake,
            mock.patch("ssl.create_default_context", certificates),
            mock.patch("chabi.aio.proxy_for", proxy),
            mock.patch("httpx.AsyncClient", Client),
        ):
            transport = HttpxTransport(fake.url)
            calls = [asyncio.create_task(transport(build("GET", "/x"))) for _ in range(20)]
            async def begun() -> None:
                while not built:
                    await asyncio.sleep(0.001)

            await soon(begun())
            calls[0].cancel()
            await asyncio.wait([calls[0]])
            go.set()
            await soon(asyncio.gather(*calls[1:]))
            await soon(transport(build("GET", "/x")))

        self.assertTrue(calls[0].cancelled())
        self.assertEqual(len(built), 1, "once, also for calls that start together")
        self.assertNotIn(here, built + looked)
        self.assertEqual(len(clients), 20, "none for the caller that was cancelled")
        self.assertTrue(all(client.is_closed for client in clients))

    async def test_a_full_default_thread_pool_does_not_hold_up_a_request(self) -> None:
        go = threading.Event()
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(2))
        with FakeChabi() as fake:
            busy = [loop.run_in_executor(None, go.wait, 3 * WAIT) for _ in range(2)]
            try:
                await soon(HttpxTransport(fake.url, timeout=2)(build("GET", "/x")))
            finally:
                go.set()
                await asyncio.gather(*busy)

    async def test_certificates_or_a_proxy_that_take_too_long_are_unavailable(self) -> None:
        go = threading.Event()

        def proxy(url: str) -> str | None:
            go.wait(3 * WAIT)
            return None

        with FakeChabi() as fake, mock.patch("chabi.aio.proxy_for", proxy):
            try:
                with self.assertRaises(ChabiUnavailableError) as caught:
                    await soon(HttpxTransport(fake.url, timeout=0.3)(build("GET", "/x")))
            finally:
                go.set()
            self.assertEqual(caught.exception.code, "unavailable")
            self.assertEqual(fake.requests, [])

    async def test_a_cancel_as_the_preparation_ends_is_not_lost(self) -> None:
        # `asyncio.wait_for` of Python 3.10 swallows a cancel that arrives in the turn in
        # which what it waits for ends; the request would then be sent.
        loop = asyncio.get_running_loop()
        run = loop.run_in_executor

        def cancelled_at_the_end(*arguments: Any) -> asyncio.Future[Any]:
            preparing = run(*arguments)
            preparing.add_done_callback(lambda _: call.cancel())
            return preparing

        with FakeChabi() as fake:
            with mock.patch.object(loop, "run_in_executor", cancelled_at_the_end):
                call = asyncio.create_task(HttpxTransport(fake.url)(build("GET", "/x")))
                await asyncio.wait([call])
            self.assertTrue(call.cancelled())
            self.assertEqual(fake.requests, [])

    @unittest.skipUnless(hasattr(os, "fork"), "needs fork")
    async def test_a_forked_process_has_threads_of_its_own(self) -> None:
        code = (
            "import asyncio, os, sys\n"
            "from chabi.aio import HttpxTransport\n"
            "from chabi._wire import build\n"
            "from tests.fake_chabi import FakeChabi\n"
            "with FakeChabi() as fake:\n"
            "    ask = lambda: asyncio.run(HttpxTransport(fake.url, timeout=5)(build('GET', '/x')))\n"
            "    ask()\n"
            "    child = os.fork()\n"
            "    if child == 0:\n"
            "        status = 1\n"
            "        try:\n"
            "            ask()\n"
            "            status = 0\n"
            "        finally:\n"
            "            os._exit(status)\n"
            "    sys.exit(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]))\n"
        )
        done = await asyncio.to_thread(
            subprocess.run, [sys.executable, "-c", code], capture_output=True, timeout=60
        )
        self.assertEqual(done.returncode, 0, done.stderr.decode(errors="replace"))

    async def test_the_transport_checks_what_it_is_given(self) -> None:
        for url in ("http://id.example.com", "ftp://id.example.com", "https://u:p@id.example.com", "x"):
            for make in (HttpxTransport, lambda u: AsyncPublicClient(u, "app_test")):
                with self.assertRaises(ValueError):
                    make(url)
        with self.assertRaises(TypeError):
            HttpxTransport("https://id.example.com", client=object())  # type: ignore[arg-type]
        with FakeChabi() as fake:
            transport = HttpxTransport(fake.url)
            for request in (
                Request("GET", "@evil.example/", {}, None),
                Request("GET", "/a/../b", {}, None),
                Request("GET", "/x", {"X-A": "b\r\nX-C: d"}, None),
            ):
                with self.assertRaises(ValueError):
                    await transport(request)
            self.assertEqual(fake.requests, [])

    async def test_the_applications_httpx_client_adds_nothing_to_a_request(self) -> None:
        with signed_up() as (fake, _):
            async with httpx.AsyncClient(
                headers={"X-Own": "OWN-MARKER", "Authorization": "OWN-MARKER"},
                cookies={"own": "OWN-MARKER"},
                auth=("OWN-MARKER", "OWN-MARKER"),
                params={"own": "OWN-MARKER"},
            ) as own:
                client = AsyncPublicClient(
                    fake.url, fake.client_id, transport=HttpxTransport(fake.url, client=own)
                )
                tokens = await client.login(EMAIL, PASSWORD)
                await client.profile(tokens.access_token)
                self.assertFalse(own.is_closed)
            self.assertEqual([r["path"] for r in fake.requests], [LOGIN, ME])
            for request in fake.requests:
                self.assertNotIn("OWN-MARKER", str(request))
                self.assertNotIn(basic("OWN-MARKER", "OWN-MARKER"), str(request))
                self.assertNotIn("cookie", request["headers"])
            # A client that was closed sends nothing, and says so as any other failure.
            with self.assertRaises(ChabiUnavailableError):
                await client.login(EMAIL, PASSWORD)

    async def test_only_https_goes_through_the_proxy_of_the_environment(self) -> None:
        seen: list[bytes] = []
        server = socket.create_server(("127.0.0.1", 0))

        def serve() -> None:
            while True:
                try:
                    peer, _ = server.accept()
                except OSError:
                    return
                with peer, contextlib.suppress(OSError):
                    peer.settimeout(2)
                    seen.append(peer.recv(7))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        proxy = f"127.0.0.1:{server.getsockname()[1]}"
        try:
            with signed_up() as (fake, _), mock.patch.dict(os.environ):
                for name in ("NO_PROXY", "no_proxy", "REQUEST_METHOD"):
                    os.environ.pop(name, None)
                for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                    os.environ[name] = os.environ[name.lower()] = f"http://{proxy}"
                await AsyncPublicClient(fake.url, fake.client_id).login(EMAIL, PASSWORD)
                self.assertEqual(seen, [])

                secure = AsyncPublicClient(f"https://localhost:{closed_port()}", "app_test")
                for value in (f"http://{proxy}", proxy):
                    os.environ["HTTPS_PROXY"] = os.environ["https_proxy"] = value
                    with self.assertRaises(ChabiUnavailableError):
                        await secure.login(EMAIL, PASSWORD)
                self.assertEqual(seen, [b"CONNECT"] * 2)
                os.environ["NO_PROXY"] = os.environ["no_proxy"] = "localhost"
                with self.assertRaises(ChabiUnavailableError):
                    await secure.login(EMAIL, PASSWORD)
                self.assertEqual(len(seen), 2)
        finally:
            server.shutdown(socket.SHUT_RDWR)
            server.close()
            thread.join(5)

    def test_importing_chabi_aio_without_httpx_explains_itself(self) -> None:
        code = "import sys; sys.modules['httpx'] = None; import chabi.aio"
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("ImportError: chabi.aio needs httpx: install the async extra of chabi-sdk", done.stderr)
        # The rest of the package does not need it.
        code = (
            "import sys; sys.modules['httpx'] = None; "
            "import chabi, chabi.client, chabi.session, chabi.verify"
        )
        subprocess.run([sys.executable, "-c", code], check=True, timeout=60)


class AsyncSessionTest(AioCase):
    async def test_concurrent_callers_share_one_refresh_async(self) -> None:
        async with rig() as r:
            session = r.session(store=Store())
            old = await r.sign_in()
            await session.adopt(old)
            r.expire()
            got = await asyncio.gather(*(session.access_token() for _ in range(20)))
            self.assertEqual(len(set(got)), 1)
            self.assertNotEqual(got[0], old.access_token)
            self.assertEqual(r.refreshes(), 1)

            again = await asyncio.gather(*(session.access_token(rejected=got[0]) for _ in range(20)))
            self.assertEqual(len(set(again)), 1)
            self.assertNotEqual(again[0], got[0])
            self.assertEqual(r.refreshes(), 2)
            self.assertEqual(await session.access_token(rejected=old.access_token), again[0])
            self.assertEqual(r.refreshes(), 2)

    async def test_callers_that_waited_for_a_refresh_that_failed_share_the_failure_async(self) -> None:
        async with rig() as r:
            session = r.session()
            await session.adopt(await r.sign_in())
            r.expire()
            r.fake.fail_next(REFRESH, 503)
            errors = await asyncio.gather(
                *(session.access_token() for _ in range(5)), return_exceptions=True
            )
            self.assertEqual([getattr(e, "status", None) for e in errors], [503] * 5)
            self.assertEqual(len({id(e) for e in errors}), 5)
            self.assertEqual(r.refreshes(), 1)
            await session.access_token()
            self.assertEqual(r.refreshes(), 2)

    async def test_a_refused_refresh_signs_out_and_a_failed_one_does_not_async(self) -> None:
        async with rig() as r:
            store = Store()
            session = r.session(store=store)
            await session.adopt(await r.sign_in())
            for status, code in ((503, None), (500, None), (429, None), (401, "invalid_client"), (None, None)):
                with self.subTest(status=status, code=code):
                    r.expire()
                    kept, count = store.kept(), r.refreshes()
                    if status is None:
                        r.down = True
                    else:
                        r.fake.fail_next(REFRESH, status, code=code)
                    with self.assertRaises((ChabiApiError, ChabiUnavailableError)):
                        await session.access_token()
                    self.assertEqual(r.refreshes(), count + (status is not None), "not tried again")
                    self.assertTrue(await session.has_session())
                    self.assertEqual(store.kept(), kept)
                    r.down = False
                    await session.access_token()
                    self.assertEqual(r.refresh_tokens()[-1], kept)

            for refusal in REFUSALS:
                with self.subTest(code=refusal):
                    await session.adopt(await r.sign_in())
                    r.expire()
                    kept = store.kept()
                    assert kept is not None
                    if refusal == "refresh_token_reused":
                        await r.spend(kept)
                    elif refusal == "account_disabled":
                        r.fake.disable_user(EMAIL)
                    else:
                        r.fake.fail_next(REFRESH, 401, code=refusal)
                    await self.signed_out(session.access_token(), refusal)
                    self.assertFalse(await session.has_session())
                    self.assertIsNone(store.kept())
                    count = r.refreshes()
                    await self.signed_out(session.access_token())
                    self.assertEqual(r.refreshes(), count, "nothing is left to send")

    async def test_a_refresh_answer_without_an_access_token_ends_the_session_async(self) -> None:
        for name, change in UNUSABLE_ANSWERS.items():
            with self.subTest(name):
                async with rig() as r:
                    store = Store()
                    session = r.session(store=store)
                    await session.adopt(await r.sign_in())
                    r.expire()
                    r.fake.alter_next(REFRESH, change)
                    await self.signed_out(session.access_token())
                    self.assertIsNone(store.kept())
                    self.assertFalse(await session.has_session())
                    await self.signed_out(session.access_token())
                    self.assertEqual(r.refreshes(), 1)

    async def test_an_answer_to_a_refresh_that_is_not_chabis_keeps_the_session_async(self) -> None:
        for name, body in NOT_CHABIS.items():
            with self.subTest(name):
                async with rig() as r:
                    answers = [Response(200, {}, body)]
                    up = HttpxTransport(r.fake.url)

                    async def transport(request: Request) -> Response:
                        if request.path == REFRESH and answers:
                            return answers.pop()
                        return await up(request)

                    client = AsyncPublicClient(r.fake.url, r.fake.client_id, transport=transport)
                    store = Store()
                    session = AsyncSession(client, store=store, now=r.now)
                    tokens = await r.sign_in()
                    await session.adopt(tokens)
                    r.expire()
                    with self.assertRaises(ChabiUnavailableError) as caught:
                        await session.access_token()
                    self.assertEqual(caught.exception.code, "invalid_response")
                    self.assertTrue(await session.has_session())
                    self.assertEqual(store.kept(), tokens.refresh_token)
                    await session.access_token()
                    self.assertEqual(r.refresh_tokens(), [tokens.refresh_token])

    async def test_a_request_made_during_a_sign_out_never_goes_out_as_the_next_user_async(self) -> None:
        async with rig() as r:
            session = r.session()
            await session.adopt(await r.sign_in())
            eve = await r.sign_in(EVE)
            r.fake.hold(LOGOUT)
            out = asyncio.create_task(session.sign_out())
            await arrived(r.fake, LOGOUT)  # nothing is held by now
            other = asyncio.create_task(session.adopt(eve))
            await turns()
            asked = asyncio.create_task(session.fetch("POST", r.fake.url + ME, body=b"x"))
            await turns()
            r.fake.release(LOGOUT)
            await out
            await other
            with self.assertRaises(SignedOutError):
                await asked
            self.assertEqual(sent(r.fake, ME), [], "nothing was sent")
            self.assertEqual((await session.fetch("GET", r.fake.url + ME)).status, 200)

    async def test_a_refresh_token_is_never_sent_twice_async(self) -> None:
        # `rig` checks the rule at the end, over 200 steps of 8 tasks, some of them cancelled.
        async with rig() as r:
            store = Store()
            session = r.session(store=store)
            await session.adopt(await r.sign_in())

            async def work(seed: int) -> None:
                choose = random.Random(seed)
                for _ in range(25):
                    step = choose.choice(("reuse", "expired", "rejected", "fetch 401", "failed", "cancelled"))
                    try:
                        if step == "rejected":
                            await session.access_token(rejected=await session.access_token())
                        elif step == "fetch 401":
                            r.fake.fail_next(ME, 401)
                            answer = await session.fetch("GET", r.fake.url + ME)
                            self.assertIn(answer.status, (200, 401))
                        elif step == "cancelled":
                            r.expire()
                            task = asyncio.create_task(session.access_token())
                            await asyncio.sleep(choose.random() / 100)
                            task.cancel()
                            await asyncio.wait([task])
                            if not task.cancelled() and task.exception() is not None:
                                raise task.exception()  # type: ignore[misc]
                        else:
                            if step == "failed":
                                r.fake.fail_next(REFRESH, choose.choice((429, 500, 503)))
                            if step != "reuse":
                                r.expire()
                            await session.access_token()
                    except ChabiApiError as error:
                        self.assertIn(error.status, (429, 500, 503))

            await asyncio.gather(*(work(seed) for seed in range(8)))
            self.assertTrue(await session.has_session())
            self.assertGreater(r.refreshes(), 5)
            r.fake._fail_next.clear()

            # A lost answer: the next call is a second use, and ends the session.
            await session.adopt(await r.sign_in())
            r.expire()
            r.fake.drop_next(REFRESH)
            with self.assertRaises(ChabiUnavailableError):
                await session.access_token()
            await self.signed_out(session.access_token(), "refresh_token_reused")

    async def test_the_rotated_token_is_saved_before_it_is_used_async(self) -> None:
        async with rig() as r:
            events: list[tuple[str, str | None]] = []

            class Noted(AsyncMemoryTokenStore):
                async def save(self, refresh_token: str) -> None:
                    await asyncio.sleep(0.01)
                    await super().save(refresh_token)
                    events.append(("save", refresh_token))

            session = r.session(store=Noted())
            await session.adopt(await r.sign_in())
            events.clear()
            r.expire()
            await session.access_token()
            events.append(("access_token returned", None))
            self.assertEqual([what for what, _ in events], ["save", "access_token returned"])

            store = Store()
            session = r.session(store=store)
            await session.adopt(await r.sign_in())
            r.expire()
            count = r.refreshes()
            store.broken = {"save"}
            with self.assertRaises(Broken):
                await session.access_token()
            self.assertIsNone(store.kept(), "the spent token does not stay in it")
            await session.access_token()
            self.assertEqual(r.refreshes(), count + 1)
            store.broken.clear()
            r.expire()
            await session.access_token()
            self.assertEqual(r.refresh_tokens()[-1], store.given[-2], "the token in memory")
            self.assertEqual(store.kept(), store.given[-1])

    async def test_sign_out_revokes_the_newest_refresh_token_async(self) -> None:
        async with rig() as r:
            store = Store()
            session = r.session(store=store)
            old = await r.sign_in()
            await session.adopt(old)
            r.expire()
            r.fake.hold(REFRESH)
            running = asyncio.create_task(session.access_token())
            await arrived(r.fake, REFRESH)
            over = asyncio.create_task(session.sign_out())
            await turns()
            r.fake.release(REFRESH)
            await over
            await running
            self.assertEqual(len(r.revoked()), 1)
            self.assertNotEqual(r.revoked()[0], old.refresh_token)
            self.assertFalse(await session.has_session())
            self.assertIsNone(store.kept())
            await self.signed_out(session.access_token())

            newest = await r.sign_in()
            await session.adopt(newest)
            r.down = True
            store.broken = {"clear"}
            with self.assertRaises(Broken) as caught:
                await session.sign_out()
            self.assertIsInstance(caught.exception.__cause__, ChabiUnavailableError)
            self.assertNotIn(str(newest.refresh_token), shown(caught.exception))
            self.assertFalse(await session.has_session())

    async def test_the_access_token_goes_only_to_allowed_origins_async(self) -> None:
        async with rig() as r:
            own = r.client.session()
            await own.adopt(await r.client.login(EMAIL, PASSWORD))
            answer = await own.fetch("GET", r.fake.url + ME)
            self.assertEqual(answer.status, 200)
            self.assertIn(EMAIL.encode(), answer.body)

            tokens = await r.sign_in()
            session = r.session(allowed_origins=["https://api.example.com"])
            await session.adopt(tokens)
            none = AsyncSession(r, now=r.now)
            await none.adopt(await r.sign_in())
            calls: list[tuple[str, Request]] = []

            async def record(url: str, request: Request, timeout: float, **_: Any) -> Response:
                calls.append((url, request))
                return Response(200, {}, b"")

            with mock.patch("chabi.aio._send", record):
                for url in (
                    "https://evil.example/x",
                    "https://api.example.com@evil.example/x",
                    "https://user:pw@api.example.com/x",
                    "http://api.example.com/x",
                    "https://api.example.com:8443/x",
                    "https://api.example.com.evil.example/x",
                    "https://evil.example\\@api.example.com/x",
                    "https://evil.example#@api.example.com/x",
                    "//api.example.com/x",
                    "",
                ):
                    with self.subTest(url=url), self.assertRaises(ValueError):
                        await session.fetch("GET", url)
                for name in ("Authorization", "HOST", "content-length"):
                    with self.assertRaises(ValueError):
                        await session.fetch("GET", "https://api.example.com/x", headers={name: "x"})
                with self.assertRaises(ValueError):
                    await none.fetch("GET", r.fake.url + ME)
                self.assertEqual(calls, [])
                await session.fetch("get", "HTTPS://api.EXAMPLE.com:443/a?u=//evil.example#part")
            ((url, request),) = calls
            self.assertEqual((url, request.method), ("https://api.example.com/a?u=//evil.example", "GET"))
            self.assertEqual(request.headers, {"Authorization": f"Bearer {tokens.access_token}"})

    async def test_fetch_retries_once_after_a_401_and_not_as_another_session(self) -> None:
        async with rig() as r:
            session = r.session()
            await session.adopt(await r.sign_in())
            r.fake.fail_next(ME, 401)
            self.assertEqual((await session.fetch("GET", r.fake.url + ME)).status, 200)
            self.assertEqual((len(sent(r.fake, ME)), r.refreshes()), (2, 1))

            eve = await r.sign_in(EVE)
            r.expire()
            r.fake.hold(REFRESH)
            running = asyncio.create_task(session.access_token())
            await arrived(r.fake, REFRESH, 2)
            other = asyncio.create_task(session.adopt(eve))
            await turns()  # the adopt waits for its turn, ahead of the fetch
            asked = asyncio.create_task(session.fetch("POST", r.fake.url + ME, body=b"x"))
            await turns()
            r.fake.release(REFRESH)
            await running
            await other
            with self.assertRaises(SignedOutError):
                await asked
            self.assertEqual(len(sent(r.fake, ME)), 2, "nothing was sent")

    async def test_a_request_of_one_user_never_goes_out_as_the_next(self) -> None:
        async with rig() as r:
            session = r.session()
            ada, eve = await r.sign_in(), await r.sign_in(EVE)

            # Made before the next user is there, and run after.
            await session.adopt(ada)
            waiting = session.fetch("GET", r.fake.url + ME)
            await session.adopt(eve)
            with self.assertRaises(SignedOutError):
                await waiting

            await session.adopt(ada)
            asked = asyncio.create_task(session.fetch("GET", r.fake.url + ME))
            await session.adopt(eve)
            with self.assertRaises(SignedOutError):
                await asked

            # The next user's adopt is about to take effect when the request is made.
            await session.adopt(ada)
            other = asyncio.create_task(session.adopt(eve))
            await turns(1)
            asked = asyncio.create_task(session.fetch("GET", r.fake.url + ME))
            await other
            with self.assertRaises(SignedOutError):
                await asked
            self.assertEqual(sent(r.fake, ME), [])

    async def test_a_cancelled_caller_does_not_lose_the_rotated_token(self) -> None:
        async with rig() as r:
            store = Store()
            session = r.session(store=store)
            old = await r.sign_in()
            await session.adopt(old)
            r.expire()
            r.fake.hold(REFRESH)
            task = asyncio.create_task(session.access_token())
            await arrived(r.fake, REFRESH)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            r.fake.release(REFRESH)
            new = await session.access_token()
            self.assertNotEqual(new, old.access_token)
            self.assertEqual(r.refreshes(), 1)
            self.assertNotEqual(store.kept(), old.refresh_token)
            self.assertEqual(store.kept(), store.given[-1])
            r.expire()
            await session.access_token()
            self.assertEqual(r.refresh_tokens()[-1], store.given[-2])

            # Also when the refresh then fails, with nobody left to be told.
            r.expire()
            r.fake.hold(REFRESH)
            r.fake.fail_next(REFRESH, 503)
            task = asyncio.create_task(session.access_token())
            await arrived(r.fake, REFRESH, 3)
            task.cancel()
            await asyncio.wait([task])
            r.fake.release(REFRESH)
            await session.has_session()  # waits for its turn

            # One that is still waiting for its turn has started nothing, and holds up nobody.
            r.fake.hold(REFRESH)
            first = asyncio.create_task(session.access_token())
            await arrived(r.fake, REFRESH, 4)
            waiting = asyncio.create_task(session.sign_out())
            await turns()
            waiting.cancel()
            await asyncio.wait([waiting])
            r.fake.release(REFRESH)
            await first
            self.assertTrue(await session.has_session())
            self.assertEqual(r.revoked(), [])

            # A sign-out that was cancelled is carried out all the same.
            r.fake.hold(LOGOUT)
            task = asyncio.create_task(session.sign_out())
            await arrived(r.fake, LOGOUT)
            task.cancel()
            await asyncio.wait([task])
            r.fake.release(LOGOUT)
            self.assertFalse(await session.has_session())
            self.assertEqual(r.revoked(), [store.given[-1]])

    async def test_a_refresh_that_was_broken_off_is_not_tried_again_by_those_who_waited(self) -> None:
        # As when the event loop cancels all that is left.
        async with rig() as r:
            lock = asyncio.Lock()
            session = r.session(lock=lock)
            await session.adopt(await r.sign_in())
            r.expire()
            r.fake.hold(REFRESH)
            calls = [asyncio.create_task(session.access_token()) for _ in range(3)]
            await arrived(r.fake, REFRESH)
            await turns()
            assert session._running is not None
            session._running.cancel()
            results = await soon(asyncio.gather(*calls, return_exceptions=True))
            r.fake.release(REFRESH)
            self.assertIsInstance(results[0], asyncio.CancelledError)
            for error in results[1:]:
                self.assertIsInstance(error, ChabiUnavailableError)
            self.assertEqual(r.refreshes(), 1)
            self.assertFalse(lock.locked())

            # A task that never started leaves nothing locked either.
            task = asyncio.create_task(session.has_session())
            await asyncio.sleep(0)
            session._running.cancel()
            await asyncio.wait([task])
            self.assertTrue(await session.has_session())

    async def test_an_applications_lock_is_entered_for_the_tokens_only(self) -> None:
        class Lock(contextlib.AbstractAsyncContextManager[None]):
            def __init__(self) -> None:
                self.inner = asyncio.Lock()
                self.broken = False
                self.told: list[object] = []

            async def __aenter__(self) -> None:
                await asyncio.sleep(0)
                if self.broken:
                    raise Broken("enter")
                await self.inner.acquire()

            async def __aexit__(self, *error: object) -> bool:
                self.inner.release()
                self.told.append(error)
                return True  # would hide an error, if it were asked

        async with rig() as r:
            store, lock = Store(), Lock()
            one, two = r.session(store=store, lock=lock), r.session(store=store, lock=lock)
            await one.adopt(await r.sign_in())
            r.expire()
            # Each exchanges the token that the store says is the newest.
            await asyncio.gather(*(s.access_token() for s in (one, two, one, two)))
            r.expire()
            r.fake.fail_next(REFRESH, 503)
            with self.assertRaises(ChabiApiError):
                await one.access_token()
            self.assertEqual(set(lock.told), {(None, None, None)})
            self.assertFalse(lock.inner.locked())

            newest = store.kept()
            lock.broken = True
            with self.assertRaises(Broken):
                await two.access_token()
            with self.assertRaises(Broken):
                await two.sign_out()
            self.assertEqual(r.revoked(), [newest])
            self.assertIsNone(store.kept())
            with self.assertRaises(TypeError):
                r.session(lock=threading.Lock())

    async def test_the_default_store_is_memory_async(self) -> None:
        client = AsyncPublicClient("https://id.example.com", "app_test")
        self.assertIsInstance(client.session()._store, AsyncMemoryTokenStore)


class AsyncRefreshGateTest(AioCase):
    async def test_the_refresh_gate_shares_one_refresh_per_token_async(self) -> None:
        with server_side() as (fake, _):
            client = AsyncConfidentialClient(fake.url, fake.client_id, SECRET)
            clock = Clock()
            gate = AsyncRefreshGate(client.refresh, now=clock)
            token = str((await client.login(EMAIL, PASSWORD)).refresh_token)
            user = Forwarded(ip="203.0.113.7")
            results = await asyncio.gather(*(gate.refresh(token, forwarded=user) for _ in range(20)))
            self.assertEqual(len(sent(fake, REFRESH)), 1)
            self.assertEqual(sent(fake, REFRESH)[0]["headers"]["x-forwarded-for"], user.ip)
            self.assertIsInstance(results[0], Tokens)
            self.assertTrue(all(result is results[0] for result in results))

            clock.t += 29
            self.assertIs(await gate.refresh(token), results[0])
            self.assertEqual(len(sent(fake, REFRESH)), 1)
            clock.t += 1
            self.assertIsNone(await gate.refresh(token))
            self.assertEqual(fake.requests[-1]["answer"]["code"], "refresh_token_reused")

            # A failure is raised to all who waited, and not remembered.
            token = str((await client.login(EMAIL, PASSWORD)).refresh_token)
            fake.fail_next(REFRESH, 503)
            errors = await asyncio.gather(*(gate.refresh(token) for _ in range(3)), return_exceptions=True)
            self.assertEqual([getattr(e, "status", None) for e in errors], [503] * 3)
            self.assertEqual(len({id(e) for e in errors}), 3)
            self.assertIsInstance(await gate.refresh(token), Tokens)
            self.assertEqual(len(sent(fake, REFRESH)), 4)

            # A value that cannot be sent is that call's error alone.
            with self.assertRaises(ValueError):
                await gate.refresh("another", forwarded=Forwarded(ip="nowhere"))
            self.assertIsNone(await gate.refresh("another"))
            self.assertEqual(gate._tasks, set())

    async def test_a_refresh_answer_without_an_access_token_is_none_for_the_gate_async(self) -> None:
        with server_side() as (fake, _):
            client = AsyncConfidentialClient(fake.url, fake.client_id, SECRET)
            gate = AsyncRefreshGate(client.refresh)
            token = str((await client.login(EMAIL, PASSWORD)).refresh_token)
            fake.alter_next(REFRESH, UNUSABLE_ANSWERS["missing"])
            self.assertIsNone(await gate.refresh(token))
            self.assertIsNone(await gate.refresh(token))
            self.assertEqual(len(sent(fake, REFRESH)), 1)

            # Also an answer with an access token: one that cannot be used otherwise, and one
            # with no next refresh token.
            changes: tuple[Callable[[Any], Any], ...] = (
                UNUSABLE_ANSWERS["no expires_in"],
                lambda data: {name: value for name, value in data.items() if name != "refresh_token"},
            )
            for count, change in enumerate(changes, start=2):
                token = str((await client.login(EMAIL, PASSWORD)).refresh_token)
                fake.alter_next(REFRESH, change)
                self.assertIsNone(await gate.refresh(token))
                self.assertIsNone(await gate.refresh(token))
                self.assertEqual(len(sent(fake, REFRESH)), count)

    async def test_a_cancelled_caller_does_not_break_off_the_refresh_of_the_gate(self) -> None:
        with server_side() as (fake, _):
            client = AsyncConfidentialClient(fake.url, fake.client_id, SECRET)
            gate = AsyncRefreshGate(client.refresh)
            token = str((await client.login(EMAIL, PASSWORD)).refresh_token)
            fake.hold(REFRESH)
            first = asyncio.create_task(gate.refresh(token))
            await arrived(fake, REFRESH)
            others = [asyncio.create_task(gate.refresh(token)) for _ in range(3)]
            await turns()
            for call in (first, others[0]):
                call.cancel()
            await asyncio.wait([first, others[0]])
            self.assertTrue(first.cancelled() and others[0].cancelled())
            late = asyncio.create_task(gate.refresh(token))
            await turns()
            fake.release(REFRESH)
            results = await soon(asyncio.gather(*others[1:], late))
            self.assertIsInstance(results[0], Tokens)
            self.assertTrue(all(result is results[0] for result in results))
            self.assertIs(await gate.refresh(token), results[0])
            self.assertEqual(len(sent(fake, REFRESH)), 1)

            # Also when the refresh then fails, with nobody left to be told.
            fake.hold(REFRESH)
            fake.fail_next(REFRESH, 503)
            alone = asyncio.create_task(gate.refresh(str(results[0].refresh_token)))
            await arrived(fake, REFRESH, 2)
            alone.cancel()
            await asyncio.wait([alone])
            (running,) = gate._tasks
            fake.release(REFRESH)
            await asyncio.wait([running])

    async def test_a_refresh_of_the_gate_that_was_broken_off_leaves_nobody_waiting(self) -> None:
        started = asyncio.Event()

        async def endless(refresh_token: str) -> Tokens:
            started.set()
            await asyncio.sleep(3 * WAIT)
            raise AssertionError("not cancelled")

        for begun in (True, False):
            with self.subTest(begun=begun):
                gate = AsyncRefreshGate(endless)
                calls = [asyncio.create_task(gate.refresh("rt")) for _ in range(3)]
                if begun:
                    await started.wait()
                else:
                    await asyncio.sleep(0)  # the callers have run, and the refresh has not
                for task in list(gate._tasks):
                    task.cancel()
                for error in await soon(asyncio.gather(*calls, return_exceptions=True)):
                    self.assertIsInstance(error, ChabiUnavailableError)
                    self.assertIn("interrupted", str(error))
                self.assertEqual((gate._entries, gate._tasks), ({}, set()))

    async def test_the_gate_remembers_from_the_end_and_forgets_when_told(self) -> None:
        clock = Clock()
        waiting: dict[str, asyncio.Future[Tokens]] = {}

        async def by_hand(refresh_token: str) -> Tokens:
            waiting[refresh_token] = asyncio.get_running_loop().create_future()
            return await waiting[refresh_token]

        gate = AsyncRefreshGate(by_hand, now=clock)
        slow = asyncio.create_task(gate.refresh("slow"))
        await turns()
        clock.t += 100
        quick = asyncio.create_task(gate.refresh("quick"))
        await turns()
        waiting["quick"].set_result(tokens_of("quick"))
        await quick
        clock.t += 20
        waiting["slow"].set_result(tokens_of("slow", "ses_1"))
        await slow
        clock.t += 10  # 30 after the quick one ended, 10 after the slow one
        self.assertEqual(await soon(gate.refresh("slow")), tokens_of("slow", "ses_1"))
        self.assertEqual(len(gate._entries), 1)
        gate.forget("ses_1")
        self.assertEqual(len(gate._entries), 0)

        # Forgotten while it runs: those who wait get the tokens, and nobody after them.
        running = asyncio.create_task(gate.refresh("again"))
        await turns()
        gate.forget("ses_2")
        waiting["again"].set_result(tokens_of("again", "ses_2"))
        self.assertEqual(await running, tokens_of("again", "ses_2"))
        self.assertEqual(len(gate._entries), 0)
        self.assertIs(AsyncRefreshGate(by_hand)._now, time.monotonic)

    async def test_the_raw_token_is_let_go_after_a_failed_refresh_async(self) -> None:
        class Raw(str):
            """A token that can be looked for."""

        class Foreign(Exception):
            """An error of the application's own refresh function."""

        async def foreign(refresh_token: str) -> Tokens:
            await asyncio.sleep(0)
            raise Foreign

        async def nothing(refresh_token: str) -> Any:
            return None

        async def unavailable(refresh_token: str) -> Tokens:
            await asyncio.sleep(0)
            raise ChabiUnavailableError("unavailable")

        async def ask(gate: AsyncRefreshGate, token: str) -> None:
            with contextlib.suppress(ChabiApiError, ChabiUnavailableError, Foreign, TypeError):
                await gate.refresh(token)

        gc.collect()
        gc.disable()
        try:
            for call in (foreign, nothing, unavailable):
                with self.subTest(call=call.__name__):
                    gate = AsyncRefreshGate(call)
                    tokens = [Raw("rt_raw"), Raw("rt_raw")]
                    traces = [weakref.ref(token) for token in tokens]
                    await asyncio.gather(*(ask(gate, token) for token in tokens))
                    del tokens
                    await turns()
                    self.assertEqual([trace() for trace in traces], [None, None])
        finally:
            gc.enable()


class AsyncVerifierTest(AioCase):
    async def refuse(self, verifier: AsyncVerifier, token: str, reason: str) -> None:
        with self.assertRaises(TokenError) as caught:
            await verifier.verify(token)
        self.assertEqual((caught.exception.code, caught.exception.reason), ("invalid_token", reason))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    async def unavailable(self, verifier: AsyncVerifier, token: str) -> None:
        with self.assertRaises(KeysUnavailableError) as caught:
            await verifier.verify(token)
        self.assertEqual(caught.exception.status, 503)
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    async def idle(self, verifier: AsyncVerifier) -> None:
        while (fetch := verifier._cache._current) is not None:
            assert fetch.task is not None
            await asyncio.wait([fetch.task])

    async def test_a_valid_access_token_verifies_and_its_claims_are_read_async(self) -> None:
        with FakeChabi() as fake:
            verifier = AsyncVerifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token(roles=["admin"], permissions=["orders:read"])
            claims = await verifier.verify(token)
            self.assertEqual((claims.iss, claims.sub, claims.sid), (fake.issuer, "usr_1", "ses_1"))
            self.assertEqual((claims.roles, claims.permissions), (("admin",), ("orders:read",)))
            self.assertEqual(dict(claims.raw), payload_of(token))
            self.assertEqual(await verifier.authenticate(f"Bearer {token}"), claims)
            for header in (None, "", "Basic abc", token):
                with self.assertRaises(TokenError) as caught:
                    await verifier.authenticate(header)
                self.assertEqual(caught.exception.code, "missing_token")
            with self.assertRaises(TokenError) as caught:
                await verifier.verify(fake.sign_access_token(exp=int(time.time()) - 10))
            self.assertEqual(caught.exception.code, "token_expired")
            self.assertEqual(fake.jwks.fetches, 1)
        with self.assertRaises(ValueError):
            AsyncVerifier("http://id.example.com", "app_test")
        with self.assertRaises(ValueError):
            AsyncVerifier("https://id.example.com", "")

    async def test_only_the_three_rsa_algorithms_are_accepted_async(self) -> None:
        with FakeChabi() as fake:
            payload, kid = payload_of(fake.sign_access_token()), fake.jwks.kid
            pem = fake.jwks.private_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            signed = f"{b64(as_bytes({'alg': 'HS256', 'typ': 'JWT', 'kid': kid}))}.{b64(as_bytes(payload))}"
            hs256 = f"{signed}.{b64(hmac.new(pem, signed.encode(), hashlib.sha256).digest())}"
            verifier = AsyncVerifier(fake.issuer, fake.client_id)
            await self.refuse(verifier, hs256, "algorithm")
            for alg in ("none", "PS256", "ES256", "rs256", "", None, "HS512"):
                token = compact({"alg": alg, "typ": "JWT", "kid": kid}, payload, b"junk" * 64)
                await self.refuse(verifier, token, "algorithm")
            self.assertEqual(fake.jwks.fetches, 0, "settled before the keys are asked for")
            for alg in ("RS256", "RS384", "RS512"):
                self.assertEqual((await verifier.verify(fake.sign_access_token(alg=alg))).sub, "usr_1")

    async def test_an_id_token_is_not_an_access_token_async(self) -> None:
        with FakeChabi() as fake:
            verifier = AsyncVerifier(fake.issuer, fake.client_id)
            await self.refuse(verifier, fake.sign_id_token(), "token_use")
            await self.refuse(verifier, fake.sign_access_token(token_use=None), "token_use")
            await self.refuse(verifier, fake.sign_access_token(iss="https://evil.example"), "iss")
            await self.refuse(verifier, fake.sign_access_token(aud=["app_other"]), "aud")

    async def test_concurrent_verifications_share_one_jwks_fetch_async(self) -> None:
        with FakeChabi() as fake:
            verifier = AsyncVerifier(fake.issuer, fake.client_id)
            token = fake.sign_access_token()
            fake.jwks.stall(True)
            calls = [asyncio.create_task(verifier.verify(token)) for _ in range(20)]
            await asyncio.sleep(0.1)
            # The caller that started the fetch can go: the others still get its answer.
            calls[0].cancel()
            await turns()
            self.assertFalse(any(call.done() for call in calls[1:]))
            fake.jwks.stall(False)
            claims = await asyncio.gather(*calls[1:])
            self.assertEqual({one.sub for one in claims}, {"usr_1"})
            self.assertEqual(fake.jwks.fetches, 1)

    async def test_made_up_key_ids_cannot_hammer_the_jwks_endpoint_async(self) -> None:
        with FakeChabi() as fake:
            clock = Clock()
            start = clock.t
            verifier = AsyncVerifier(fake.issuer, fake.client_id, now=clock)
            await verifier.verify(fake.sign_access_token())
            for i in range(30):
                clock.t = start + i * 0.99
                await self.refuse(verifier, fake.sign_access_token(kid=f"made-up-{i}"), "unknown key")
            self.assertEqual(fake.jwks.fetches, 1)
            clock.t = start + 30
            await self.refuse(verifier, fake.sign_access_token(kid="made-up"), "unknown key")
            self.assertEqual(fake.jwks.fetches, 2)
            # A fetch that fails counts the same as one that works.
            fake.jwks.fail(True)
            clock.t = start + 60
            for i in range(10):
                await self.unavailable(verifier, fake.sign_access_token(kid=f"again-{i}"))
            self.assertEqual(fake.jwks.fetches, 3)

    async def test_an_outage_does_not_turn_valid_tokens_into_invalid_ones_async(self) -> None:
        with FakeChabi() as fake:
            token = fake.sign_access_token()
            clock = Clock()
            verifier = AsyncVerifier(fake.issuer, fake.client_id, stale_wait=0.02, now=clock)
            fake.jwks.fail(True)
            for _ in range(2):
                await self.unavailable(verifier, token)
            fake.jwks.fail(False)
            await verifier.verify(token)
            fetched = fake.jwks.fetches
            fake.jwks.fail(True)
            for step in (301, 31, 3600):
                clock.t += step
                self.assertEqual((await verifier.verify(token)).sub, "usr_1")
                await self.idle(verifier)
            self.assertEqual(fake.jwks.fetches, fetched + 3)
            clock.t += 1
            await self.unavailable(verifier, fake.sign_access_token(kid="made-up"))
            fake.jwks.fail(False)
            clock.t += 31
            await self.refuse(verifier, fake.sign_access_token(kid="made-up"), "unknown key")

    async def test_a_stale_key_waits_only_briefly_for_a_slow_fetch_async(self) -> None:
        with FakeChabi() as fake:
            token, clock = fake.sign_access_token(), Clock()
            verifier = AsyncVerifier(fake.issuer, fake.client_id, stale_wait=0.05, now=clock)
            await verifier.verify(token)
            clock.t += 301
            fake.jwks.stall(True)
            began = time.monotonic()
            await verifier.verify(token)
            self.assertGreater(time.monotonic() - began, 0.04)
            self.assertLess(time.monotonic() - began, 2, "less than the fetch can take")
            # Counted from the start of the fetch: the next callers do not wait again.
            began = time.monotonic()
            for _ in range(20):
                await verifier.verify(token)
            self.assertLess(time.monotonic() - began, 0.5)
            fake.jwks.stall(False)
            await self.idle(verifier)
            self.assertEqual(fake.jwks.fetches, 2)

    async def test_a_fetch_ends_at_its_time_limit_or_when_it_is_cancelled(self) -> None:
        async def trickling(*_: Any, **__: Any) -> Response:
            await asyncio.sleep(3 * WAIT)
            raise AssertionError("not cancelled")

        with FakeChabi() as fake:
            token = fake.sign_access_token()
            verifier = AsyncVerifier(fake.issuer, fake.client_id, timeout=0.05)
            with mock.patch("chabi.aio._send", trickling):
                await soon(self.unavailable(verifier, token))
                verifier = AsyncVerifier(fake.issuer, fake.client_id)  # with time enough
                for begun in (True, False):
                    call = asyncio.create_task(self.unavailable(verifier, token))
                    await turns(5 if begun else 1)
                    fetch = verifier._cache._current
                    assert fetch is not None and fetch.task is not None
                    fetch.task.cancel()
                    await soon(call)
            self.assertEqual((await verifier.verify(token)).sub, "usr_1")


if __name__ == "__main__":
    unittest.main()
