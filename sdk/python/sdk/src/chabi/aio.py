"""The clients, the session, the refresh gate and the verifier for ``asyncio``.

The same classes as the blocking ones, with ``Async`` before the name, the same arguments
and the same rules; what is said there holds here, and only what differs is said again. Every
method that sends something or waits is a coroutine. All of it is for one event loop: an
object that was used in one must not be used in another.

It needs ``httpx``, which the extra ``async`` of the package brings. ``httpx`` logs the method
and the URL of every request at the level INFO, under the name ``httpx``.

New, not independently reviewed, not published yet.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import os
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractAsyncContextManager
from functools import partial
from typing import Any, AsyncGenerator, Awaitable, Callable, Coroutine, Mapping, Protocol, Sequence, TypeVar, cast

try:
    import httpx
except ImportError as missing:
    raise ImportError("chabi.aio needs httpx: install the async extra of chabi-sdk") from missing

from . import _ops
from ._http import (
    BaseUrl,
    TransportFailure,
    answer_to,
    check_outgoing,
    failure_of,
    is_redirect,
    place_of,
    proxy_for,
    redirected,
    unanswered,
    wire_headers,
)
from ._wire import MAX_BODY_BYTES, Request, Response
from .client import ConfidentialRules, PublicRules
from .errors import ChabiError
from .jwks import CacheState, key_set_of, key_set_request
from .pkce import Pkce, create_pkce, random_token
from .session import GateRules, SessionRules, Shared, Steps, check_session_id, steps_ended
from .types import (
    Authorization,
    FieldValue,
    Forwarded,
    Group,
    Introspection,
    Invitation,
    InvitationInfo,
    Profile,
    Role,
    SentInvitation,
    SignUpField,
    Tokens,
    TotpSetup,
    User,
)
from .verify import Claims, VerifierRules, need_bearer

__all__ = [
    "AsyncConfidentialClient",
    "AsyncMemoryTokenStore",
    "AsyncPublicClient",
    "AsyncRefreshGate",
    "AsyncSession",
    "AsyncSessionApi",
    "AsyncTokenStore",
    "AsyncTransport",
    "AsyncVerifier",
    "HttpxTransport",
]

_T = TypeVar("_T")

AsyncTransport = Callable[[Request], Awaitable[Response]]


# -- sending --------------------------------------------------------------


_pool: ThreadPoolExecutor
"""Threads of our own for what blocks before a request. The loop's default pool is the
application's: full of calls that wait for the loop, it would never run ours."""

_tls_lock: threading.Lock
"""``lru_cache`` alone lets first calls that come together each build a context."""


def _own_threads() -> None:
    global _pool, _tls_lock
    _pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="chabi-aio")
    _tls_lock = threading.Lock()


_own_threads()
# A forked process has none of the pool's threads, and nobody to let go of the lock.
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_own_threads)


@functools.lru_cache(maxsize=None)
def _tls() -> ssl.SSLContext:
    # The system's certificates, as for `urllib`. httpx would take those of a package. Reading
    # them takes a while, so they are read once.
    return ssl.create_default_context()


def _prepare(url: str) -> tuple[ssl.SSLContext, str | None]:
    """What a client of our own needs that can block: the certificates and the proxy.

    For a thread of its own. It makes nothing that has to be closed, so a caller that is
    cancelled meanwhile leaves nothing behind.
    """
    with _tls_lock:
        context = _tls()
    # On some systems and versions of Python the proxy rules look the host up.
    return context, proxy_for(url)


async def _send(
    url: str,
    request: Request,
    timeout: float,
    *,
    where: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> Response:
    """As ``_http.send``, with ``httpx``: over a connection of its own, or with the given ``client``."""
    check_outgoing(url, request)
    failure: TransportFailure | None = None
    status = 0
    headers: dict[str, str] = {}
    body = bytearray()
    try:
        async with contextlib.AsyncExitStack() as stack:
            if client is None:
                # Not kept: a kept connection can be closed by the other side just as the next
                # request goes out, and nobody could say whether that one arrived.
                # Without trust_env httpx reads neither .netrc nor the proxies of the environment.
                # Bounded: nothing has been sent yet, so giving up is safe.
                preparing = asyncio.get_running_loop().run_in_executor(_pool, _prepare, url)
                # Not `wait_for`: that of Python 3.10 swallows a cancel which arrives as
                # `preparing` ends, and the request would be sent.
                try:
                    await asyncio.wait([preparing], timeout=timeout)
                    if not preparing.done():
                        raise asyncio.TimeoutError
                finally:
                    preparing.cancel()  # nothing to it when it has ended
                context, proxy = preparing.result()
                client = await stack.enter_async_context(
                    httpx.AsyncClient(verify=context, trust_env=False, proxy=proxy)
                )
            # Made here and not by the client, whose own headers and cookies stay out of it.
            outgoing = httpx.Request(
                request.method,
                url,
                headers=wire_headers(request),
                content=request.body,
                extensions={"timeout": httpx.Timeout(timeout).as_dict()},
            )
            answer = await client.send(outgoing, stream=True, auth=None, follow_redirects=False)
            stack.push_async_callback(answer.aclose)
            status = answer.status_code
            if not is_redirect(status):
                headers = {
                    name.decode("latin-1").lower(): value.decode("latin-1")
                    for name, value in answer.headers.raw
                }
                parts = cast(AsyncGenerator[bytes, None], answer.aiter_raw())
                async with contextlib.aclosing(parts):
                    async for part in parts:
                        body += part
                        if len(body) > MAX_BODY_BYTES:
                            break
    except Exception as error:  # noqa: BLE001
        failure = failure_of(error)
    if failure is not None:
        raise unanswered(place_of(request, where), failure)
    if is_redirect(status):
        raise redirected(place_of(request, where))
    return Response(status, headers, bytes(body[: MAX_BODY_BYTES + 1]))


async def _exchange(transport: AsyncTransport, request: Request) -> Response:
    """As ``_http.exchange``."""
    try:
        given = await transport(request)
    except ChabiError:
        raise
    except Exception as error:  # noqa: BLE001
        failure = failure_of(error)
    else:
        return answer_to(request, given)
    raise unanswered(place_of(request), failure)


class HttpxTransport(BaseUrl):
    """Sends requests to one Chabi with ``httpx``. ``origin`` is its scheme, host and port.

    By default every request has a connection of its own, with the certificates and the proxy
    rules of the blocking clients: a proxy from the environment is used for ``https`` only.

    Pass an ``httpx.AsyncClient`` as ``client`` to share its connections. Its certificates and
    its proxies are then used, also for plain ``http``, and it is not closed here. Its headers,
    cookies, ``auth`` and time limits are not used, and no redirect is followed, whatever it says.

    Host names are looked up on the event loop's default thread pool, as ``httpx`` does it.
    While all of its threads are busy, a request to a name ends as ``unavailable`` after
    ``timeout``.
    """

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(base_url, timeout=timeout, allow_insecure_http=allow_insecure_http)
        if client is not None and not isinstance(client, httpx.AsyncClient):
            raise TypeError("client must be an httpx.AsyncClient")
        self._client = client

    async def __call__(self, request: Request) -> Response:
        return await _send(self._url(request), request, self._timeout, client=self._client)


# -- the clients ----------------------------------------------------------


class AsyncPublicClient(PublicRules):
    """``PublicClient`` for ``asyncio``. A ``transport`` is a coroutine function here."""

    def __init__(
        self,
        base_url: str,
        client_id: str,
        *,
        issuer: str | None = None,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        transport: AsyncTransport | None = None,
    ) -> None:
        super().__init__(
            base_url, client_id, issuer=issuer, timeout=timeout, allow_insecure_http=allow_insecure_http
        )
        self._transport: AsyncTransport = (
            HttpxTransport(base_url, timeout=timeout, allow_insecure_http=allow_insecure_http)
            if transport is None
            else transport
        )

    async def _send(self, request: Request) -> Response:
        return await _exchange(self._transport, request)

    async def register(
        self,
        email: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
    ) -> User:
        """Makes an account."""
        return _ops.read_register(
            await self._send(_ops.build_register(self._identify, email, password, name, fields))
        )

    async def inspect_invitation(self, token: str) -> InvitationInfo:
        """What an invitation is for, as ``PublicClient.inspect_invitation``."""
        request = _ops.build_inspect_invitation(self._identify, token)
        return _ops.read_inspect_invitation(await self._send(request))

    async def accept_invitation(
        self,
        token: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
    ) -> User:
        """Makes the account of an invitation, as ``PublicClient.accept_invitation``."""
        request = _ops.build_accept_invitation(self._identify, token, password, name, fields)
        return _ops.read_accept_invitation(await self._send(request))

    async def login(self, email: str, password: str, *, device_token: str | None = None) -> Tokens:
        """Signs a user in. Raises ``MfaRequiredError`` for a user with MFA: finish with ``login_mfa``.

        Raises ``MfaEnrollmentRequiredError`` when the tenant requires MFA and the user has none:
        see ``begin_mfa_enrollment``.
        """
        request = _ops.build_login(self._identify, email, password, device_token=device_token)
        return _ops.read_login(await self._send(request), time.time())

    async def login_mfa(
        self,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        *,
        enrollment_token: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
    ) -> Tokens:
        """The second step of ``login``, as ``PublicClient.login_mfa``."""
        request = _ops.build_login_mfa(
            self._identify,
            mfa_token,
            mfa_code,
            enrollment_token=enrollment_token,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_login_mfa(await self._send(request), time.time())

    async def begin_mfa_enrollment(self, enrollment_token: str) -> TotpSetup:
        """Starts setting up MFA at sign-in, as ``PublicClient.begin_mfa_enrollment``."""
        request = _ops.build_enroll(self._identify, enrollment_token)
        return _ops.read_enroll(await self._send(request))

    async def refresh(self, refresh_token: str) -> Tokens:
        """Uses a refresh token, once: the answer holds the next one.

        A second use of the same token ends the session, so this call is never repeated by
        itself, and an application must not repeat it either. Do not cancel it: Chabi may have
        used the token already, and the next one is lost. ``AsyncSession`` and
        ``AsyncRefreshGate`` see to both.
        """
        request = _ops.build_refresh(self._identify, refresh_token)
        return _ops.read_refresh(await self._send(request), time.time())

    async def logout(self, refresh_token: str) -> None:
        """Ends the session of a refresh token."""
        _ops.read_logout(await self._send(_ops.build_logout(self._identify, refresh_token)))

    async def profile(self, access_token: str) -> Profile:
        """The user of an access token, with roles and permissions."""
        return _ops.read_profile(await self._send(_ops.build_profile(access_token)))

    async def update_profile(
        self,
        access_token: str,
        *,
        name: str | None = None,
        fields: Mapping[str, FieldValue | None] | None = None,
    ) -> Profile:
        """Changes what the user of an access token may change, as ``PublicClient.update_profile``."""
        request = _ops.build_update_profile(access_token, name, fields)
        return _ops.read_profile(await self._send(request))

    async def sign_up_fields(self) -> list[SignUpField]:
        """The custom fields that a sign-up form asks for, as ``PublicClient.sign_up_fields``."""
        return _ops.read_sign_up_fields(await self._send(_ops.build_sign_up_fields(self._identify)))

    async def authorize(
        self,
        redirect_uri: str,
        pkce: Pkce,
        *,
        email: str | None = None,
        password: str | None = None,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        enrollment_token: str | None = None,
        scope: str | None = None,
        nonce: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
    ) -> Authorization:
        """Asks for an authorization code, as ``PublicClient.authorize``."""
        state = random_token()
        request = _ops.build_authorize(
            self._client_id,
            state,
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            nonce=nonce,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_authorize(await self._send(request), state, self._issuer)

    async def exchange_code(self, code: str, redirect_uri: str, verifier: str) -> Tokens:
        """Exchanges an authorization code, once, for tokens, as ``PublicClient.exchange_code``."""
        request = _ops.build_exchange_code(self._identify, code, redirect_uri, verifier)
        return _ops.read_exchange_code(await self._send(request), time.time())

    async def sign_in_with_pkce(
        self,
        redirect_uri: str,
        *,
        email: str | None = None,
        password: str | None = None,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        enrollment_token: str | None = None,
        scope: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
    ) -> Tokens:
        """``authorize`` and ``exchange_code`` in one call, as ``PublicClient.sign_in_with_pkce``."""
        pkce = create_pkce()
        authorization = await self.authorize(
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            device_token=device_token,
            remember_device=remember_device,
        )
        tokens = await self.exchange_code(authorization.code, redirect_uri, pkce.verifier)
        return _ops.with_authorization(tokens, authorization)

    async def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        bearer: str | None = None,
        identify: bool = True,
    ) -> Any:
        """Any other route that answers in Chabi's envelope, as ``PublicClient.request``."""
        return _ops.read_request(await self._send(self._other(method, path, body, bearer, identify)))

    def session(
        self,
        *,
        store: AsyncTokenStore | None = None,
        refresh_skew: float = 30.0,
        allowed_origins: Sequence[str] | None = None,
        lock: AbstractAsyncContextManager[Any] | None = None,
        now: Callable[[], float] = time.time,
    ) -> AsyncSession:
        """A session that refreshes and signs out through this client, as ``PublicClient.session``.

        Its ``fetch`` has connections of its own, also when the client has a transport of its own.
        """
        return AsyncSession(
            self,
            store=store,
            refresh_skew=refresh_skew,
            allowed_origins=(self.origin,) if allowed_origins is None else allowed_origins,
            lock=lock,
            timeout=self._timeout,
            allow_insecure_http=self._allow_insecure_http,
            now=now,
        )


class AsyncConfidentialClient(ConfidentialRules):
    """``ConfidentialClient`` for ``asyncio``. A ``transport`` is a coroutine function here."""

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        *,
        issuer: str | None = None,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        transport: AsyncTransport | None = None,
    ) -> None:
        super().__init__(
            base_url,
            client_id,
            client_secret,
            issuer=issuer,
            timeout=timeout,
            allow_insecure_http=allow_insecure_http,
        )
        self._transport: AsyncTransport = (
            HttpxTransport(base_url, timeout=timeout, allow_insecure_http=allow_insecure_http)
            if transport is None
            else transport
        )

    async def _send(self, request: Request, forwarded: Forwarded | None = None) -> Response:
        return await _exchange(self._transport, self._made_for(request, forwarded))

    async def register(
        self,
        email: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
        forwarded: Forwarded | None = None,
    ) -> User:
        """Makes an account."""
        request = _ops.build_register(self._identify, email, password, name, fields)
        return _ops.read_register(await self._send(request, forwarded))

    async def inspect_invitation(self, token: str, *, forwarded: Forwarded | None = None) -> InvitationInfo:
        """What an invitation is for, as ``PublicClient.inspect_invitation``."""
        request = _ops.build_inspect_invitation(self._identify, token)
        return _ops.read_inspect_invitation(await self._send(request, forwarded))

    async def accept_invitation(
        self,
        token: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
        forwarded: Forwarded | None = None,
    ) -> User:
        """Makes the account of an invitation, as ``PublicClient.accept_invitation``."""
        request = _ops.build_accept_invitation(self._identify, token, password, name, fields)
        return _ops.read_accept_invitation(await self._send(request, forwarded))

    async def login(
        self,
        email: str,
        password: str,
        *,
        device_token: str | None = None,
        forwarded: Forwarded | None = None,
    ) -> Tokens:
        """Signs a user in. Raises ``MfaRequiredError`` for a user with MFA: finish with ``login_mfa``.

        Raises ``MfaEnrollmentRequiredError`` when the tenant requires MFA and the user has none:
        see ``begin_mfa_enrollment``.
        """
        request = _ops.build_login(self._identify, email, password, device_token=device_token)
        return _ops.read_login(await self._send(request, forwarded), time.time())

    async def login_mfa(
        self,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        *,
        enrollment_token: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> Tokens:
        """The second step of ``login``, as ``ConfidentialClient.login_mfa``."""
        request = _ops.build_login_mfa(
            self._identify,
            mfa_token,
            mfa_code,
            enrollment_token=enrollment_token,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_login_mfa(await self._send(request, forwarded), time.time())

    async def begin_mfa_enrollment(
        self, enrollment_token: str, *, forwarded: Forwarded | None = None
    ) -> TotpSetup:
        """Starts setting up MFA at sign-in, as ``ConfidentialClient.begin_mfa_enrollment``."""
        request = _ops.build_enroll(self._identify, enrollment_token)
        return _ops.read_enroll(await self._send(request, forwarded))

    async def refresh(self, refresh_token: str, *, forwarded: Forwarded | None = None) -> Tokens:
        """Uses a refresh token, once: the answer holds the next one.

        A second use of the same token ends the session, so this call is never repeated by
        itself, and an application must not repeat it either. Do not cancel it: Chabi may have
        used the token already, and the next one is lost. ``AsyncRefreshGate`` sees to both.
        """
        request = _ops.build_refresh(self._identify, refresh_token)
        return _ops.read_refresh(await self._send(request, forwarded), time.time())

    async def logout(self, refresh_token: str, *, forwarded: Forwarded | None = None) -> None:
        """Ends the session of a refresh token."""
        _ops.read_logout(await self._send(_ops.build_logout(self._identify, refresh_token), forwarded))

    async def profile(self, access_token: str, *, forwarded: Forwarded | None = None) -> Profile:
        """The user of an access token, with roles and permissions."""
        return _ops.read_profile(await self._send(_ops.build_profile(access_token), forwarded))

    async def update_profile(
        self,
        access_token: str,
        *,
        name: str | None = None,
        fields: Mapping[str, FieldValue | None] | None = None,
        forwarded: Forwarded | None = None,
    ) -> Profile:
        """Changes what the user of an access token may change, as ``ConfidentialClient.update_profile``."""
        request = _ops.build_update_profile(access_token, name, fields)
        return _ops.read_profile(await self._send(request, forwarded))

    async def sign_up_fields(self, *, forwarded: Forwarded | None = None) -> list[SignUpField]:
        """The custom fields that a sign-up form asks for, as ``ConfidentialClient.sign_up_fields``."""
        return _ops.read_sign_up_fields(await self._send(_ops.build_sign_up_fields(self._identify), forwarded))

    async def authorize(
        self,
        redirect_uri: str,
        pkce: Pkce,
        *,
        email: str | None = None,
        password: str | None = None,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        enrollment_token: str | None = None,
        scope: str | None = None,
        nonce: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> Authorization:
        """Asks for an authorization code, as ``ConfidentialClient.authorize``: without the secret."""
        state = random_token()
        request = _ops.build_authorize(
            self._client_id,
            state,
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            nonce=nonce,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_authorize(await self._send(request, forwarded), state, self._issuer)

    async def exchange_code(
        self, code: str, redirect_uri: str, verifier: str, *, forwarded: Forwarded | None = None
    ) -> Tokens:
        """Exchanges an authorization code, once, for tokens, as ``ConfidentialClient.exchange_code``."""
        request = _ops.build_exchange_code(self._identify, code, redirect_uri, verifier)
        return _ops.read_exchange_code(await self._send(request, forwarded), time.time())

    async def sign_in_with_pkce(
        self,
        redirect_uri: str,
        *,
        email: str | None = None,
        password: str | None = None,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        enrollment_token: str | None = None,
        scope: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> Tokens:
        """``authorize`` and ``exchange_code`` in one call. The secret goes with the exchange only."""
        pkce = create_pkce()
        authorization = await self.authorize(
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            device_token=device_token,
            remember_device=remember_device,
            forwarded=forwarded,
        )
        tokens = await self.exchange_code(
            authorization.code, redirect_uri, pkce.verifier, forwarded=forwarded
        )
        return _ops.with_authorization(tokens, authorization)

    async def introspect(self, token: str) -> Introspection:
        """What Chabi says about an access token now, as ``ConfidentialClient.introspect``.

        ``active`` alone does not say that the token was made for this application: compare
        ``client_id``.
        """
        return _ops.read_introspect(await self._send(_ops.build_introspect(self._identify, token)))

    async def client_credentials(self) -> Tokens:
        """An access token of the application itself: no user and no refresh token.

        It carries roles and permissions only if a tenant administrator gave the application
        roles. The verifiers and the permission checks accept it when its audience is theirs,
        so a handler that needs a user must check for one: such a token has no ``sid`` and its
        ``sub`` equals the client ID.
        """
        request = _ops.build_client_credentials(self._identify)
        return _ops.read_client_credentials(await self._send(request), time.time())

    async def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        bearer: str | None = None,
        identify: bool = True,
        forwarded: Forwarded | None = None,
    ) -> Any:
        """Any other route that answers in Chabi's envelope, as ``ConfidentialClient.request``."""
        request = self._other(method, path, body, bearer, identify)
        return _ops.read_request(await self._send(request, forwarded))

    # -- groups, for an administrator of the tenant --

    async def create_group(
        self,
        bearer: str,
        tenant_id: str,
        name: str,
        description: str | None = None,
        *,
        forwarded: Forwarded | None = None,
    ) -> Group:
        """As ``ConfidentialClient.create_group``."""
        body = _ops.group_body(_ops.need(name, "name"), description)
        request = self._manage(_ops.CREATE_GROUP, bearer, {"tenant_id": tenant_id}, body)
        return _ops.read_group(await self._send(request, forwarded))

    async def list_groups(
        self,
        bearer: str,
        tenant_id: str,
        limit: int | None = None,
        offset: int | None = None,
        *,
        forwarded: Forwarded | None = None,
    ) -> list[Group]:
        """As ``ConfidentialClient.list_groups``."""
        page = {"limit": limit, "offset": offset}
        request = self._manage(_ops.LIST_GROUPS, bearer, {"tenant_id": tenant_id}, page=page)
        return _ops.read_groups(await self._send(request, forwarded))

    async def get_group(
        self, bearer: str, tenant_id: str, group_id: str, *, forwarded: Forwarded | None = None
    ) -> Group:
        """As ``ConfidentialClient.get_group``."""
        request = self._manage(_ops.GET_GROUP, bearer, {"tenant_id": tenant_id, "group_id": group_id})
        return _ops.read_group(await self._send(request, forwarded))

    async def update_group(
        self,
        bearer: str,
        tenant_id: str,
        group_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        forwarded: Forwarded | None = None,
    ) -> Group:
        """As ``ConfidentialClient.update_group``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id}
        request = self._manage(_ops.UPDATE_GROUP, bearer, ids, _ops.group_body(name, description))
        return _ops.read_group(await self._send(request, forwarded))

    async def delete_group(
        self, bearer: str, tenant_id: str, group_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """As ``ConfidentialClient.delete_group``."""
        request = self._manage(_ops.DELETE_GROUP, bearer, {"tenant_id": tenant_id, "group_id": group_id})
        _ops.read_nothing(await self._send(request, forwarded))

    async def list_group_roles(
        self, bearer: str, tenant_id: str, group_id: str, *, forwarded: Forwarded | None = None
    ) -> list[Role]:
        """As ``ConfidentialClient.list_group_roles``."""
        request = self._manage(_ops.LIST_GROUP_ROLES, bearer, {"tenant_id": tenant_id, "group_id": group_id})
        return _ops.read_roles(await self._send(request, forwarded))

    async def assign_group_role(
        self, bearer: str, tenant_id: str, group_id: str, role_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """As ``ConfidentialClient.assign_group_role``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id, "role_id": role_id}
        _ops.read_nothing(await self._send(self._manage(_ops.ASSIGN_GROUP_ROLE, bearer, ids), forwarded))

    async def unassign_group_role(
        self, bearer: str, tenant_id: str, group_id: str, role_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """As ``ConfidentialClient.unassign_group_role``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id, "role_id": role_id}
        _ops.read_nothing(await self._send(self._manage(_ops.UNASSIGN_GROUP_ROLE, bearer, ids), forwarded))

    async def list_group_members(
        self,
        bearer: str,
        tenant_id: str,
        group_id: str,
        limit: int | None = None,
        offset: int | None = None,
        *,
        forwarded: Forwarded | None = None,
    ) -> list[User]:
        """As ``ConfidentialClient.list_group_members``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id}
        request = self._manage(_ops.LIST_GROUP_MEMBERS, bearer, ids, page={"limit": limit, "offset": offset})
        return _ops.read_members(await self._send(request, forwarded))

    async def add_group_member(
        self, bearer: str, tenant_id: str, group_id: str, user_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """As ``ConfidentialClient.add_group_member``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id, "user_id": user_id}
        _ops.read_nothing(await self._send(self._manage(_ops.ADD_GROUP_MEMBER, bearer, ids), forwarded))

    async def remove_group_member(
        self, bearer: str, tenant_id: str, group_id: str, user_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """As ``ConfidentialClient.remove_group_member``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id, "user_id": user_id}
        _ops.read_nothing(await self._send(self._manage(_ops.REMOVE_GROUP_MEMBER, bearer, ids), forwarded))

    async def list_user_groups(
        self, bearer: str, tenant_id: str, user_id: str, *, forwarded: Forwarded | None = None
    ) -> list[Group]:
        """As ``ConfidentialClient.list_user_groups``."""
        request = self._manage(_ops.LIST_USER_GROUPS, bearer, {"tenant_id": tenant_id, "user_id": user_id})
        return _ops.read_groups(await self._send(request, forwarded))

    # -- invitations, for an administrator of the tenant --

    async def create_invitation(
        self,
        bearer: str,
        tenant_id: str,
        email: str,
        *,
        name: str | None = None,
        role_ids: Sequence[str] | None = None,
        group_ids: Sequence[str] | None = None,
        fields: Mapping[str, FieldValue | None] | None = None,
        expires_in_seconds: int | None = None,
        send_email: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> SentInvitation:
        """As ``ConfidentialClient.create_invitation``."""
        body = _ops.invitation_body(
            email,
            name=name,
            role_ids=role_ids,
            group_ids=group_ids,
            fields=fields,
            expires_in_seconds=expires_in_seconds,
            send_email=send_email,
        )
        request = self._manage(_ops.CREATE_INVITATION, bearer, {"tenant_id": tenant_id}, body)
        return _ops.read_sent_invitation(await self._send(request, forwarded))

    async def list_invitations(
        self,
        bearer: str,
        tenant_id: str,
        limit: int | None = None,
        offset: int | None = None,
        *,
        status: str | None = None,
        forwarded: Forwarded | None = None,
    ) -> list[Invitation]:
        """As ``ConfidentialClient.list_invitations``."""
        page, filters = {"limit": limit, "offset": offset}, {"status": status}
        request = self._manage(
            _ops.LIST_INVITATIONS, bearer, {"tenant_id": tenant_id}, page=page, filters=filters
        )
        return _ops.read_invitations(await self._send(request, forwarded))

    async def get_invitation(
        self, bearer: str, tenant_id: str, invitation_id: str, *, forwarded: Forwarded | None = None
    ) -> Invitation:
        """As ``ConfidentialClient.get_invitation``."""
        ids = {"tenant_id": tenant_id, "invitation_id": invitation_id}
        return _ops.read_invitation(await self._send(self._manage(_ops.GET_INVITATION, bearer, ids), forwarded))

    async def resend_invitation(
        self,
        bearer: str,
        tenant_id: str,
        invitation_id: str,
        *,
        expires_in_seconds: int | None = None,
        send_email: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> SentInvitation:
        """As ``ConfidentialClient.resend_invitation``."""
        ids = {"tenant_id": tenant_id, "invitation_id": invitation_id}
        body = _ops.invitation_sending(expires_in_seconds, send_email)
        request = self._manage(_ops.RESEND_INVITATION, bearer, ids, body)
        return _ops.read_sent_invitation(await self._send(request, forwarded))

    async def revoke_invitation(
        self, bearer: str, tenant_id: str, invitation_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """As ``ConfidentialClient.revoke_invitation``."""
        ids = {"tenant_id": tenant_id, "invitation_id": invitation_id}
        _ops.read_nothing(await self._send(self._manage(_ops.REVOKE_INVITATION, bearer, ids), forwarded))


# -- the session of one user ----------------------------------------------


class AsyncTokenStore(Protocol):
    """What keeps one session's refresh token. It never gets an access token."""

    async def load(self) -> str | None:
        """The kept refresh token, or ``None`` when there is none."""
        ...

    async def save(self, refresh_token: str) -> None:
        """Keeps this refresh token in place of the one before."""
        ...

    async def clear(self) -> None:
        """Forgets the refresh token."""
        ...


class AsyncMemoryTokenStore(AsyncTokenStore):
    """A store in memory: it is gone when the process is."""

    def __init__(self) -> None:
        self._kept: str | None = None

    async def load(self) -> str | None:
        return self._kept

    async def save(self, refresh_token: str) -> None:
        self._kept = refresh_token

    async def clear(self) -> None:
        self._kept = None


class AsyncSessionApi(Protocol):
    """The two calls a session makes. An ``AsyncPublicClient`` is one. Give them a time limit."""

    async def refresh(self, refresh_token: str) -> Tokens: ...

    async def logout(self, refresh_token: str) -> None: ...


async def _take(steps: Steps[_T]) -> _T:
    """As ``session.run_steps``, but awaits what each call returns."""
    raised: BaseException | None = None
    value: Any = None
    while True:
        try:
            while True:
                if raised is None:
                    call = steps.send(value)
                else:
                    error, raised = raised, None
                    try:
                        call = steps.throw(error)
                    finally:
                        del error
                value = await call()
        except BaseException as error:
            # A cancellation too: the steps are told of it like of any other error.
            if not steps_ended(steps):
                raised = error
            elif isinstance(error, StopIteration):
                return cast(_T, error.value)
            else:
                raise


class AsyncSession(SessionRules):
    """``Session`` for ``asyncio``: the session of one user, for any number of tasks of one event loop.

    ``api``, ``store`` and ``lock`` are the asynchronous kinds: ``lock`` is an asynchronous
    context manager that can be entered again and again, such as an ``asyncio.Lock``.

    A caller that is cancelled does not interrupt what it started: a refresh runs to its end
    and its tokens are saved, and only then can the next caller go on. The same holds for
    ``adopt`` and ``sign_out``. One that is cancelled while it still waits for another call has
    started nothing. A request of ``fetch`` itself is cancelled. When the event loop
    ends meanwhile, a refresh is lost: wait for running calls before that.
    """

    def __init__(
        self,
        api: AsyncSessionApi,
        *,
        store: AsyncTokenStore | None = None,
        refresh_skew: float = 30.0,
        allowed_origins: Sequence[str] = (),
        lock: AbstractAsyncContextManager[Any] | None = None,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        now: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(
            api,
            AsyncMemoryTokenStore() if store is None else store,
            lock,
            ("__aenter__", "__aexit__"),
            refresh_skew=refresh_skew,
            allowed_origins=allowed_origins,
            timeout=timeout,
            allow_insecure_http=allow_insecure_http,
            now=now,
        )
        self._mutex = asyncio.Lock()
        # The event loop alone would not keep it from being collected.
        self._running: asyncio.Task[Any] | None = None

    async def adopt(self, tokens: Tokens) -> None:
        """Starts the session with the tokens of a sign-in, as ``Session.adopt``."""
        await self._exclusive(self._adopting(tokens))

    async def access_token(self, *, rejected: str | None = None) -> str:
        """An access token that is good for a while yet, as ``Session.access_token``."""
        held = await self._current(rejected)
        return cast(str, held.access_token)

    async def has_session(self) -> bool:
        """Whether there is a session to go on with, for example after a restart. Does not ask Chabi."""
        return await self._exclusive(self._asking())

    async def sign_out(self) -> None:
        """Ends the session here first, and then at Chabi, as ``Session.sign_out``."""
        await self._exclusive(self._ending())

    def fetch(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> Coroutine[Any, Any, Response]:
        """Sends a request with the access token, to a URL whose origin is in ``allowed_origins``.

        Await what it returns. As ``Session.fetch``, but a ``body`` without a ``Content-Type``
        header gets none, and a character that does not belong in a URL is percent-encoded.

        The session held at this call, not at the first ``await``, is the one the request is
        sent as: this is a plain function that reads it and returns the coroutine.
        """
        return _take(self._fetching(method, url, headers, body))

    async def _exclusive(self, steps: Steps[_T]) -> _T:
        """Takes the steps alone, to their end, also when the caller is cancelled meanwhile."""
        await self._mutex.acquire()
        task = asyncio.get_running_loop().create_task(_take(steps))
        self._running = task
        # Not the caller, who may be gone by then. It runs also for a task that never started.
        task.add_done_callback(self._ended)
        try:
            return await asyncio.shield(task)
        finally:
            del task  # an error leads to this frame, which must not lead back to it

    def _ended(self, task: asyncio.Task[Any]) -> None:
        self._running = None
        self._mutex.release()
        if not task.cancelled():
            task.exception()  # seen, also when its caller is gone

    async def _current(self, rejected: str | None = None) -> Any:
        return await self._exclusive(self._having(rejected))

    async def _send(self, url: str, request: Request, where: str) -> Response:
        return await _send(url, request, self._timeout, where=where)


# -- the refreshes of many users ------------------------------------------


class AsyncRefreshGate(GateRules):
    """``RefreshGate`` for ``asyncio``: one refresh per refresh token, for the tasks of one event loop.

    ``refresh`` is a coroutine function, such as ``AsyncConfidentialClient(...).refresh``. A
    caller that is cancelled does not interrupt the refresh it started: that one runs to its
    end, for those who wait for it and for those who come with the same token afterwards.

    Several processes, each with an event loop, are several gates: send all requests of a
    session to the same one.
    """

    def __init__(
        self,
        refresh: Callable[..., Awaitable[Tokens]],
        *,
        remember: float = 30.0,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(refresh, remember=remember, now=now)
        # The event loop alone would not keep them from being collected.
        self._tasks: set[asyncio.Task[None]] = set()

    async def refresh(
        self, refresh_token: str, session_id: str | None = None, *, forwarded: Forwarded | None = None
    ) -> Tokens | None:
        """The new tokens for this refresh token, or ``None`` when the user has to sign in again.

        As ``RefreshGate.refresh``: any other failure is raised, to all who waited for it.
        """
        key = self._key(refresh_token, session_id)
        loop = asyncio.get_running_loop()
        mine = Shared(loop.create_future(), session_id)
        shared = self._join(key, mine, forwarded)
        try:
            if shared is mine:
                task = loop.create_task(self._run(key, mine, refresh_token, forwarded))
                self._tasks.add(task)
                task.add_done_callback(partial(self._ended, key, mine))
                del task
            if not shared.outcome.done():
                # Neither raises the outcome's error nor cancels it when this caller is cancelled.
                await asyncio.wait([cast("asyncio.Future[Any]", shared.outcome)])
            return self._answer(shared, shared is mine)
        finally:
            del mine, shared  # see `_answer`

    def forget(self, session_id: str) -> None:
        """Drops what is remembered of a session, as ``RefreshGate.forget``. Not a coroutine."""
        check_session_id(session_id)
        self._forget(session_id)

    async def _run(
        self, key: str, entry: Shared, refresh_token: str, forwarded: Forwarded | None
    ) -> None:
        failure: Exception | None = None
        tokens: object = None
        try:
            tokens = await self._ask(refresh_token, forwarded)
        except Exception as error:  # noqa: BLE001
            failure = error
        try:
            self._settle(key, entry, tokens, failure)
        finally:
            del entry, failure  # the traceback of the failure holds this frame

    def _ended(self, key: str, entry: Shared, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        self._interrupted(key, entry)  # when it was cancelled, or never started
        entry.outcome.exception()  # seen, also when nobody waited to the end


# -- verifying ------------------------------------------------------------


class _Fetch:
    """One fetch of the key set, shared by every task that needs it."""

    def __init__(self, started: float) -> None:
        self.started = started
        self.task: asyncio.Task[None] | None = None


class _AsyncKeyCache:
    """The signing keys of one Chabi, as ``jwks.KeyCache``. A fetch is a task that no caller can cancel."""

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
        self._state = CacheState(cache_ttl)
        self._current: _Fetch | None = None  # the fetch in progress

    async def key(self, kid: str, alg: str) -> Mapping[str, Any] | None:
        """The key published for this pair, or None when the key set has none. As ``KeyCache.key``."""
        now = self._now()
        found = self._state.lookup(kid, alg, now)
        if found.known and self._state.fresh(now):
            return found.key
        loop = asyncio.get_running_loop()
        if found.start_fetch:
            self._start(loop)
        fetch = self._current
        if fetch is not None and fetch.task is not None:
            # Counted from the start of the fetch: only the callers of its first moments wait
            # for it when they have a key. asyncio.wait leaves the fetch running when the time
            # is over and when this caller is cancelled.
            left = fetch.started + self._stale_wait - loop.time() if found.known else None
            await asyncio.wait([fetch.task], timeout=None if left is None else max(left, 0.0))
        return self._state.answer(kid, alg)

    def _start(self, loop: asyncio.AbstractEventLoop) -> None:
        self._current = fetch = _Fetch(loop.time())
        fetch.task = loop.create_task(self._fetch(fetch))
        # For a task that was cancelled before it began. Otherwise the end is recorded already.
        fetch.task.add_done_callback(lambda _: self._end(fetch, None))

    async def _fetch(self, fetch: _Fetch) -> None:
        document: Any = None
        try:
            # The time limit of the request is for each wait, and this one for all of it.
            answer = await asyncio.wait_for(
                _send(self._url, self._request, self._timeout), self._timeout
            )
            document = key_set_of(answer)
        except Exception:  # noqa: BLE001
            pass  # no answer
        finally:
            self._end(fetch, document)

    def _end(self, fetch: _Fetch, document: Any) -> None:
        if self._current is not fetch:
            return
        self._current = None
        if document is None:
            self._state.failed(self._now())
        else:
            self._state.fetched(document, self._now())


class AsyncVerifier(VerifierRules):
    """``Verifier`` for ``asyncio``: verifies access tokens for the tasks of one event loop."""

    def _make_cache(self, url: str, **settings: Any) -> None:
        self._cache = _AsyncKeyCache(url, **settings)

    async def authenticate(self, authorization: str | None) -> Claims:
        """The claims of the access token in an ``Authorization`` header value, as ``Verifier.authenticate``."""
        return await self.verify(need_bearer(authorization))

    async def verify(self, token: str) -> Claims:
        """The claims of ``token`` if it is a valid access token for this service, as ``Verifier.verify``."""
        kid, alg = self._header(token)
        return self._claims(token, await self._cache.key(kid, alg), alg)
