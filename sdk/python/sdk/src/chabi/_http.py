"""The blocking transport: ``urllib`` from the standard library, and nothing else.

Two rules live here. A redirect is never followed: Chabi never redirects, so a
redirect is somebody else answering, and following one would send the password,
the token or the client secret again, to wherever it points. And nothing is sent
over plain HTTP unless the host is this machine or the caller allowed it.
"""

from __future__ import annotations

import http.client
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import IO, Any, Callable

from ._wire import MAX_BODY_BYTES, Request, Response, check_headers, check_path
from .errors import ChabiError, ChabiUnavailableError

Transport = Callable[[Request], Response]

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class TransportFailure(Exception):
    """Why no answer came: the class name of the transport's error and its errno.

    This is the ``__cause__`` of a ``ChabiUnavailableError``. The transport's own
    error is not kept: its message and attributes can quote a header value or bytes
    of the request, and a traceback prints every cause.
    """

    name: str
    errno: int | None

    def __init__(self, name: str, errno: int | None = None) -> None:
        super().__init__(name if errno is None else f"{name} [errno {errno}]")
        self.name = name
        self.errno = errno


def _failure(error: BaseException) -> TransportFailure:
    name = type(error).__name__
    reason = error.reason if isinstance(error, urllib.error.URLError) else None
    if isinstance(reason, BaseException):
        name = f"{name}: {type(reason).__name__}"
        error = reason
    errno = getattr(error, "errno", None)
    return TransportFailure(name, errno if isinstance(errno, int) else None)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follows no redirect: a 3xx answer stays an answer, which ``send`` refuses."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _opener() -> urllib.request.OpenerDirector:
    # Built by hand, not with build_opener: no handler for file:, ftp: or data: URLs.
    director = urllib.request.OpenerDirector()
    # No proxy for plain HTTP, ever. Plain HTTP goes to this machine (or to a host the
    # caller allowed), and urllib does not leave localhost out of HTTP_PROXY by itself:
    # a proxy from the environment would be sent the password or the token in the
    # clear. HTTPS keeps the environment's proxy, which sees only the host name.
    proxies = {
        scheme: proxy
        for scheme, proxy in urllib.request.getproxies().items()
        if scheme == "https"
    }
    for handler in (
        urllib.request.ProxyHandler(proxies),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        _NoRedirect(),
        urllib.request.HTTPErrorProcessor(),
    ):
        director.add_handler(handler)
    return director


# Bound once: the one way a request leaves this module.
_SEND = _opener().open


def _is_loopback(host: str) -> bool:
    return host in _LOOPBACK_HOSTS or host.endswith(".localhost")


def assert_secure_url(url: str, allow_insecure_http: bool, what: str) -> None:
    """Raise ``ValueError`` unless ``url`` is ``https``, or ``http`` to this machine.

    ``allow_insecure_http`` allows ``http`` to any host (a Chabi on an internal
    network). The URL is not quoted in the error: it may hold credentials.
    """
    if not url or "\\" in url or any(ch <= " " or ch == "\x7f" for ch in url):
        raise ValueError(f"{what} is not a valid URL")
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018  (raises ValueError for a port that is not a number)
    except ValueError:
        raise ValueError(f"{what} is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError(f"{what} must be an https URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{what} must not contain a user name or a password")
    if parts.scheme == "http" and not allow_insecure_http and not _is_loopback(host):
        raise ValueError(
            f"{what} must use https: plain http is allowed only for a loopback host "
            "or with allow_insecure_http"
        )


def origin_of(url: str) -> str:
    """The scheme, host and port of a URL that ``assert_secure_url`` accepted, always written the same way."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port is not None and parts.port != (443 if parts.scheme == "https" else 80):
        host = f"{host}:{parts.port}"
    return f"{parts.scheme}://{host}"


def _unknown_end(answer: Any) -> bool:
    """Whether an answer says where it ends in a way that ``http.client`` does not read.

    It would take such an answer to end where the connection does, so a cut one would pass
    for a whole one: a ``Content-Length`` that is not a number, or any ``Transfer-Encoding``
    but ``chunked`` alone. ``length`` is 0 for an answer that has no body, whatever its headers.
    """
    if answer.length == 0:
        return False
    coding = answer.headers.get("transfer-encoding")
    if coding is not None:
        return bool(coding.strip().lower() != "chunked")
    return answer.length is None and answer.headers.get("content-length") is not None


def send(url: str, request: Request, timeout: float, *, where: str | None = None) -> Response:
    """Send ``request`` to ``url`` and return the answer, whatever its status.

    A redirect, no answer, and an answer that cannot be read to its end or does not say in
    a way ``http.client`` reads where that is, all raise
    ``ChabiUnavailableError("unavailable")``, whose message names the method and the
    path only (or ``where`` in place of the path) and whose cause is a ``TransportFailure``. At most
    ``MAX_BODY_BYTES + 1`` bytes of the answer are read. ``timeout`` is for each wait on the
    socket, not for the whole call: an answer that trickles in can take longer. One case of
    a cut answer cannot be told: when it has neither ``Content-Length`` nor
    ``Transfer-Encoding``, it ends where the connection does.

    Only the scheme of ``url`` is checked here. A caller with a URL of its own (the
    key set fetch) calls ``assert_secure_url`` first; ``UrllibTransport`` does so
    when it is made.
    """
    check_headers(request.headers)
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("the URL must be an http or https URL")
    where = f"{request.method} {request.path.split('?', 1)[0] if where is None else where}"
    outgoing = urllib.request.Request(
        url, data=request.body, headers=dict(request.headers), method=request.method
    )
    redirect = False
    failure: TransportFailure | None = None
    headers: dict[str, str] = {}
    body = b""
    try:
        answer: Any
        try:
            answer = _SEND(outgoing, timeout=timeout)
        except urllib.error.HTTPError as refused:
            # An error status is an answer like any other: Chabi says why in the body.
            # Without its traceback, which leads through this frame back to the error itself:
            # the request would stay in memory until the garbage collector runs.
            answer = refused.with_traceback(None)
        with answer:
            status = int(answer.status)
            if 300 <= status < 400:
                redirect = True
            else:
                headers = {name.lower(): value for name, value in answer.headers.items()}
                if _unknown_end(answer):
                    raise http.client.IncompleteRead(b"")
                body = answer.read(MAX_BODY_BYTES + 1)
                # read(amt) says nothing when the connection drops before Content-Length is reached
                # (of a chunked body it does). `length` is what is still missing: 0 for an
                # answer without a body, None when the answer did not say.
                if answer.length and len(body) <= MAX_BODY_BYTES:
                    raise http.client.IncompleteRead(b"")
    except Exception as error:  # noqa: BLE001
        # Whatever the transport raised (URLError, a timeout, a TLS error, a broken
        # answer), the caller gets one error, and not this one as its cause.
        failure = _failure(error)
    if failure is not None:
        # Raised outside the except block, so that __context__ is not the original.
        raise ChabiUnavailableError("unavailable", f"no answer to {where}") from failure
    if redirect:
        raise ChabiUnavailableError("unavailable", f"unexpected redirect answering {where}")
    return Response(status, headers, body)


def exchange(transport: Transport, request: Request) -> Response:
    """The answer that ``transport`` gives to ``request``.

    An application can bring a transport of its own, and what that one raises may quote
    the request, or carry it. Any error that is not the SDK's own is therefore replaced
    by ``ChabiUnavailableError("unavailable")`` with a ``TransportFailure`` as its cause.
    """
    try:
        return transport(request)
    except ChabiError:
        raise
    except Exception as error:  # noqa: BLE001
        failure = _failure(error)
    # Raised outside the except block, so that __context__ is not the original.
    where = f"{request.method} {request.path.split('?', 1)[0]}"
    raise ChabiUnavailableError("unavailable", f"no answer to {where}") from failure


class UrllibTransport:
    """Sends requests to one Chabi. ``origin`` is its scheme, host and port."""

    origin: str

    def __init__(
        self, base_url: str, *, timeout: float = 10.0, allow_insecure_http: bool = False
    ) -> None:
        assert_secure_url(base_url, allow_insecure_http, "base_url")
        if "?" in base_url or "#" in base_url:
            raise ValueError("base_url must not contain a query or a fragment")
        if not (math.isfinite(timeout) and timeout > 0):
            raise ValueError("timeout must be a positive number of seconds")
        parts = urllib.parse.urlsplit(base_url)
        self.origin = origin_of(base_url)
        self._base = self.origin + parts.path.rstrip("/")
        self._timeout = timeout

    def __call__(self, request: Request) -> Response:
        # For a request not made by build(): a path such as ".evil.example" or "@host"
        # would be read as part of the host.
        check_path(request.path)
        return send(self._base + request.path, request, self._timeout)
