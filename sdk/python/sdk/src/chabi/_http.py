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

from ._secrets import RequestSecrets
from ._wire import MAX_BODY_BYTES, Request, Response, check_headers, check_path
from .errors import ChabiError, ChabiUnavailableError

Transport = Callable[[Request], Response]

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# What `urllib` adds to every request by itself. Without it an answer can come compressed.
_DEFAULT_HEADERS = {"Accept-Encoding": "identity"}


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


def failure_of(error: BaseException) -> TransportFailure:
    """What is kept of a transport's error."""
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


def _proxies() -> dict[str, str]:
    """The proxies of the environment that are used: the one for HTTPS.

    No proxy for plain HTTP, ever. Plain HTTP goes to this machine (or to a host the caller
    allowed), and urllib does not leave localhost out of HTTP_PROXY by itself: a proxy from
    the environment would be sent the password or the token in the clear. HTTPS keeps the
    environment's proxy, which sees only the host name.
    """
    return {scheme: proxy for scheme, proxy in urllib.request.getproxies().items() if scheme == "https"}


def proxy_for(url: str) -> str | None:
    """The proxy for a request to this URL, for a transport other than ``urllib``: by the same rules."""
    parts = urllib.parse.urlsplit(url)
    proxy = _proxies().get(parts.scheme)
    if not proxy or urllib.request.proxy_bypass(parts.netloc):
        return None
    return proxy if "://" in proxy else f"http://{proxy}"


def _opener() -> urllib.request.OpenerDirector:
    # Built by hand, not with build_opener: no handler for file:, ftp: or data: URLs.
    director = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(_proxies()),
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


def check_outgoing(url: str, request: Request) -> None:
    """What every way of sending checks first. Only the scheme of the URL, see ``send``."""
    check_headers(request.headers)
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("the URL must be an http or https URL")


def wire_headers(request: Request) -> list[tuple[bytes, bytes]]:
    """The headers of a request as bytes, for a transport other than ``urllib``: encoded as that one does."""
    given = {name.lower() for name in request.headers}
    defaults = {name: value for name, value in _DEFAULT_HEADERS.items() if name.lower() not in given}
    return [
        (name.encode("ascii"), value.encode("latin-1"))
        for name, value in {**defaults, **request.headers}.items()
    ]


def place_of(request: Request, where: str | None = None) -> str:
    """What an error says of a request: the method, and the path without the query or ``where`` in its place.

    Not a path that has a secret of the request in it, such as a token given in place of an ID.
    """
    if where is None:
        where = request.path.split("?", 1)[0]
        if RequestSecrets(request.path, request.headers, request.body).in_path(where):
            where = "(the path repeats a secret of the request and is not shown)"
    return f"{request.method} {where}"


def is_redirect(status: int) -> bool:
    return 300 <= status < 400


def redirected(place: str) -> ChabiUnavailableError:
    return ChabiUnavailableError("unavailable", f"unexpected redirect answering {place}")


def unanswered(place: str, cause: TransportFailure) -> ChabiUnavailableError:
    """The error to raise when no answer came.

    Raise it outside the ``except`` block, or the transport's error is its ``__context__``
    after all. And raise it without a name of its own: a local variable of the frame that
    raises an error keeps that frame, and the request, until the garbage collector runs.
    """
    error = ChabiUnavailableError("unavailable", f"no answer to {place}")
    error.__cause__ = cause
    return error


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
    check_outgoing(url, request)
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
            if is_redirect(status):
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
        failure = failure_of(error)
    if failure is not None:
        raise unanswered(place_of(request, where), failure)
    if redirect:
        raise redirected(place_of(request, where))
    return Response(status, headers, body)


def answer_to(request: Request, given: Response) -> Response:
    """What a transport gave, with the request it is for: see ``read``."""
    return Response(given.status, given.headers, given.body, request)


def exchange(transport: Transport, request: Request) -> Response:
    """The answer that ``transport`` gives to ``request``.

    An application can bring a transport of its own, and what that one raises may quote
    the request, or carry it. Any error that is not the SDK's own is therefore replaced
    by ``ChabiUnavailableError("unavailable")`` with a ``TransportFailure`` as its cause.
    """
    try:
        given = transport(request)
    except ChabiError:
        raise
    except Exception as error:  # noqa: BLE001
        failure = failure_of(error)
    else:
        return answer_to(request, given)
    raise unanswered(place_of(request), failure)


class BaseUrl:
    """A base URL and a time limit that were checked. ``origin`` is its scheme, host and port."""

    origin: str

    def __init__(
        self, base_url: str, *, timeout: float = 10.0, allow_insecure_http: bool = False
    ) -> None:
        assert_secure_url(base_url, allow_insecure_http, "base_url")
        if "?" in base_url or "#" in base_url:
            raise ValueError("base_url must not contain a query or a fragment")
        if not (math.isfinite(timeout) and timeout > 0):
            raise ValueError("timeout must be a positive number of seconds")
        self.origin = origin_of(base_url)
        self._base = self.origin + urllib.parse.urlsplit(base_url).path.rstrip("/")
        self._timeout = timeout

    def _url(self, request: Request) -> str:
        # For a request not made by build(): a path such as ".evil.example" or "@host"
        # would be read as part of the host.
        check_path(request.path)
        return self._base + request.path


class UrllibTransport(BaseUrl):
    """Sends requests to one Chabi. ``origin`` is its scheme, host and port."""

    def __call__(self, request: Request) -> Response:
        return send(self._url(request), request, self._timeout)
