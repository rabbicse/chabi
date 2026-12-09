"""Pieces shared by /bff and /api: dependencies, the per-request context with its cookie
changes, JSON bodies and the error shape (CONTRACT.md sections 3, 5 and 8)."""

from __future__ import annotations

import functools
import ipaddress
import json
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response

from .chabi.client import ChabiClient, ClientMeta
from .chabi.errors import BACKEND_STATUS, CHABI_STATUS, ChabiError
from .config import Config
from .notes import NoteStore
from .refresher import Refresher
from .sealer import Sealer
from .verifier import Verifier

log = logging.getLogger("chabi-example")

MAX_BODY = 16 * 1024
DEFAULT_REFRESH_MAX_AGE = 2_592_000
MFA_MAX_AGE = 300


@dataclass
class Deps:
    cfg: Config
    client: ChabiClient
    verifier: Verifier
    refresher: Refresher
    notes: NoteStore
    session_sealer: Sealer
    mfa_sealer: Sealer
    clock: Callable[[], float]


class ApiError(Exception):
    def __init__(self, code: str, message: str = "", details: dict[str, str] | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.message = message or code.replace("_", " ")
        self.details = details


def public(err: ChabiError) -> tuple[int, str]:
    """The status and code the browser sees for a Chabi error (sections 8.2 and 8.3)."""
    if err.code in CHABI_STATUS or err.code in ("chabi_unavailable", "upstream_error"):
        return err.status, err.code
    return BACKEND_STATUS["upstream_error"], "upstream_error"


def client_meta(request: Request, cfg: Config) -> ClientMeta:
    """Section 4.4: the browser's address and user agent, for Chabi."""
    ua = request.headers.get("user-agent", "")
    ua = ua.encode("latin-1", "replace")[:512].decode("latin-1")
    addr = request.client.host if request.client else ""
    if cfg.trust_proxy_headers:
        lines = request.headers.getlist("x-forwarded-for")
        if lines:
            last = lines[-1].split(",")[-1].strip()
            try:
                addr = str(ipaddress.ip_address(last))
            except ValueError:
                pass
    return ClientMeta(user_agent=ua, forwarded_for=addr)


class Ctx:
    """One request: who the browser is and the cookie changes for its answer."""

    def __init__(self, deps: Deps, request: Request) -> None:
        self.deps = deps
        self.request = request
        self.meta = client_meta(request, deps.cfg)
        self._cookies: dict[str, str] = {}
        self.user_session = False  # a user call failing with invalid_token clears the cookie

    def _set(self, name: str, value: str, max_age: int) -> None:
        attrs = f"{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax"
        if self.deps.cfg.secure:
            attrs += "; Secure"
        self._cookies[name] = attrs

    def clear(self, name: str) -> None:
        self._set(name, "", 0)

    def set_session(self, payload: dict[str, Any], max_age: int) -> None:
        name = self.deps.cfg.cookie_name
        self._set(name, self.deps.session_sealer.seal(name, payload), max_age)

    def set_mfa(self, payload: dict[str, Any]) -> None:
        name = self.deps.cfg.mfa_cookie_name
        self._set(name, self.deps.mfa_sealer.seal(name, payload), MFA_MAX_AGE)

    def apply(self, resp: Response) -> Response:
        for header in self._cookies.values():
            resp.headers.append("set-cookie", header)
        return resp

    def json(self, status: int, body: Any) -> Response:
        return self.apply(JSONResponse(body, status_code=status))

    def empty(self, status: int = 204) -> Response:
        return self.apply(Response(status_code=status))

    def error(self, status: int, code: str, message: str, details: dict | None = None, headers: dict | None = None):
        err: dict[str, Any] = {"code": code, "message": message}
        if code == "validation_failed" and details:
            err["details"] = {str(k): v for k, v in details.items() if isinstance(v, str)}
        resp = JSONResponse({"error": err}, status_code=status, headers=headers)
        return self.apply(resp)


def error_response(ctx: Ctx, exc: Exception, bearer: bool = False) -> Response:
    headers: dict[str, str] = {}
    if isinstance(exc, ApiError):
        status, code, message, details = BACKEND_STATUS[exc.code], exc.code, exc.message, exc.details
    elif isinstance(exc, ChabiError):
        status, code = public(exc)
        message, details = exc.message or code.replace("_", " "), exc.details
        if ctx.user_session and exc.code in ("invalid_token", "unauthenticated"):
            ctx.clear(ctx.deps.cfg.cookie_name)
        retry = exc.details.get("retry_after_seconds", "")
        if status in (423, 429) and retry.isascii() and retry.isdecimal():
            headers["Retry-After"] = retry
    else:  # pragma: no cover - a bug, not a Chabi answer
        raise exc
    if bearer and status == 401:
        headers["WWW-Authenticate"] = f'Bearer error="{code}"'
    return ctx.error(status, code, message, details, headers)


Handler = Callable[[Ctx], Awaitable[Response]]


def endpoint(deps: Deps, fn: Handler, bearer: bool = False) -> Callable[[Request], Awaitable[Response]]:
    @functools.wraps(fn)
    async def run(request: Request) -> Response:
        try:
            ctx = Ctx(deps, request)
            try:
                return await fn(ctx)
            except (ApiError, ChabiError) as exc:
                return error_response(ctx, exc, bearer)
        except Exception as exc:  # noqa: BLE001 - a bug; never log its message (it may hold a token)
            log.error("unhandled %s in %s %s", type(exc).__name__, request.method, request.url.path)
            # CONTRACT.md section 8.2 has no code for the backend's own failure, so this
            # stays a plain 500 with no cookie changes; the security headers still apply.
            return PlainTextResponse("Internal Server Error", status_code=500)

    return run


async def read_json(request: Request) -> dict[str, Any]:
    """A JSON object of at most 16 KiB (section 5)."""
    length = request.headers.get("content-length")
    if length is not None and length.isascii() and length.isdecimal() and int(length) > MAX_BODY:
        raise ApiError("payload_too_large", "the body is over 16 KiB")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY:
            raise ApiError("payload_too_large", "the body is over 16 KiB")
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ApiError("invalid_json", "the body is not a JSON object") from None
    if not isinstance(value, dict):
        raise ApiError("invalid_json", "the body is not a JSON object")
    return value


def string_member(body: dict[str, Any], name: str) -> str:
    """A missing member is ""; one of another type is validation_failed naming it."""
    value = body.get(name, "")
    if not isinstance(value, str):
        raise ApiError("validation_failed", "invalid request", {name: "must be a string"})
    return value
