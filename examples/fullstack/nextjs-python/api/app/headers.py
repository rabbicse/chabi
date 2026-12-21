"""Response headers on every backend response (CONTRACT.md section 4.5), and the
cross-site request check on /bff (section 4.1), both as plain ASGI middleware so they
run before routing and on every answer, 404 and 405 included."""

from __future__ import annotations

import json
from typing import Any

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
HSTS = "max-age=63072000; includeSubDomains"


def security_headers(secure: bool, path: str) -> list[tuple[bytes, bytes]]:
    csp = CSP + ("; upgrade-insecure-requests" if secure else "")
    out = [
        (b"content-security-policy", csp.encode()),
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"no-referrer"),
    ]
    if secure:
        out.append((b"strict-transport-security", HSTS.encode()))
    if path.startswith("/bff") or path.startswith("/api"):
        out.append((b"cache-control", b"no-store"))
    return out


class SecurityHeaders:
    def __init__(self, app: Any, secure: bool) -> None:
        self.app = app
        self.secure = secure

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        extra = security_headers(self.secure, scope.get("path", ""))
        names = {k for k, _ in extra}

        async def wrapped(message: dict) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() not in names and not k.lower().startswith(b"access-control-")
                ]
                message = {**message, "headers": headers + extra}
            await send(message)

        await self.app(scope, receive, wrapped)


def _header(scope: dict, name: bytes) -> bytes | None:
    for k, v in scope.get("headers", []):
        if k.lower() == name:
            return v
    return None


def same_origin_json(scope: dict, origin: str) -> bool:
    """Section 4.1: Origin equals APP_ORIGIN byte for byte, and the media type is JSON."""
    origins = [v for k, v in scope.get("headers", []) if k.lower() == b"origin"]
    if len(origins) != 1 or origins[0] != origin.encode("latin-1"):
        return False
    ctype = _header(scope, b"content-type")
    if ctype is None:
        return False
    media = ctype.split(b";", 1)[0].strip().lower()
    return media == b"application/json"


def error_body(code: str, message: str) -> bytes:
    return json.dumps({"error": {"code": code, "message": message}}).encode()


class CrossSiteCheck:
    def __init__(self, app: Any, origin: str) -> None:
        self.app = app
        self.origin = origin

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        raw = scope.get("raw_path")
        if scope["type"] == "http" and raw is not None and raw.split(b"?", 1)[0] != scope.get("path", "").encode():
            # Section 5.17: a percent-encoded spelling of a path (/%62ff/signin) is never
            # routed, so it cannot dodge the checks that look at the literal path.
            body = error_body("not_found", "not found")
            await send(
                {
                    "type": "http.response.start",
                    "status": 404,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        if (
            scope["type"] == "http"
            and scope.get("path", "").startswith("/bff/")
            and scope.get("method") not in ("GET", "HEAD")
            and not same_origin_json(scope, self.origin)
        ):
            body = error_body("forbidden_origin", "cross-site request refused")
            await send(
                {
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)
