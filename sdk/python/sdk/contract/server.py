"""The contract of examples/README.md with the Chabi SDK and no web framework.

The SDK is new, not independently reviewed, not published yet.

    set -a; . examples/.env; set +a
    PYTHONPATH=src python contract/server.py
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from chabi import ChabiApiError, ChabiUnavailableError, ForbiddenError, KeysUnavailableError, TokenError
from chabi.client import ConfidentialClient
from chabi.verify import Claims, Verifier, bearer_token

URL = os.environ.get("CHABI_URL", "http://localhost:8080").rstrip("/")
ISSUER = os.environ.get("CHABI_ISSUER") or URL
CLIENT_ID = os.environ.get("CHABI_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("CHABI_CLIENT_SECRET", "")
if not CLIENT_ID or not CLIENT_SECRET:
    sys.exit("set CHABI_CLIENT_ID and CHABI_CLIENT_SECRET (examples/setup.sh writes them to examples/.env)")

client = ConfidentialClient(URL, CLIENT_ID, CLIENT_SECRET, issuer=ISSUER)
verifier = Verifier(ISSUER, CLIENT_ID, jwks_url=URL + "/.well-known/jwks.json")
notes = [{"text": "Welcome to Chabi", "author": "system"}]


class BadRequest(Exception):
    def __init__(self, code: str, message: str) -> None:
        self.status, self.code, self.message = 400, code, message


def text(body: dict[str, Any], name: str) -> str:
    value = body.get(name)
    if not isinstance(value, str) or not value:
        raise BadRequest("validation_failed", f"{name} is required")
    return value


def who(claims: Any) -> dict[str, Any]:
    """The same shape from a verified token and from introspection."""
    return {name: getattr(claims, name) for name in ("sub", "email", "roles", "permissions")}


def introspected(authorization: str | None) -> dict[str, Any]:
    token = bearer_token(authorization)
    if token is None:
        raise TokenError("missing_token")
    state = client.introspect(token)
    # Introspection is for the whole tenant: another application's token is active too.
    if not state.active or state.client_id != CLIENT_ID:
        raise TokenError("invalid_token")
    return who(state)


def route(method: str, path: str, authorization: str | None, body: dict[str, Any]) -> tuple[int, Any]:
    def user() -> Claims:
        return verifier.authenticate(authorization)

    match method, path:
        case "GET", "/public":
            return 200, {"message": "anyone can read this"}
        case "POST", "/register":
            name = body.get("name")
            created = client.register(
                text(body, "email"), text(body, "password"), name if isinstance(name, str) else None
            )
            return 201, created.raw
        case "POST", "/login":
            return 200, client.login(text(body, "email"), text(body, "password")).raw
        case "POST", "/refresh":
            return 200, client.refresh(text(body, "refresh_token")).raw
        case "POST", "/logout":
            client.logout(text(body, "refresh_token"))
            return 204, None
        case "GET", "/me":
            return 200, who(user())
        case "GET", "/me/live":
            return 200, introspected(authorization)
        case "GET", "/notes":
            user().require_permissions("notes:read")
            return 200, {"notes": notes}
        case "POST", "/notes":
            claims = user().require_permissions("notes:write")
            note = {"text": text(body, "text"), "author": claims.email or claims.sub}
            notes.append(note)
            return 201, note
        case "GET", "/reports":
            user().require_any_role("editor")
            return 200, {"total_notes": len(notes)}
    return 404, {"error": {"code": "not_found", "message": "no such route"}}


def failure(error: Exception) -> tuple[int, Any]:
    """One place that turns an error into an answer."""
    match error:
        case TokenError() | ForbiddenError() | KeysUnavailableError():
            status, code, message = error.status, error.code, "the request was refused"
        case ChabiApiError() | BadRequest():
            status, code, message = error.status, error.code, error.message
        case ChabiUnavailableError():
            status, code, message = 502, "identity_unavailable", "the identity service is unavailable"
        case _:
            print(f"internal error: {type(error).__name__}", file=sys.stderr)
            status, code, message = 500, "internal_error", "internal server error"
    return status, {"error": {"code": code, "message": message}}


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def handle_request(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 <= length <= 1 << 16:
                raise BadRequest("validation_failed", "the request body is too large")
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise BadRequest("invalid_json", "request body must be JSON") from None
            if not isinstance(body, dict):
                raise BadRequest("invalid_json", "request body must be a JSON object")
            status, answer = route(self.command, self.path, self.headers.get("Authorization"), body)
        except Exception as error:  # noqa: BLE001
            status, answer = failure(error)
        data = b"" if answer is None else json.dumps(answer, default=dict).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = handle_request


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "9032"))
    ThreadingHTTPServer((os.environ.get("HOST", "127.0.0.1"), port), Handler).serve_forever()
