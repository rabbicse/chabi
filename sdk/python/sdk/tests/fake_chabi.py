"""A fake Chabi for tests: the routes the SDK calls, on a real socket.

It answers in Chabi's shapes (the envelope, the token endpoint's plain answers, the
key set with each key once per algorithm) and keeps just enough state for sign-in,
the MFA step, single-use refresh tokens and the authorization code flow. It records
every request it receives in ``requests``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

import jwt

from tests.keys import fresh_rsa_key, rsa_key

ALGORITHMS = ("RS256", "RS384", "RS512")

_FAIL_CODES = {
    400: "invalid_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    423: "account_locked",
    429: "rate_limited",
}

_CLIENT = ("client_id", "client_secret")
_DEVICE = ("device_token", "remember_device")
# The members each JSON route knows. Chabi refuses any other one.
_MEMBERS = {
    "/api/v1/auth/register": (*_CLIENT, "email", "password", "name", "fields"),
    "/api/v1/users/me": ("name", "fields"),
    "/api/v1/auth/invitations/inspect": (*_CLIENT, "token"),
    "/api/v1/auth/invitations/accept": (*_CLIENT, "token", "password", "name", "fields"),
    "/api/v1/auth/login": (*_CLIENT, "email", "password", "device_token"),
    "/api/v1/auth/login/mfa": (*_CLIENT, "mfa_token", "mfa_code", "enrollment_token", *_DEVICE),
    "/api/v1/auth/login/mfa/enroll": (*_CLIENT, "enrollment_token"),
    "/api/v1/auth/refresh": (*_CLIENT, "refresh_token"),
    "/api/v1/auth/logout": (*_CLIENT, "refresh_token"),
    "/api/v1/auth/introspect": (*_CLIENT, "token"),
    "/api/v1/auth/email-verification/confirm": ("token",),
    "/api/v1/oauth/authorize": (
        "client_id",
        "redirect_uri",
        "response_type",
        "state",
        "scope",
        "nonce",
        "prompt",
        "max_age",
        "code_challenge",
        "code_challenge_method",
        "email",
        "password",
        "mfa_token",
        "mfa_code",
        "enrollment_token",
        *_DEVICE,
    ),
}
_MEMBER_TYPES = {"remember_device": bool, "max_age": int, "fields": dict}

SIGN_UP_FIELDS: list[dict[str, Any]] = [
    {
        "name": "team",
        "label": "Team",
        "type": "string",
        "options": ["Research", "Sales"],
        "max_length": 200,
        "required_at_sign_up": True,
        "color": "blue",  # which the SDK does not know
    },
    {
        "name": "seats",
        "label": "Seats",
        "type": "integer",
        "options": [],
        "max_length": 0,
        "required_at_sign_up": False,
    },
]
"""What a sign-up form asks for. The fake takes a value for any other name too."""


def published_kid(kid: str, alg: str) -> str:
    """The key ID Chabi publishes a key under for one algorithm."""
    return kid if alg == "RS256" else f"{kid}-{alg.lower()}"


class _Answer(Exception):
    """An answer that ends the handling of a request."""

    def __init__(
        self,
        status: int,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        raw: bytes | None = None,
    ) -> None:
        super().__init__(status)
        self.status = status
        self.payload = payload
        self.headers = headers or {}
        self.raw = raw


class Jwks:
    """The signing keys and what the key set endpoint does."""

    def __init__(self) -> None:
        self.fetches = 0
        self._lock = threading.Lock()
        self._failing = False
        self._open = threading.Event()
        self._open.set()
        self._number = 1
        private, public = rsa_key()
        self._keys: list[tuple[str, Any, dict[str, Any]]] = [("key-1", private, public)]

    @property
    def kid(self) -> str:
        """The ID of the key that signs now."""
        with self._lock:
            return self._keys[-1][0]

    @property
    def private_key(self) -> Any:
        with self._lock:
            return self._keys[-1][1]

    def rotate(self, *, keep_old: bool = True) -> str:
        """Sign with a new key from now on. Returns its key ID."""
        private, public = fresh_rsa_key()
        with self._lock:
            self._number += 1
            kid = f"key-{self._number}"
            if not keep_old:
                self._keys.clear()
            self._keys.append((kid, private, public))
            return kid

    def fail(self, on: bool = True) -> None:
        """Answer 503 to key set requests while on."""
        with self._lock:
            self._failing = on

    def stall(self, on: bool = True) -> None:
        """Hold key set requests without answering while on."""
        if on:
            self._open.clear()
        else:
            self._open.set()

    def public_key(self, kid: str, alg: str) -> Any | None:
        with self._lock:
            for base, private, _ in self._keys:
                if published_kid(base, alg) == kid:
                    return private.public_key()
        return None

    def document(self) -> dict[str, Any]:
        with self._lock:
            keys = [
                {**public, "use": "sig", "alg": alg, "kid": published_kid(kid, alg)}
                for kid, _, public in self._keys
                for alg in ALGORITHMS
            ]
        return {"keys": keys}

    def serve(self) -> dict[str, Any]:
        with self._lock:
            self.fetches += 1
        self._open.wait(timeout=30)
        with self._lock:
            failing = self._failing
        if failing:
            raise _Answer(503, raw=b"key set unavailable")
        return self.document()


class FakeChabi:
    """``with FakeChabi() as fake:`` serves at ``fake.url`` until the block ends."""

    def __init__(self) -> None:
        self.client_id = "app_test"
        self.client_secret = "fake-client-secret"
        # The application is confidential: it has to show its secret, and may introspect tokens.
        self.confidential = False
        self.tenant_id = "tnt_test"
        self.mfa_code = "123456"
        self.redirect_uris = ["https://app.example.com/callback", "http://localhost:3000/callback"]
        self.authorize_overrides: dict[str, Any] = {}
        self.garbage = b"not json"
        self.track_devices = False
        self.email_token = "evt_test"
        self.requests: list[dict[str, Any]] = []
        self.jwks = Jwks()
        self.url = ""
        self.issuer = ""
        self._lock = threading.RLock()
        self._users: dict[str, dict[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._refresh: dict[str, dict[str, Any]] = {}
        self._mfa_tokens: dict[str, str] = {}
        # The enrollment tokens that are open, and those whose secret was asked for.
        self._enrollments: dict[str, str] = {}
        self._enrolling: set[str] = set()
        self._codes: dict[str, dict[str, Any]] = {}
        self._fail_next: dict[str, list[tuple[int, dict[str, str], str | None]]] = {}
        self._drop_next: dict[str, int] = {}
        self._held: dict[str, threading.Event] = {}
        self._arrived = threading.Condition()
        self._alter_next: dict[str, list[Callable[[Any], Any]]] = {}
        self._devices: dict[str, dict[str, str]] = {}
        self._delays: dict[str, float] = {}
        self._request_number = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- life cycle -------------------------------------------------------

    def __enter__(self) -> "FakeChabi":
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                fake._handle(self)

            do_POST = do_PUT = do_PATCH = do_DELETE = do_GET  # noqa: N815

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        self._server = server
        self.url = f"http://127.0.0.1:{server.server_address[1]}"
        self.issuer = self.url
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.jwks.stall(False)
        with self._lock:
            self._delays.clear()
            held = list(self._held)
        for path in held:
            self.release(path)
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    # -- what tests set up ------------------------------------------------

    def add_user(
        self,
        email: str,
        password: str,
        mfa: bool = False,
        *,
        name: str = "",
        roles: tuple[str, ...] = (),
        permissions: tuple[str, ...] = (),
        email_verified: bool = True,
        enroll: bool = False,
    ) -> str:
        with self._lock:
            user_id = f"usr_{len(self._users) + 1}"
            self._users[email] = {
                "id": user_id,
                "email": email,
                "password": password,
                "name": name,
                "email_verified": email_verified,
                "mfa": mfa,
                "enroll": enroll,
                "roles": list(roles),
                "permissions": list(permissions),
                "fields": {},
            }
            return user_id

    def fail_next(
        self,
        path: str,
        status: int,
        headers: dict[str, str] | None = None,
        code: str | None = None,
    ) -> None:
        """The next request to ``path`` gets ``status`` and an error envelope, with ``code`` or the usual one."""
        with self._lock:
            self._fail_next.setdefault(path, []).append((status, dict(headers or {}), code))

    def drop_next(self, path: str) -> None:
        """The next request to ``path`` is handled, and its answer never arrives."""
        with self._lock:
            self._drop_next[path] = self._drop_next.get(path, 0) + 1

    def hold(self, path: str) -> None:
        """Requests to ``path`` are recorded and then wait for ``release``."""
        with self._lock:
            self._held[path] = threading.Event()

    def release(self, path: str) -> None:
        with self._lock:
            held = self._held.pop(path, None)
        if held is not None:
            held.set()

    def wait_for(self, path: str, count: int = 1, timeout: float = 10.0) -> bool:
        """Waits until ``count`` requests to ``path`` have arrived in all. False when they do not."""

        def here() -> bool:
            with self._lock:
                return sum(request["path"] == path for request in self.requests) >= count

        with self._arrived:
            return self._arrived.wait_for(here, timeout)

    def disable_user(self, email: str) -> None:
        """The account is disabled: its refresh tokens are still spent when they are used."""
        with self._lock:
            self._users[email]["disabled"] = True

    def alter_next(self, path: str, change: Callable[[Any], Any]) -> None:
        """The next answer of ``path`` that is not an error carries ``change(data)`` for its data."""
        with self._lock:
            self._alter_next.setdefault(path, []).append(change)

    def delay(self, path: str, seconds: float) -> None:
        """Every request to ``path`` waits this long before it is handled."""
        with self._lock:
            if seconds > 0:
                self._delays[path] = seconds
            else:
                self._delays.pop(path, None)

    def sign_access_token(
        self,
        *,
        alg: str = "RS256",
        kid: str | None = None,
        key: Any = None,
        headers: dict[str, Any] | None = None,
        **overrides: Any,
    ) -> str:
        """An access token as Chabi signs one. An override of ``None`` leaves the claim out."""
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": "usr_1",
            "aud": [self.client_id],
            "exp": now + 900,
            "nbf": now,
            "iat": now,
            "jti": secrets.token_hex(8),
            "sid": "ses_1",
            "tid": self.tenant_id,
            "client_id": self.client_id,
            "email": "user@example.com",
            "roles": [],
            "permissions": [],
            "token_use": "access",
        }
        return self._sign(claims, overrides, alg, kid, key, headers)

    def sign_id_token(
        self,
        *,
        alg: str = "RS256",
        kid: str | None = None,
        key: Any = None,
        headers: dict[str, Any] | None = None,
        **overrides: Any,
    ) -> str:
        """An ID token as Chabi signs one."""
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": "usr_1",
            "aud": [self.client_id],
            "exp": now + 900,
            "iat": now,
            "auth_time": now,
            "jti": secrets.token_hex(8),
            "sid": "ses_1",
            "email": "user@example.com",
            "email_verified": True,
            "token_use": "id",
        }
        return self._sign(claims, overrides, alg, kid, key, headers)

    def _sign(
        self,
        claims: dict[str, Any],
        overrides: dict[str, Any],
        alg: str,
        kid: str | None,
        key: Any,
        headers: dict[str, Any] | None,
    ) -> str:
        claims.update(overrides)
        claims = {name: value for name, value in claims.items() if value is not None}
        head = {"kid": kid if kid is not None else published_kid(self.jwks.kid, alg)}
        head.update(headers or {})
        if key is None and alg != "none":
            key = self.jwks.private_key
        return jwt.encode(claims, key, algorithm=alg, headers=head)

    # -- serving ----------------------------------------------------------

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length") or 0)
        body = handler.rfile.read(length) if length else b""
        headers = {name.lower(): value for name, value in handler.headers.items()}
        split = urllib.parse.urlsplit(handler.path)
        path = split.path
        query = dict(urllib.parse.parse_qsl(split.query))
        with self._lock:
            self._request_number += 1
            request_id = f"req_{self._request_number}"
            record: dict[str, Any] = {
                "method": handler.command,
                "path": handler.path,
                "headers": headers,
                "body": body,
                # What was answered, once it was: the status, the error code, whether it was sent.
                "answer": None,
                # Whether an equal request was still being handled when this one came.
                "overlaps": any(
                    other["answer"] is None and (other["path"], other["body"]) == (handler.path, body)
                    for other in self.requests
                ),
            }
            self.requests.append(record)
            wait = self._delays.get(path, 0.0)
            queued = self._fail_next.get(path)
            injected = queued.pop(0) if queued else None
            held = self._held.get(path)
            dropped = self._drop_next.get(path, 0) > 0
            if dropped:
                self._drop_next[path] -= 1
        with self._arrived:
            self._arrived.notify_all()
        if held is not None:
            held.wait(timeout=30)
        if wait:
            time.sleep(wait)
        try:
            if injected is not None:
                status, extra, given = injected
                code = given or _FAIL_CODES.get(status, "internal_error")
                raise _Answer(
                    status, {"error": {"code": code, "message": "injected failure"}}, headers=extra
                )
            answer = self._route(handler.command, path, query, headers, body)
            with self._lock:
                changes = self._alter_next.get(path)
                change = changes.pop(0) if changes else None
            if change is not None:
                plain = path == "/api/v1/oauth/token"
                data = change(answer.payload if plain else answer.payload["data"])
                answer.payload = data if plain else {"data": data}
        except _Answer as caught:
            answer = caught
        error = answer.payload.get("error") if isinstance(answer.payload, dict) else None
        # Set before the answer is written: whoever reads the answer finds it here.
        record["answer"] = {
            "status": answer.status,
            "code": error.get("code") if isinstance(error, dict) else error,
            "delivered": not dropped,
        }
        if dropped:
            return  # nothing was written: the connection closes without an answer
        self._write(handler, answer, request_id)

    def _write(self, handler: BaseHTTPRequestHandler, answer: _Answer, request_id: str) -> None:
        if answer.raw is not None:
            data = answer.raw
            content_type = "text/plain; charset=utf-8"
        elif answer.payload is None:
            data = b""
            content_type = ""
        else:
            payload = answer.payload
            if isinstance(payload, dict) and ("data" in payload or isinstance(payload.get("error"), dict)):
                payload = {**payload, "meta": {"request_id": request_id}}
            data = json.dumps(payload).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        try:
            handler.send_response(answer.status)
            handler.send_header("X-Request-ID", request_id)
            if content_type:
                handler.send_header("Content-Type", content_type)
            handler.send_header("Content-Length", str(len(data)))
            for name, value in answer.headers.items():
                handler.send_header(name, value)
            handler.end_headers()
            handler.wfile.write(data)
        except OSError:
            pass  # the caller gave up (a timeout test)

    def _route(
        self, method: str, path: str, query: dict[str, str], headers: dict[str, str], body: bytes
    ) -> _Answer:
        if path == "/.well-known/jwks.json" and method == "GET":
            return _Answer(200, self.jwks.serve(), headers={"Cache-Control": "public, max-age=300"})
        if path == "/redirect":
            status = int(query.get("status", "307"))
            return _Answer(status, headers={"Location": f"{self.url}/api/v1/auth/login"})
        if path == "/garbage":
            return _Answer(200, raw=self.garbage)
        answer = _managed(method, path, headers, body)
        if answer is not None:
            return answer
        with self._lock:
            if path == "/api/v1/users/me" and method == "GET":
                return self._me(headers)
            if path == "/api/v1/users/me" and method == "PATCH":
                return self._update_me(headers, _json(path, headers, body))
            if path == "/api/v1/auth/sign-up-fields" and method == "GET":
                # A secret in the query is not read.
                self._client(headers, {"client_id": query.get("client_id")})
                return _Answer(200, {"data": SIGN_UP_FIELDS})
            if method != "POST":
                raise _error(404, "not_found", "no such route")
            if path == "/api/v1/oauth/token":
                return self._token(headers, body)
            payload = _json(path, headers, body)
            if path == "/api/v1/auth/register":
                return self._register(headers, payload)
            if path == "/api/v1/auth/invitations/inspect":
                return self._inspect_invitation(headers, payload)
            if path == "/api/v1/auth/invitations/accept":
                return self._accept_invitation(headers, payload)
            if path == "/api/v1/auth/login":
                return self._login(headers, payload)
            if path == "/api/v1/auth/login/mfa":
                return self._login_mfa(headers, payload)
            if path == "/api/v1/auth/login/mfa/enroll":
                return self._enroll(headers, payload)
            if path == "/api/v1/auth/refresh":
                return self._refresh_route(headers, payload)
            if path == "/api/v1/auth/logout":
                return self._logout(headers, payload)
            if path == "/api/v1/auth/email-verification/confirm":
                return self._confirm_email(payload)
            if path == "/api/v1/auth/introspect":
                return self._introspect(headers, payload)
            if path == "/api/v1/oauth/authorize":
                return self._authorize(headers, payload)
        raise _error(404, "not_found", "no such route")

    # -- who is calling ---------------------------------------------------

    def _client(self, headers: dict[str, str], body: dict[str, Any], need_secret: bool = False) -> None:
        """HTTP Basic first, then the members of the body, as `client` in src/internal/httpapi/api.go."""
        client_id, secret = body.get("client_id"), body.get("client_secret")
        scheme, _, encoded = headers.get("authorization", "").partition(" ")
        if scheme.lower() == "basic":
            try:
                given = base64.b64decode(encoded, validate=True).decode("utf-8")
            except ValueError:
                given = ""
            if ":" in given:
                client_id, _, secret = given.partition(":")
        right = secret == self.client_secret if self.confidential else not need_secret
        if client_id != self.client_id or not right:
            raise _error(401, "invalid_client", "client authentication failed")

    def _user_of(self, token: str) -> dict[str, Any] | None:
        claims = self._claims(token)
        if claims is None or claims.get("token_use") != "access":
            return None
        session = self._sessions.get(str(claims.get("sid")))
        if session is not None and not session["open"]:
            return None
        for user in self._users.values():
            if user["id"] == claims.get("sub"):
                return user
        return None

    def _claims(self, token: str) -> dict[str, Any] | None:
        try:
            head = jwt.get_unverified_header(token)
            alg = head.get("alg", "")
            key = self.jwks.public_key(head.get("kid", ""), alg) if alg in ALGORITHMS else None
            if key is None:
                return None
            claims: dict[str, Any] = jwt.decode(
                # Chabi's own routes do not look at the audience: any application's token is one.
                token, key, algorithms=[alg], issuer=self.issuer, options={"verify_aud": False}
            )
            return claims
        except jwt.PyJWTError:
            return None

    # -- routes -----------------------------------------------------------

    def _register(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        email, password = body.get("email"), body.get("password")
        if not isinstance(email, str) or "@" not in email or not isinstance(password, str) or not password:
            raise _error(400, "validation_failed", "invalid input", {"email": "must be an email address"})
        if email in self._users:
            raise _error(409, "email_taken", "that email address is already registered")
        values = _fields({}, body)
        self.add_user(email, password, name=str(body.get("name") or ""), email_verified=False)
        self._users[email]["fields"] = values
        return _Answer(201, {"data": _public(self._users[email])})

    def _inspect_invitation(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        if body.get("token") != INVITATION_TOKEN:
            raise _error(400, "invalid_verification_token", "verification token is invalid or expired")
        return _Answer(200, {"data": INVITATION_INFO})

    def _accept_invitation(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        """The invitation can be accepted again: a test uses the same fake for several clients."""
        self._client(headers, body)
        if body.get("token") != INVITATION_TOKEN or not body.get("password"):
            raise _error(400, "invalid_verification_token", "verification token is invalid or expired")
        user = {**INVITATION_INFO, "id": "user-9", "email_verified": True, "fields": _fields({"seats": 3}, body)}
        return _Answer(201, {"data": _public({**user, "name": body.get("name", user["name"])})})

    def _confirm_email(self, body: dict[str, Any]) -> _Answer:
        """One of the two routes that take no ``client_id`` at all."""
        if body.get("token") != self.email_token:
            raise _error(400, "invalid_verification_token", "verification token is invalid or expired")
        return _Answer(204)

    def _check_password(self, body: dict[str, Any]) -> dict[str, Any]:
        user = self._users.get(str(body.get("email")))
        if user is None or not secrets.compare_digest(str(body.get("password")), user["password"]):
            raise _error(401, "invalid_credentials", "invalid email or password")
        if user["mfa"]:
            mfa_token = "mfa_" + secrets.token_urlsafe(24)
            self._mfa_tokens[mfa_token] = user["email"]
            raise _error(
                401,
                "mfa_required",
                "multi-factor authentication is required",
                {"mfa_token": mfa_token, "expires_in": "300"},
            )
        if user["enroll"]:
            enrollment_token = "enr_" + secrets.token_urlsafe(24)
            self._enrollments[enrollment_token] = user["email"]
            raise _error(
                401,
                "mfa_enrollment_required",
                "this tenant requires a second step; set one up with the enrollment_token",
                {"enrollment_token": enrollment_token, "expires_in": "600"},
            )
        return user

    def _enroll(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        enrollment_token = str(body.get("enrollment_token"))
        if enrollment_token not in self._enrollments:
            raise _error(401, "invalid_enrollment_token", "the enrollment_token is invalid or expired")
        self._enrolling.add(enrollment_token)
        secret = "TOTPSECRETMARKER234567"
        uri = f"otpauth://totp/Chabi?secret={secret}"
        return _Answer(200, {"data": {"secret": secret, "otpauth_uri": uri, "expires_in": 600}})

    def _check_mfa(self, body: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        """The user of a second step, and what its answer carries besides."""
        if body.get("enrollment_token"):
            if body.get("mfa_token"):
                raise _error(400, "invalid_request", "send mfa_token or enrollment_token, not both")
            return self._complete_enrollment(body)
        mfa_token = str(body.get("mfa_token"))
        email = self._mfa_tokens.get(mfa_token)
        if email is None:
            raise _error(401, "invalid_mfa_token", "the MFA token is invalid or expired")
        if body.get("mfa_code") != self.mfa_code:
            raise _error(401, "invalid_mfa_code", "the code is not valid")
        del self._mfa_tokens[mfa_token]
        return self._users[email], {}

    def _complete_enrollment(self, body: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        enrollment_token = str(body.get("enrollment_token"))
        email = self._enrollments.get(enrollment_token)
        if email is None:
            raise _error(401, "invalid_enrollment_token", "the enrollment_token is invalid or expired")
        if enrollment_token not in self._enrolling:
            raise _error(409, "mfa_not_started", "setup was not started or has expired")
        if body.get("mfa_code") != self.mfa_code:
            raise _error(401, "invalid_mfa_code", "the code is not valid")
        del self._enrollments[enrollment_token]
        self._users[email].update(enroll=False, mfa=True)
        return self._users[email], {"recovery_codes": [f"RECOVERY-MARKER-{n}" for n in range(10)]}

    def _login(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        user = self._check_password(body)
        return self._signed_in(user, body)

    def _login_mfa(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        user, extra = self._check_mfa(body)
        return self._signed_in(user, body, extra)

    def _signed_in(
        self, user: dict[str, Any], body: dict[str, Any], extra: dict[str, Any] | None = None
    ) -> _Answer:
        data = {**self._issue(user), **self._device(user, body), "user": _public(user), **(extra or {})}
        return _Answer(200, {"data": data})

    def _device(self, user: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
        """The device of a sign-in. Its token is in the answer that made the device, and never again."""
        if not self.track_devices:
            return {}
        known = self._devices.get(str(body.get("device_token")))
        if known is not None and known["user"] == user["email"]:
            return {"device": {"id": known["id"]}}
        token = "chd_" + secrets.token_urlsafe(24)
        device_id = f"dev_{len(self._devices) + 1}"
        self._devices[token] = {"id": device_id, "user": user["email"]}
        return {"device": {"id": device_id, "token": token}}

    def _open_session(self, user: dict[str, Any]) -> str:
        session_id = f"ses_{len(self._sessions) + 1}"
        self._sessions[session_id] = {"user": user["email"], "open": True}
        return session_id

    def _issue(self, user: dict[str, Any], session_id: str | None = None) -> dict[str, Any]:
        if session_id is None:
            session_id = self._open_session(user)
        refresh_token = "rt_" + secrets.token_urlsafe(32)
        self._refresh[refresh_token] = {"session": session_id, "used": False}
        access_token = self.sign_access_token(
            sub=user["id"],
            sid=session_id,
            email=user["email"],
            roles=user["roles"],
            permissions=user["permissions"],
        )
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 900,
            "refresh_token": refresh_token,
            "refresh_expires_in": 2592000,
            "session_id": session_id,
        }

    def _rotate(self, refresh_token: str) -> dict[str, Any]:
        """Spend a refresh token. Raises the envelope errors of ``/auth/refresh``."""
        record = self._refresh.get(refresh_token)
        if record is None:
            raise _error(401, "invalid_refresh_token", "the refresh token is invalid or expired")
        session = self._sessions[record["session"]]
        if record["used"]:
            session["open"] = False
            raise _error(401, "refresh_token_reused", "the refresh token was already used")
        if not session["open"]:
            raise _error(401, "invalid_refresh_token", "the refresh token is invalid or expired")
        record["used"] = True
        if self._users[session["user"]].get("disabled"):
            # Go spends the token before it looks at the account.
            session["open"] = False
            raise _error(403, "account_disabled", "account is disabled")
        return self._issue(self._users[session["user"]], record["session"])

    def _refresh_route(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        return _Answer(200, {"data": self._rotate(str(body.get("refresh_token")))})

    def _logout(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body)
        record = self._refresh.get(str(body.get("refresh_token")))
        if record is not None:
            self._sessions[record["session"]]["open"] = False
        return _Answer(204)

    def _introspect(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        self._client(headers, body, need_secret=True)
        inactive = _Answer(200, {"data": {"active": False}})
        claims = self._claims(str(body.get("token")))
        # Of the application only the tenant is compared: src/internal/service/auth.go, Introspect.
        if claims is None or claims.get("token_use") == "id" or claims.get("tid") != self.tenant_id:
            return inactive
        live = {name: claims.get(name) for name in ("sub", "tid", "client_id", "sid", "iss", "exp", "iat")}
        if claims.get("sid") is None:
            if claims.get("sub") != claims.get("client_id"):
                return inactive
        else:
            session = self._sessions.get(claims["sid"])
            user = self._users[session["user"]] if session is not None and session["open"] else None
            if user is None or user["id"] != claims.get("sub"):
                return inactive
            # What the user has now, not what the token says.
            live.update({name: user[name] for name in ("email", "roles", "permissions")})
        return _Answer(200, {"data": {"active": True, **{name: value for name, value in live.items() if value}}})

    def _me(self, headers: dict[str, str]) -> _Answer:
        authorization = headers.get("authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else ""
        if not token:
            raise _error(401, "unauthenticated", "authentication required")
        user = self._user_of(token)
        if user is None:
            raise _error(401, "invalid_token", "token is invalid or expired")
        return _Answer(
            200,
            {"data": {**_public(user), "roles": user["roles"], "permissions": user["permissions"]}},
        )

    def _update_me(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        answer = self._me(headers)  # refuses who is not signed in
        user = self._users[answer.payload["data"]["email"]]
        user["fields"] = _fields(user["fields"], body)
        user["name"] = body.get("name", user["name"])
        return self._me(headers)

    def _authorize(self, headers: dict[str, str], body: dict[str, Any]) -> _Answer:
        # The application is the client_id of the body: this route reads no Authorization header.
        if body.get("client_id") != self.client_id:
            raise _error(400, "invalid_client", "client_id does not name an active application")
        redirect_uri = body.get("redirect_uri")
        if redirect_uri not in self.redirect_uris:
            raise _error(400, "invalid_redirect_uri", "the redirect URI is not registered")
        if (body.get("response_type") or "code") != "code":
            raise _error(400, "unsupported_response_type", "only response_type=code is supported")
        if body.get("code_challenge_method") != "S256":
            raise _error(400, "invalid_request", "code_challenge_method must be S256")
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", str(body.get("code_challenge") or "")) is None:
            raise _error(400, "invalid_request", "code_challenge must be a base64url-encoded SHA-256 digest")
        extra: dict[str, Any] = {}
        if not any(body.get(name) for name in ("mfa_token", "mfa_code", "enrollment_token")):
            user = self._check_password(body)
        elif body.get("email") or body.get("password"):
            raise _error(400, "invalid_request", "send either email and password, or mfa_token and mfa_code")
        else:
            user, extra = self._check_mfa(body)
        code = "code_" + secrets.token_urlsafe(24)
        self._codes[code] = {
            "user": user["email"],
            "session": self._open_session(user),
            "used": False,
            "redirect_uri": redirect_uri,
            "challenge": body["code_challenge"],
            "scope": str(body.get("scope") or ""),
            "nonce": body.get("nonce"),
        }
        state = str(body.get("state") or "")
        query = urllib.parse.urlencode({"code": code, "state": state, "iss": self.issuer})
        data = {
            "code": code,
            "state": state,
            "redirect_uri": redirect_uri,
            "redirect_to": f"{redirect_uri}?{query}",
            "expires_in": 60,
            "iss": self.issuer,
            **self._device(user, body),
            **extra,
        }
        data.update(self.authorize_overrides)
        return _Answer(200, {"data": data})

    def _token(self, headers: dict[str, str], body: bytes) -> _Answer:
        """The token endpoint: form in, a plain object out, its own error shape."""
        no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}

        def fail(status: int, code: str, description: str) -> _Answer:
            return _Answer(
                status, {"error": code, "error_description": description}, headers=no_store
            )

        is_form = headers.get("content-type", "").split(";")[0] == "application/x-www-form-urlencoded"
        form = dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace"))) if is_form else {}
        grant = form.get("grant_type", "")
        if grant not in ("authorization_code", "refresh_token", "client_credentials"):
            return fail(400, "unsupported_grant_type", "the grant type is not supported")
        try:
            self._client(headers, form, need_secret=grant == "client_credentials")
        except _Answer:
            return fail(401, "invalid_client", "client authentication failed")
        unusable = "the authorization code or refresh token is invalid, expired or already used"
        if grant == "client_credentials":
            access_token = self.sign_access_token(
                sub=self.client_id, sid=None, email=None, roles=None, permissions=None
            )
            return _Answer(
                200,
                {"access_token": access_token, "token_type": "Bearer", "expires_in": 900},
                headers=no_store,
            )
        if grant == "refresh_token":
            try:
                tokens = self._rotate(form.get("refresh_token", ""))
            except _Answer:
                return fail(400, "invalid_grant", unusable)
            return _Answer(200, tokens, headers=no_store)
        grant_record = self._codes.get(form.get("code", ""))
        if grant_record is None:
            return fail(400, "invalid_grant", unusable)
        # The code is spent whatever comes next, and every failure ends the session it opened.
        session = self._sessions[grant_record["session"]]
        replayed, grant_record["used"] = grant_record["used"], True
        if replayed or grant_record["redirect_uri"] != form.get("redirect_uri"):
            session["open"] = False
            return fail(400, "invalid_grant", unusable)
        digest = hashlib.sha256(form.get("code_verifier", "").encode("ascii", "replace")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        if not secrets.compare_digest(challenge, str(grant_record["challenge"])):
            session["open"] = False
            return fail(400, "invalid_grant", unusable)
        user = self._users[grant_record["user"]]
        tokens = self._issue(user, grant_record["session"])
        scope = grant_record["scope"]
        if scope:
            tokens["scope"] = scope
        if "openid" in scope.split():
            tokens["id_token"] = self.sign_id_token(
                sub=user["id"],
                sid=tokens["session_id"],
                email=user["email"],
                nonce=grant_record["nonce"],
            )
        return _Answer(200, tokens, headers=no_store)


def _error(status: int, code: str, message: str, details: dict[str, str] | None = None) -> _Answer:
    error: dict[str, Any] = {"code": code, "message": message}
    if details:
        error["details"] = details
    headers = {"WWW-Authenticate": 'Bearer realm="chabi"'} if status == 401 else {}
    return _Answer(status, {"error": error}, headers=headers)


def _json(path: str, headers: dict[str, str], body: bytes) -> dict[str, Any]:
    """The body as Chabi's ``decode`` reads it: JSON, one object, no member it does not know.

    Go matches the names of members without regard to case, by Unicode folding.
    """
    if headers.get("content-type", "application/json").split(";")[0] != "application/json":
        raise _error(400, "unsupported_media_type", "Content-Type must be application/json")
    try:
        payload = json.loads(body.decode("utf-8"))
    except ValueError:
        raise _error(400, "invalid_json", "the body is not valid JSON") from None
    if not isinstance(payload, dict):
        raise _error(400, "invalid_json", "the body must be a JSON object")
    members = _MEMBERS.get(path)
    if members is None:
        return payload
    known: dict[str, Any] = {}
    for name, value in payload.items():
        member = name.casefold()
        if member not in members:
            raise _error(400, "invalid_json", f'request body must be a valid JSON object: unknown field "{name}"')
        if value is None:
            continue
        if type(value) is not _MEMBER_TYPES.get(member, str):
            raise _error(400, "invalid_json", "request body must be a valid JSON object: malformed JSON")
        known[member] = value
    return known


def _fields(stored: dict[str, Any], body: dict[str, Any]) -> dict[str, Any]:
    """The values of a user after a request: null removes one, and an absent one stays."""
    values = {**stored, **(body.get("fields") or {})}
    for name, value in values.items():
        if value is not None and type(value) not in (str, int, bool):
            raise _error(400, "validation_failed", "invalid input", {f"fields.{name}": "has the wrong type"})
    return {name: value for name, value in values.items() if value is not None}


def _public(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "email": user["email"],
        "name": user["name"],
        "email_verified": user["email_verified"],
        "fields": dict(user["fields"]),
        "status": "active",
    }


# -- groups ---------------------------------------------------------------

ADMIN_TOKEN = "ADMIN-TOKEN-MARKER"
"""The only bearer token that the routes of groups and invitations take."""

GROUP: dict[str, Any] = {
    "id": "group-1",
    "tenant_id": "tenant-1",
    "name": "support",
    "description": "",
    "created_at": "2026-12-30T10:00:00.5Z",
    "updated_at": "2026-12-30T11:00:00Z",
    "color": "blue",  # which the SDK does not know
}
ROLE: dict[str, Any] = {
    "id": "role-1",
    "tenant_id": "tenant-1",
    "name": "editor",
    "description": "Edits",
    "permissions": ["notes:write"],
    "created_at": "2026-12-30T10:00:00Z",
    "updated_at": "2026-12-30T11:00:00Z",
    "color": "red",
}
MEMBER: dict[str, Any] = {
    "id": "user-1",
    "tenant_id": "tenant-1",
    "email": "ada@example.com",
    "name": "Ada",
    "email_verified": True,
    "status": "active",
}

# What each route answers. The fake keeps no groups; None is an answer without a body.
_GROUP_ROUTES: dict[tuple[str, str], Any] = {
    ("POST", "tenants/*/groups"): GROUP,
    ("GET", "tenants/*/groups"): [GROUP],
    ("GET", "tenants/*/groups/*"): GROUP,
    ("PATCH", "tenants/*/groups/*"): GROUP,
    ("DELETE", "tenants/*/groups/*"): None,
    ("GET", "tenants/*/groups/*/roles"): [ROLE],
    ("PUT", "tenants/*/groups/*/roles/*"): None,
    ("DELETE", "tenants/*/groups/*/roles/*"): None,
    ("GET", "tenants/*/groups/*/members"): [MEMBER],
    ("PUT", "tenants/*/groups/*/members/*"): None,
    ("DELETE", "tenants/*/groups/*/members/*"): None,
    ("GET", "tenants/*/users/*/groups"): [GROUP],
}


# -- invitations ----------------------------------------------------------

INVITATION_TOKEN = "chi_INVITE-TOKEN-MARKER"
"""The token of the one invitation that the fake knows."""

INVITATION: dict[str, Any] = {
    "id": "invitation-1",
    "tenant_id": "tenant-1",
    "email": "grace@example.com",
    "name": "Grace",
    "status": "pending",
    "role_ids": ["role-1"],
    "group_ids": ["group-1", "group-2"],
    "fields": {"team": "TEAM-MARKER", "seats": 3, "vip": True},
    "invited_by_type": "root",
    "invited_by": "admin-key",
    "mailed": False,
    "expires_at": "2027-01-06T10:00:00.5Z",
    "created_at": "2026-12-30T10:00:00Z",
    "updated_at": "2026-12-30T11:00:00Z",
    "color": "blue",  # which the SDK does not know
}
CLOSED_INVITATION: dict[str, Any] = {
    **INVITATION,
    "status": "accepted",
    "fields": {},
    "user_id": "user-9",
    "closed_at": "2026-12-30T12:00:00Z",
}
INVITATION_INFO: dict[str, Any] = {
    "tenant_name": "Example",
    "email": "grace@example.com",
    "name": "Grace",
    "expires_at": "2027-01-06T10:00:00.5Z",
}

_SENDING = ("expires_in_seconds", "send_email")
_SENT = object()  # the answer depends on the request
# What each route answers, and the members it knows.
_INVITATION_ROUTES: dict[tuple[str, str], tuple[Any, tuple[str, ...]]] = {
    ("POST", "tenants/*/invitations"): (_SENT, ("email", "name", "role_ids", "group_ids", "fields", *_SENDING)),
    ("GET", "tenants/*/invitations"): ([INVITATION, CLOSED_INVITATION], ()),
    ("GET", "tenants/*/invitations/*"): (INVITATION, ()),
    ("POST", "tenants/*/invitations/*/resend"): (_SENT, _SENDING),
    ("DELETE", "tenants/*/invitations/*"): (None, ()),
}


def _managed(method: str, path: str, headers: dict[str, str], body: bytes) -> _Answer | None:
    """The answer of a route of groups or invitations, or ``None`` for any other. ``path`` is as it was sent."""
    if not path.startswith("/api/v1/tenants/"):
        return None
    segments = path.removeprefix("/api/v1/").split("/")
    segments[1::2] = ["*"] * len(segments[1::2])
    route = (method, "/".join(segments))
    if route not in _GROUP_ROUTES and route not in _INVITATION_ROUTES:
        return None
    if headers.get("authorization") != f"Bearer {ADMIN_TOKEN}":
        raise _error(401, "unauthenticated", "authentication is required")
    given: dict[str, Any] = {}
    if method in ("POST", "PATCH"):
        given = _json("", headers, body)
        if set(given) - set(_INVITATION_ROUTES.get(route, (None, ("name", "description")))[1]):
            raise _error(400, "invalid_json", "request body must be a valid JSON object: unknown field")
    elif body:
        raise _error(400, "invalid_json", "this route takes no body")
    if route in _INVITATION_ROUTES:
        data = _INVITATION_ROUTES[route][0]
        if data is None:
            return _Answer(204)
        if data is _SENT:
            # As Chabi: the token is there only when it was not mailed.
            mailed = given.get("send_email") is not False
            data = {"invitation": {**INVITATION, "mailed": mailed}, **({} if mailed else {"token": INVITATION_TOKEN})}
        return _Answer(201 if route == ("POST", "tenants/*/invitations") else 200, {"data": data})
    data = _GROUP_ROUTES[route]
    if data is None:
        return _Answer(204)
    return _Answer(201 if method == "POST" else 200, {"data": {**data, **given} if given else data})
