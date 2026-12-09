"""Shared test helpers: a signing key and key set, a clock, a fake Chabi behind the
ChabiClient interface, and the app wired to them."""

from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import dataclass, field
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.chabi.client import ClientMeta, Introspection, MFAStatus, Profile, Session, Tokens, TOTPSetup
from app.chabi.errors import ChabiError
from app.config import load
from app.main import build

CHABI = "http://chabi.test"
ISSUER = "http://issuer.test"
CLIENT_ID = "app-client"
CLIENT_SECRET = "app-secret-value"
SECRET = "0123456789abcdef0123456789abcdef-test"
ORIGIN = "http://localhost:3003"
COOKIE = "chabi-nextjs-python"
KID = "key-1"
ALG = "RS512"
NOW = 1_800_000_000.0

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwk_of(key, kid: str = KID, alg: str = ALG) -> dict:
    d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    d.update({"kid": kid, "alg": alg, "use": "sig"})
    return d


class Clock:
    def __init__(self, now: float = NOW) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def claims(clock: Clock, **over: Any) -> dict:
    c = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-1",
        "sid": "sess-1",
        "email": "ada@example.com",
        "token_use": "access",
        "roles": [],
        "permissions": [],
        "iat": int(clock.now),
        "exp": int(clock.now) + 900,
    }
    for k, v in over.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return c


def sign(payload: dict, key=None, alg: str = ALG, kid: str | None = KID) -> str:
    headers = {"kid": kid} if kid is not None else {}
    return jwt.encode(payload, key or _KEY, algorithm=alg, headers=headers)


def other_key():
    return _OTHER_KEY


ROLES = {
    "none": ([], []),
    "reader": (["reader"], ["notes:read"]),
    "writer": (["writer"], ["notes:read", "notes:write"]),
    "editor": (["editor"], ["notes:read", "notes:write"]),
}


def token_for(clock: Clock, who: str = "reader", sub: str = "user-1", email: str = "ada@example.com", **over) -> str:
    roles, perms = ROLES[who]
    return sign(claims(clock, roles=roles, permissions=perms, sub=sub, email=email, **over))


@dataclass
class FakeChabi:
    """ChabiClient for BFF tests: records calls; behaviour set per test."""

    clock: Clock
    name: str = "fake"
    calls: list[tuple[str, tuple]] = field(default_factory=list)
    errors: dict[str, ChabiError] = field(default_factory=dict)
    refresh_delay: float = 0.0
    who: str = "reader"
    session_id: str = "sess-1"
    counter: int = 0
    active: bool = True

    def _record(self, op: str, *args: Any) -> None:
        self.calls.append((op, args))
        if op in self.errors:
            raise self.errors[op]

    def count(self, op: str) -> int:
        return sum(1 for o, _ in self.calls if o == op)

    def tokens(self) -> Tokens:
        self.counter += 1
        return Tokens(
            access_token=token_for(self.clock, self.who, sid=self.session_id),
            expires_in=900,
            refresh_token=f"refresh-{self.counter}",
            refresh_expires_in=86400,
            session_id=self.session_id,
        )

    async def register(self, email, password, name, meta: ClientMeta):
        self._record("register", email, password, name, meta)

    async def login(self, email, password, meta):
        self._record("login", email, password, meta)
        return self.tokens()

    async def login_mfa(self, mfa_token, code, meta):
        self._record("login_mfa", mfa_token, code, meta)
        return self.tokens()

    async def refresh(self, refresh_token, meta):
        self.calls.append(("refresh", (refresh_token, meta)))
        if self.refresh_delay:
            await asyncio.sleep(self.refresh_delay)
        if "refresh" in self.errors:
            raise self.errors["refresh"]
        return self.tokens()

    async def logout(self, refresh_token, meta):
        self._record("logout", refresh_token, meta)

    async def introspect(self, token, meta):
        self._record("introspect", token, meta)
        if not self.active:
            return Introspection(active=False)
        return Introspection(True, "user-1", "ada@example.com", ["reader"], ["notes:read"], self.session_id)

    async def me(self, access, meta):
        self._record("me", access, meta)
        return Profile("user-1", "ada@example.com", "Ada", ["reader"], ["notes:read"])

    async def sessions(self, access, meta):
        self._record("sessions", access, meta)
        return [
            Session("sess-2", "10.0.0.2", "Other", "2026-12-09T10:11:12Z"),
            Session(self.session_id, "10.0.0.1", "Mine", "2026-12-08T10:11:12Z"),
        ]

    async def revoke_session(self, access, session_id, meta):
        self._record("revoke_session", access, session_id, meta)

    async def mfa(self, access, meta):
        self._record("mfa", access, meta)
        return MFAStatus(False, 0)

    async def begin_totp(self, access, password, meta):
        self._record("begin_totp", access, password, meta)
        return TOTPSetup("SECRET", "otpauth://totp/x")

    async def confirm_totp(self, access, code, meta):
        self._record("confirm_totp", access, code, meta)
        return [f"AAAA-BBBB-CCCC-{i:04d}" for i in range(10)]

    async def close(self):
        pass


def env(**over: str) -> dict[str, str]:
    e = {
        "CHABI_URL": CHABI,
        "CHABI_ISSUER": ISSUER,
        "CHABI_CLIENT_ID": CLIENT_ID,
        "CHABI_CLIENT_SECRET": CLIENT_SECRET,
        "SESSION_SECRET": SECRET,
    }
    e.update(over)
    return e


class JWKS:
    """The key set at CHABI_URL/.well-known/jwks.json, counting fetches."""

    def __init__(self) -> None:
        self.keys = [jwk_of(_KEY)]
        self.fetches = 0
        self.bad: httpx.Response | None = None  # answered instead of the key set when set

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            self.fetches += 1
            if self.bad is not None:
                return self.bad
            return httpx.Response(200, json={"keys": self.keys})
        return httpx.Response(599, json={"refused": request.url.path})


@dataclass
class Stack:
    app: Any
    http: httpx.AsyncClient
    chabi: FakeChabi
    clock: Clock
    jwks: JWKS
    deps: Any

    def session_cookie(self, who: str = "reader", expires_in: float = 900, refresh: str = "refresh-0", **over) -> str:
        payload = {
            "access_token": token_for(self.clock, who, sid=self.chabi.session_id, **over),
            "refresh_token": refresh,
            "expires_at": int(self.clock.now + expires_in),
            "session_id": self.chabi.session_id,
        }
        name = self.deps.cfg.cookie_name
        return f"{name}={self.deps.session_sealer.seal(name, payload)}"

    def mfa_cookie(self, token: str = "mfa-token-1", expires_in: int = 300) -> str:
        name = self.deps.cfg.mfa_cookie_name
        return f"{name}={self.deps.mfa_sealer.seal(name, {'mfa_token': token, 'expires_at': int(self.clock.now) + expires_in})}"

    def open_session(self, set_cookie: str) -> dict | None:
        name = self.deps.cfg.cookie_name
        value = set_cookie.split(";", 1)[0].split("=", 1)[1]
        return self.deps.session_sealer.open(name, value)

    async def post(self, path: str, body: Any = None, cookie: str = "", headers: dict | None = None):
        h = {"Origin": ORIGIN, "Content-Type": "application/json"}
        if cookie:
            h["Cookie"] = cookie
        h.update(headers or {})
        content = b"" if body is None else json.dumps(body).encode()
        return await self.http.post(path, content=content, headers=h)

    async def delete(self, path: str, cookie: str = "", headers: dict | None = None):
        h = {"Origin": ORIGIN, "Content-Type": "application/json"}
        if cookie:
            h["Cookie"] = cookie
        h.update(headers or {})
        return await self.http.delete(path, headers=h)

    async def get(self, path: str, cookie: str = "", headers: dict | None = None):
        h = dict(headers or {})
        if cookie:
            h["Cookie"] = cookie
        return await self.http.get(path, headers=h)


def make_stack(client: Any = None, **env_over: str) -> Stack:
    """The app over a fake Chabi (FakeChabi unless ``client`` is given)."""
    clock = Clock()
    chabi = FakeChabi(clock)
    jwks = JWKS()
    upstream = httpx.AsyncClient(transport=httpx.MockTransport(jwks.handler))
    cfg = load(env(**env_over))
    app = build(cfg, client=client or chabi, http=upstream, clock=clock)
    deps = _deps_of(app)
    http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://backend.test")
    return Stack(app, http, chabi, clock, jwks, deps)


def _deps_of(app: Any) -> Any:
    inner = app
    while not hasattr(inner, "state"):
        inner = inner.app
    return inner.state.deps


@pytest.fixture
async def stack():
    s = make_stack()
    yield s
    await s.http.aclose()


def set_cookies(resp: httpx.Response) -> dict[str, str]:
    """Set-Cookie headers of a response by cookie name."""
    out = {}
    for h in resp.headers.get_list("set-cookie"):
        out[h.split("=", 1)[0]] = h
    return out


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()
