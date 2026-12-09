"""Chabi over REST: CHABI_URL/api/v1/... (CONTRACT.md section 10)."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from . import client as c
from .errors import ChabiError, from_parts, unavailable, upstream


def tokens_from(data: dict) -> c.Tokens:
    return c.Tokens(
        access_token=c.s(data, "access_token"),
        expires_in=c.i(data, "expires_in"),
        refresh_token=c.s(data, "refresh_token"),
        refresh_expires_in=c.i(data, "refresh_expires_in", optional=True),
        session_id=c.s(data, "session_id", optional=True),
    )


class RestClient:
    name = "rest"

    def __init__(self, base_url: str, client_id: str, client_secret: str, http: httpx.AsyncClient | None = None):
        self._base = base_url.rstrip("/")
        self._app = c.basic(client_id, client_secret)
        self._http = http or httpx.AsyncClient(timeout=c.TIMEOUT_SECONDS, follow_redirects=False)

    async def close(self) -> None:
        await self._http.aclose()

    async def _call(
        self, method: str, path: str, auth: str, meta: c.ClientMeta, body: Any = None, ok: int = 200
    ) -> Any:
        try:
            resp = await self._http.request(
                method,
                self._base + path,
                headers=c.headers_for(meta, auth),
                json=body,
                timeout=c.TIMEOUT_SECONDS,
                follow_redirects=False,
            )
        except httpx.HTTPError:
            raise unavailable() from None
        if resp.status_code >= 400:
            raise _error(resp)
        if resp.status_code != ok:
            raise upstream()
        if ok != 200:  # 201 (register) and 204 bodies are not used
            return None
        try:
            payload = resp.json()
        except ValueError:
            raise upstream() from None
        if not isinstance(payload, dict) or "data" not in payload:
            raise upstream()
        return payload["data"]

    async def register(self, email: str, password: str, name: str, meta: c.ClientMeta) -> None:
        body: dict[str, str] = {"email": email, "password": password}
        if name:
            body["name"] = name
        await self._call("POST", "/api/v1/auth/register", self._app, meta, body, ok=201)

    async def login(self, email: str, password: str, meta: c.ClientMeta) -> c.Tokens:
        data = await self._call("POST", "/api/v1/auth/login", self._app, meta, {"email": email, "password": password})
        return tokens_from(data)

    async def login_mfa(self, mfa_token: str, code: str, meta: c.ClientMeta) -> c.Tokens:
        data = await self._call(
            "POST", "/api/v1/auth/login/mfa", self._app, meta, {"mfa_token": mfa_token, "mfa_code": code}
        )
        return tokens_from(data)

    async def refresh(self, refresh_token: str, meta: c.ClientMeta) -> c.Tokens:
        data = await self._call("POST", "/api/v1/auth/refresh", self._app, meta, {"refresh_token": refresh_token})
        return tokens_from(data)

    async def logout(self, refresh_token: str, meta: c.ClientMeta) -> None:
        await self._call("POST", "/api/v1/auth/logout", self._app, meta, {"refresh_token": refresh_token}, ok=204)

    async def introspect(self, token: str, meta: c.ClientMeta) -> c.Introspection:
        d = await self._call("POST", "/api/v1/auth/introspect", self._app, meta, {"token": token})
        if not c.b(d, "active"):
            return c.Introspection(active=False)
        return c.Introspection(
            active=True,
            sub=c.s(d, "sub"),
            email=c.s(d, "email", optional=True),
            roles=c.strs(d, "roles"),
            permissions=c.strs(d, "permissions"),
            session_id=c.s(d, "sid", optional=True),
        )

    async def me(self, access: str, meta: c.ClientMeta) -> c.Profile:
        d = await self._call("GET", "/api/v1/users/me", c.bearer(access), meta)
        return c.Profile(
            sub=c.s(d, "id"),
            email=c.s(d, "email"),
            name=c.s(d, "name", optional=True),
            roles=c.strs(d, "roles"),
            permissions=c.strs(d, "permissions"),
        )

    async def sessions(self, access: str, meta: c.ClientMeta) -> list[c.Session]:
        d = await self._call("GET", "/api/v1/users/me/sessions?limit=100", c.bearer(access), meta)
        if not isinstance(d, list):
            raise upstream()
        return [
            c.Session(
                id=c.s(x, "id"),
                ip=c.s(x, "ip", optional=True),
                user_agent=c.s(x, "user_agent", optional=True),
                created_at=c.rfc3339(x.get("created_at") if isinstance(x, dict) else None),
            )
            for x in d
        ]

    async def revoke_session(self, access: str, session_id: str, meta: c.ClientMeta) -> None:
        path = "/api/v1/users/me/sessions/" + quote(session_id, safe="")
        await self._call("DELETE", path, c.bearer(access), meta, ok=204)

    async def mfa(self, access: str, meta: c.ClientMeta) -> c.MFAStatus:
        d = await self._call("GET", "/api/v1/users/me/mfa", c.bearer(access), meta)
        return c.MFAStatus(enabled=c.b(d, "enabled"), recovery_codes_left=c.i(d, "recovery_codes_left", optional=True))

    async def begin_totp(self, access: str, password: str, meta: c.ClientMeta) -> c.TOTPSetup:
        d = await self._call("POST", "/api/v1/users/me/mfa/totp", c.bearer(access), meta, {"password": password})
        return c.TOTPSetup(secret=c.s(d, "secret"), otpauth_uri=c.s(d, "otpauth_uri"))

    async def confirm_totp(self, access: str, code: str, meta: c.ClientMeta) -> list[str]:
        d = await self._call(
            "POST", "/api/v1/users/me/mfa/totp/confirm", c.bearer(access), meta, {"mfa_code": code}
        )
        return c.strs(d, "recovery_codes")


def _error(resp: httpx.Response) -> ChabiError:
    """Section 8.4, REST: ``{"error": {"code", "message", "details"?}}``."""
    try:
        payload = resp.json()
        err = payload.get("error") if isinstance(payload, dict) else None
    except ValueError:
        err = None
    if isinstance(err, dict) and isinstance(err.get("code"), str) and err["code"]:
        return from_parts(err.get("code"), err.get("message"), err.get("details"))
    if resp.status_code in (502, 503, 504):
        return unavailable()
    return upstream()
