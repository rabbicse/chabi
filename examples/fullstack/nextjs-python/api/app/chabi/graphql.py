"""Chabi over GraphQL: POST CHABI_URL/graphql with the documents in graphql/, which are
copied from CONTRACT.md section 10 (a test compares them)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx

from . import client as c
from .errors import from_parts, unavailable, upstream

DOCUMENTS_DIR = Path(__file__).with_name("graphql")


def load_documents() -> dict[str, str]:
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(DOCUMENTS_DIR.glob("*.graphql"))}


def tokens_from(t: Any) -> c.Tokens:
    return c.Tokens(
        access_token=c.s(t, "accessToken"),
        expires_in=c.i(t, "expiresIn"),
        refresh_token=c.s(t, "refreshToken"),
        refresh_expires_in=c.i(t, "refreshExpiresIn", optional=True),
        session_id=c.s(t, "sessionId", optional=True),
    )


class GraphQLClient:
    name = "graphql"

    def __init__(self, base_url: str, client_id: str, client_secret: str, http: httpx.AsyncClient | None = None):
        self._url = base_url.rstrip("/") + "/graphql"
        self._app = c.basic(client_id, client_secret)
        self._http = http or httpx.AsyncClient(timeout=c.TIMEOUT_SECONDS, follow_redirects=False)
        self._docs = load_documents()

    async def close(self) -> None:
        await self._http.aclose()

    async def _call(self, op: str, field: str, auth: str, meta: c.ClientMeta, variables: dict[str, Any]) -> Any:
        body = {"query": self._docs[op], "operationName": op, "variables": variables}
        headers = c.headers_for(meta, auth)
        headers["Content-Type"] = "application/json"
        try:
            resp = await self._http.post(
                self._url, headers=headers, json=body, timeout=c.TIMEOUT_SECONDS, follow_redirects=False
            )
        except httpx.HTTPError:
            raise unavailable() from None
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        errors = payload.get("errors") if isinstance(payload, dict) else None
        if isinstance(errors, list) and errors:
            first = errors[0] if isinstance(errors[0], dict) else {}
            ext = first.get("extensions") if isinstance(first.get("extensions"), dict) else {}
            raise from_parts(ext.get("code"), first.get("message"), ext.get("details"))
        if resp.status_code in (502, 503, 504):
            raise unavailable()
        if resp.status_code != 200 or not isinstance(payload, dict):
            raise upstream()
        data = payload.get("data")
        value = data.get(field) if isinstance(data, dict) else None
        if value is None:
            raise upstream()
        return value

    async def register(self, email: str, password: str, name: str, meta: c.ClientMeta) -> None:
        await self._call(
            "Register", "register", self._app, meta, {"email": email, "password": password, "name": name or None}
        )

    async def login(self, email: str, password: str, meta: c.ClientMeta) -> c.Tokens:
        r = await self._call("Login", "login", self._app, meta, {"email": email, "password": password})
        return tokens_from(c.obj(r, "tokens"))

    async def login_mfa(self, mfa_token: str, code: str, meta: c.ClientMeta) -> c.Tokens:
        r = await self._call("LoginMfa", "loginMfa", self._app, meta, {"mfaToken": mfa_token, "mfaCode": code})
        return tokens_from(c.obj(r, "tokens"))

    async def refresh(self, refresh_token: str, meta: c.ClientMeta) -> c.Tokens:
        r = await self._call("Refresh", "refresh", self._app, meta, {"refreshToken": refresh_token})
        return tokens_from(r)

    async def logout(self, refresh_token: str, meta: c.ClientMeta) -> None:
        r = await self._call("Logout", "logout", self._app, meta, {"refreshToken": refresh_token})
        if r is not True:
            raise upstream()

    async def introspect(self, token: str, meta: c.ClientMeta) -> c.Introspection:
        d = await self._call("IntrospectToken", "introspectToken", self._app, meta, {"token": token})
        if not c.b(d, "active"):
            return c.Introspection(active=False)
        return c.Introspection(
            active=True,
            sub=c.s(d, "subject"),
            email=c.s(d, "email", optional=True),
            roles=c.strs(d, "roles"),
            permissions=c.strs(d, "permissions"),
            session_id=c.s(d, "sessionId", optional=True),
        )

    async def me(self, access: str, meta: c.ClientMeta) -> c.Profile:
        d = await self._call("Me", "me", c.bearer(access), meta, {})
        u = c.obj(d, "user")
        return c.Profile(
            sub=c.s(u, "id"),
            email=c.s(u, "email"),
            name=c.s(u, "name", optional=True),
            roles=c.strs(d, "roles"),
            permissions=c.strs(d, "permissions"),
        )

    async def sessions(self, access: str, meta: c.ClientMeta) -> list[c.Session]:
        d = await self._call("MySessions", "mySessions", c.bearer(access), meta, {})
        items = d.get("items") if isinstance(d, dict) else None
        if not isinstance(items, list):
            raise upstream()
        return [
            c.Session(
                id=c.s(x, "id"),
                ip=c.s(x, "ip", optional=True),
                user_agent=c.s(x, "userAgent", optional=True),
                created_at=c.rfc3339(x.get("createdAt") if isinstance(x, dict) else None),
            )
            for x in items
        ]

    async def revoke_session(self, access: str, session_id: str, meta: c.ClientMeta) -> None:
        r = await self._call("RevokeMySession", "revokeMySession", c.bearer(access), meta, {"sessionId": session_id})
        if r is not True:
            raise upstream()

    async def mfa(self, access: str, meta: c.ClientMeta) -> c.MFAStatus:
        d = await self._call("MyMfa", "myMfa", c.bearer(access), meta, {})
        return c.MFAStatus(enabled=c.b(d, "enabled"), recovery_codes_left=c.i(d, "recoveryCodesLeft", optional=True))

    async def begin_totp(self, access: str, password: str, meta: c.ClientMeta) -> c.TOTPSetup:
        d = await self._call("BeginTotp", "beginTotp", c.bearer(access), meta, {"password": password})
        return c.TOTPSetup(secret=c.s(d, "secret"), otpauth_uri=c.s(d, "otpauthUri"))

    async def confirm_totp(self, access: str, code: str, meta: c.ClientMeta) -> list[str]:
        d = await self._call("ConfirmTotp", "confirmTotp", c.bearer(access), meta, {"mfaCode": code})
        if not isinstance(d, list) or not all(isinstance(x, str) for x in d):
            raise upstream()
        return list(d)
