"""The browser API, /bff/* (CONTRACT.md section 5)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from starlette.responses import Response
from starlette.routing import Route

from .chabi.client import Tokens
from .chabi.errors import ChabiError, upstream
from .config import BACKEND, STACK
from .notes import TEXT_MESSAGE, Viewer, valid_text
from .refresher import refused
from .sealer import mfa_payload, session_payload
from .verifier import TokenError, str_list
from .web import DEFAULT_REFRESH_MAX_AGE, ApiError, Ctx, Deps, endpoint, log, read_json, string_member

_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
SIGNUP_CHECK_EMAIL = ("invalid_credentials", "email_not_verified", "mfa_required", "account_locked")


@dataclass
class Session:
    payload: dict[str, Any]
    claims: dict[str, Any]

    @property
    def access(self) -> str:
        return self.payload["access_token"]

    @property
    def session_id(self) -> str:
        return self.payload["session_id"]

    def viewer(self) -> Viewer:
        email = self.claims.get("email")
        return Viewer(
            sub=self.claims["sub"],
            email=email if isinstance(email, str) else "",
            roles=str_list(self.claims, "roles"),
            permissions=str_list(self.claims, "permissions"),
        )


def payload_from(tokens: Tokens, now: float, old_session_id: str = "") -> dict[str, Any]:
    if not tokens.session_id:  # section 3.3: an answer with no session ID is unreadable
        raise upstream()
    return {
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "expires_at": int(now) + int(tokens.expires_in),
        "session_id": tokens.session_id,
    }


def set_signed_in(ctx: Ctx, tokens: Tokens, old_session_id: str = "") -> None:
    ctx.set_session(
        payload_from(tokens, ctx.deps.clock(), old_session_id), tokens.refresh_expires_in or DEFAULT_REFRESH_MAX_AGE
    )


def open_session_cookie(ctx: Ctx) -> dict[str, Any] | None:
    """The session payload, or None; a cookie that fails to open is cleared (section 3.2)."""
    name = ctx.deps.cfg.cookie_name
    raw = ctx.request.cookies.get(name)
    if raw is None:
        return None
    payload = session_payload(ctx.deps.session_sealer.open(name, raw))
    if payload is None:
        ctx.clear(name)
    return payload


async def session(ctx: Ctx) -> Session:
    """A "session" endpoint: the cookie opens, section 4.2 runs, section 4.3 verifies."""
    deps = ctx.deps
    payload = open_session_cookie(ctx)
    if payload is None:
        raise ApiError("missing_session", "sign in first")
    now = deps.clock()
    if payload["expires_at"] - now < deps.cfg.refresh_leeway:
        try:
            tokens = await deps.refresher.refresh(payload["refresh_token"], payload["session_id"], ctx.meta)
        except ChabiError as err:
            if refused(err):
                ctx.clear(deps.cfg.cookie_name)
                raise
            if payload["expires_at"] <= now:  # not now, and the access token has expired
                raise
        else:
            payload = payload_from(tokens, now, payload["session_id"])
            ctx.set_session(payload, tokens.refresh_expires_in or DEFAULT_REFRESH_MAX_AGE)
    try:
        claims = await deps.verifier.verify(payload["access_token"], [deps.cfg.client_id])
    except TokenError as err:
        ctx.clear(deps.cfg.cookie_name)
        raise ApiError(err.code, "the session is no longer valid") from None
    ctx.user_session = True
    return Session(payload, claims)


# Handlers, in section order.


async def info(ctx: Ctx) -> Response:
    return ctx.json(200, {"stack": STACK, "backend": BACKEND, "transport": ctx.deps.cfg.transport})


def _had_mfa_cookie(ctx: Ctx) -> bool:
    return ctx.request.cookies.get(ctx.deps.cfg.mfa_cookie_name) is not None


async def signup(ctx: Ctx) -> Response:
    body = await read_json(ctx.request)
    name, email, password = (string_member(body, k) for k in ("name", "email", "password"))
    client = ctx.deps.client
    await client.register(email, password, name, ctx.meta)
    try:
        tokens = await client.login(email, password, ctx.meta)
    except ChabiError as err:
        if err.code in SIGNUP_CHECK_EMAIL:
            return ctx.json(202, {"status": "check_email"})
        raise
    set_signed_in(ctx, tokens)
    if _had_mfa_cookie(ctx):
        ctx.clear(ctx.deps.cfg.mfa_cookie_name)
    return ctx.json(201, {"status": "signed_in"})


def _mfa_lifetime(details: dict[str, str]) -> int:
    raw = details.get("expires_in")
    if raw is None:
        return 300  # missing: the default (CONTRACT.md section 3.3)
    if raw.isascii() and raw.isdecimal():
        return min(300, int(raw))
    return 0  # present but negative or not a number: refused by the caller


async def signin(ctx: Ctx) -> Response:
    body = await read_json(ctx.request)
    email, password = string_member(body, "email"), string_member(body, "password")
    try:
        tokens = await ctx.deps.client.login(email, password, ctx.meta)
    except ChabiError as err:
        if err.code != "mfa_required":
            raise
        mfa_token = err.details.get("mfa_token", "")
        if not mfa_token:
            raise upstream() from None
        lifetime = _mfa_lifetime(err.details)
        if lifetime <= 0:
            raise upstream() from None
        expires_at = int(ctx.deps.clock()) + lifetime
        ctx.set_mfa({"mfa_token": mfa_token, "expires_at": expires_at})
        return ctx.json(200, {"status": "mfa_required"})
    set_signed_in(ctx, tokens)
    if _had_mfa_cookie(ctx):
        ctx.clear(ctx.deps.cfg.mfa_cookie_name)
    return ctx.json(200, {"status": "signed_in"})


async def signin_mfa(ctx: Ctx) -> Response:
    deps = ctx.deps
    name = deps.cfg.mfa_cookie_name
    raw = ctx.request.cookies.get(name)
    payload = mfa_payload(deps.mfa_sealer.open(name, raw), deps.clock()) if raw is not None else None
    if payload is None:
        ctx.clear(name)
        raise ApiError("invalid_mfa_token", "sign in again")
    body = await read_json(ctx.request)
    code = string_member(body, "code")
    try:
        tokens = await deps.client.login_mfa(payload["mfa_token"], code, ctx.meta)
    except ChabiError as err:
        if err.code in ("invalid_mfa_token", "account_locked"):
            ctx.clear(name)
        raise
    set_signed_in(ctx, tokens)
    ctx.clear(name)
    return ctx.json(200, {"status": "signed_in"})


async def signout(ctx: Ctx) -> Response:
    deps = ctx.deps
    payload = open_session_cookie(ctx)
    if payload is not None:
        newest = deps.refresher.newest(payload["refresh_token"])
        deps.refresher.forget(payload["session_id"])
        try:
            await deps.client.logout(newest, ctx.meta)
        except ChabiError as err:
            log.warning("sign-out at Chabi failed: %s", err.code)
    ctx.clear(deps.cfg.cookie_name)
    ctx.clear(deps.cfg.mfa_cookie_name)
    return ctx.empty(204)


async def me(ctx: Ctx) -> Response:
    s = await session(ctx)
    p = await ctx.deps.client.me(s.access, ctx.meta)
    return ctx.json(
        200,
        {
            "sub": p.sub,
            "email": p.email,
            "name": p.name,
            "roles": p.roles,
            "permissions": p.permissions,
            "session_id": s.session_id,
        },
    )


async def me_live(ctx: Ctx) -> Response:
    s = await session(ctx)
    r = await ctx.deps.client.introspect(s.access, ctx.meta)
    if not r.active:
        ctx.clear(ctx.deps.cfg.cookie_name)
        raise ApiError("invalid_token", "the token is no longer active")
    return ctx.json(
        200,
        {
            "active": True,
            "sub": r.sub,
            "email": r.email,
            "roles": r.roles,
            "permissions": r.permissions,
            "session_id": r.session_id,
        },
    )


async def sessions(ctx: Ctx) -> Response:
    s = await session(ctx)
    items = await ctx.deps.client.sessions(s.access, ctx.meta)
    return ctx.json(
        200,
        {
            "items": [
                {
                    "id": x.id,
                    "ip": x.ip,
                    "user_agent": x.user_agent,
                    "created_at": x.created_at,
                    "current": x.id == s.session_id,
                }
                for x in items
            ]
        },
    )


async def revoke_session(ctx: Ctx) -> Response:
    sid = ctx.request.path_params["id"]
    if not _SESSION_ID_RE.fullmatch(sid):
        raise ApiError("not_found", "no such session")
    s = await session(ctx)
    await ctx.deps.client.revoke_session(s.access, sid, ctx.meta)
    if sid == s.session_id:
        ctx.deps.refresher.forget(sid)
        ctx.clear(ctx.deps.cfg.cookie_name)
    return ctx.empty(204)


async def mfa(ctx: Ctx) -> Response:
    s = await session(ctx)
    st = await ctx.deps.client.mfa(s.access, ctx.meta)
    return ctx.json(200, {"enabled": st.enabled, "recovery_codes_left": st.recovery_codes_left})


async def begin_totp(ctx: Ctx) -> Response:
    s = await session(ctx)
    password = string_member(await read_json(ctx.request), "password")
    setup = await ctx.deps.client.begin_totp(s.access, password, ctx.meta)
    return ctx.json(200, {"secret": setup.secret, "otpauth_uri": setup.otpauth_uri})


async def confirm_totp(ctx: Ctx) -> Response:
    s = await session(ctx)
    code = string_member(await read_json(ctx.request), "code")
    codes = await ctx.deps.client.confirm_totp(s.access, code, ctx.meta)
    return ctx.json(200, {"recovery_codes": codes})


# Notes: shared by /bff (here) and /api (resource.py).


def need_permission(v: Viewer, permission: str) -> None:
    if not v.can(permission):
        raise ApiError("forbidden", f"needs the {permission} permission")


async def notes_list(ctx: Ctx, v: Viewer) -> Response:
    need_permission(v, "notes:read")
    return ctx.json(200, {"items": ctx.deps.notes.list(v)})


async def notes_add(ctx: Ctx, v: Viewer) -> Response:
    need_permission(v, "notes:write")
    body = await read_json(ctx.request)
    text = body.get("text", "")
    if not valid_text(text):
        raise ApiError("validation_failed", "invalid note", {"text": TEXT_MESSAGE})
    return ctx.json(201, ctx.deps.notes.add(v, text))


async def notes_delete(ctx: Ctx, v: Viewer) -> Response:
    need_permission(v, "notes:write")
    result = ctx.deps.notes.delete(v, ctx.request.path_params["id"])
    if result == "not_found":
        raise ApiError("not_found", "no such note")
    if result == "forbidden":
        raise ApiError("forbidden", "only the author or an editor may delete this note")
    return ctx.empty(204)


async def reports(ctx: Ctx, v: Viewer) -> Response:
    if not v.has_role("editor"):
        raise ApiError("forbidden", "needs the editor role")
    return ctx.json(200, ctx.deps.notes.report())


def with_session(fn):
    async def run(ctx: Ctx) -> Response:
        s = await session(ctx)
        return await fn(ctx, s.viewer())

    return run


def routes(deps: Deps) -> list[Route]:
    def r(path: str, fn, methods: list[str]) -> Route:
        return Route(path, endpoint(deps, fn), methods=methods)

    return [
        r("/bff/info", info, ["GET"]),
        r("/bff/signup", signup, ["POST"]),
        r("/bff/signin", signin, ["POST"]),
        r("/bff/signin/mfa", signin_mfa, ["POST"]),
        r("/bff/signout", signout, ["POST"]),
        r("/bff/me", me, ["GET"]),
        r("/bff/me/live", me_live, ["GET"]),
        r("/bff/sessions", sessions, ["GET"]),
        r("/bff/sessions/{id}", revoke_session, ["DELETE"]),
        r("/bff/mfa", mfa, ["GET"]),
        r("/bff/mfa/totp", begin_totp, ["POST"]),
        r("/bff/mfa/totp/confirm", confirm_totp, ["POST"]),
        Route("/bff/notes", endpoint(deps, _notes_collection(with_session)), methods=["GET", "POST"]),
        r("/bff/notes/{id}", with_session(notes_delete), ["DELETE"]),
        r("/bff/reports", with_session(reports), ["GET"]),
    ]


def _notes_collection(wrap):
    async def get_or_post(ctx: Ctx, v: Viewer) -> Response:
        if ctx.request.method == "POST":
            return await notes_add(ctx, v)
        return await notes_list(ctx, v)

    return wrap(get_or_post)
