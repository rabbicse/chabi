"""The Bearer API, /api/* (CONTRACT.md section 6): cookies ignored, no CSRF check, no
Chabi call except fetching the key set."""

from __future__ import annotations

from starlette.responses import Response
from starlette.routing import Route

from . import bff
from .notes import Viewer
from .verifier import TokenError, str_list
from .web import ApiError, Ctx, Deps, endpoint


def bearer_token(ctx: Ctx) -> str:
    header = ctx.request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or " " in token:
        raise ApiError("missing_token", "send Authorization: Bearer <access token>")
    return token


async def claims(ctx: Ctx) -> dict:
    token = bearer_token(ctx)
    try:
        return await ctx.deps.verifier.verify(token, ctx.deps.cfg.api_audiences)
    except TokenError as err:
        raise ApiError(err.code, "the token was refused") from None


def viewer(c: dict) -> Viewer:
    email = c.get("email")
    return Viewer(
        sub=c["sub"],
        email=email if isinstance(email, str) else "",
        roles=str_list(c, "roles"),
        permissions=str_list(c, "permissions"),
    )


async def me(ctx: Ctx) -> Response:
    c = await claims(ctx)
    v = viewer(c)
    return ctx.json(
        200, {"sub": v.sub, "email": v.email, "roles": v.roles, "permissions": v.permissions, "session_id": c["sid"]}
    )


def with_bearer(fn):
    async def run(ctx: Ctx) -> Response:
        return await fn(ctx, viewer(await claims(ctx)))

    return run


async def notes(ctx: Ctx, v: Viewer) -> Response:
    if ctx.request.method == "POST":
        return await bff.notes_add(ctx, v)
    return await bff.notes_list(ctx, v)


def routes(deps: Deps) -> list[Route]:
    def r(path: str, fn, methods: list[str]) -> Route:
        return Route(path, endpoint(deps, fn, bearer=True), methods=methods)

    return [
        r("/api/me", me, ["GET"]),
        r("/api/notes", with_bearer(notes), ["GET", "POST"]),
        r("/api/notes/{id}", with_bearer(bff.notes_delete), ["DELETE"]),
        r("/api/reports", with_bearer(bff.reports), ["GET"]),
    ]
