"""Error parity: the same Chabi error gives the same BFF status, code and headers on
every transport (CONTRACT.md sections 8.3 and 8.4), and so does Chabi not answering."""

from __future__ import annotations

import grpc
import httpx
import pytest

from app.chabi.graphql import GraphQLClient
from app.chabi.grpc import GrpcClient
from app.chabi.rest import RestClient

from .conftest import CLIENT_ID, CLIENT_SECRET, make_stack
from .fakes import Scenario, graphql_handler, grpc_abort, rest_handler, start_grpc

# (Chabi's code, details) -> (BFF status, BFF code) for POST /bff/signin
TABLE = [
    ("validation_failed", {"email": "invalid"}, 400, "validation_failed"),
    ("invalid_request", {}, 400, "invalid_request"),
    ("invalid_client", {}, 401, "invalid_client"),
    ("invalid_credentials", {}, 401, "invalid_credentials"),
    ("account_disabled", {}, 403, "account_disabled"),
    ("email_not_verified", {}, 403, "email_not_verified"),
    ("origin_not_allowed", {}, 403, "origin_not_allowed"),
    ("not_found", {}, 404, "not_found"),
    ("conflict", {}, 409, "conflict"),
    ("payload_too_large", {}, 413, "payload_too_large"),
    ("account_locked", {"retry_after_seconds": "60"}, 423, "account_locked"),
    ("rate_limited", {"retry_after_seconds": "9"}, 429, "rate_limited"),
    ("internal_error", {}, 502, "upstream_error"),
    ("invalid_query", {}, 502, "upstream_error"),
    ("something_new", {}, 502, "upstream_error"),
]


async def stack_for(kind: str, sc: Scenario):
    server = None
    if kind == "rest":
        client = RestClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                            httpx.AsyncClient(transport=httpx.MockTransport(rest_handler(sc))))
    elif kind == "graphql":
        client = GraphQLClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                               httpx.AsyncClient(transport=httpx.MockTransport(graphql_handler(sc))))
    else:
        server, target = await start_grpc(sc)
        client = GrpcClient(target, CLIENT_ID, CLIENT_SECRET)
    return make_stack(client=client), client, server


async def answer(kind: str, sc: Scenario, path: str = "/bff/signin") -> tuple:
    stack, client, server = await stack_for(kind, sc)
    try:
        r = await stack.post(path, {"email": "a", "password": "b"})
        return r.status_code, r.json(), r.headers.get("retry-after"), r.headers.get_list("set-cookie")
    finally:
        await client.close()
        if server is not None:
            await server.stop(None)


@pytest.mark.parametrize("code,details,status,bff_code", TABLE, ids=[t[0] for t in TABLE])
async def test_same_error_same_answer_on_every_transport(code, details, status, bff_code):
    answers = {}
    for kind in ("rest", "graphql", "grpc"):
        answers[kind] = await answer(kind, Scenario(error=(code, "message from chabi", details)))
    assert answers["rest"] == answers["graphql"] == answers["grpc"], answers
    got_status, body, retry, cookies = answers["rest"]
    assert (got_status, body["error"]["code"]) == (status, bff_code)
    assert cookies == []
    if status in (423, 429):
        assert retry == details["retry_after_seconds"]
    if bff_code == "validation_failed":
        assert body["error"]["details"] == details
    else:
        assert "details" not in body["error"]


async def test_mfa_required_same_on_every_transport():
    answers = {}
    for kind in ("rest", "graphql", "grpc"):
        status, body, _, cookies = await answer(
            kind, Scenario(error=("mfa_required", "m", {"mfa_token": "tok-xyz", "expires_in": "300"}))
        )
        assert [c.split("=", 1)[0] for c in cookies] == ["chabi-nextjs-python-mfa"]
        answers[kind] = (status, body)
    assert answers["rest"] == answers["graphql"] == answers["grpc"] == (200, {"status": "mfa_required"})


async def test_no_answer_same_on_every_transport():
    async def unavailable(context):
        await grpc_abort(context, grpc.StatusCode.UNAVAILABLE, "down", None)

    answers = {
        "rest": await answer("rest", Scenario(raw=httpx.Response(503))),
        "graphql": await answer("graphql", Scenario(raw=httpx.Response(503))),
        "grpc": await answer("grpc", Scenario(raw=unavailable)),
    }
    assert answers["rest"] == answers["graphql"] == answers["grpc"]
    assert answers["rest"][0] == 503 and answers["rest"][1]["error"]["code"] == "chabi_unavailable"


# Session endpoints: refusals on Refresh and on a user call, through /bff/me.
SESSION_CASES = [
    ("refresh", "invalid_refresh_token", 401),
    ("refresh", "refresh_token_reused", 401),
    ("refresh", "invalid_client", 401),
    ("refresh", "account_disabled", 403),
    ("me", "invalid_token", 401),
    ("me", "unauthenticated", 401),
]


@pytest.mark.parametrize("path,code,status", SESSION_CASES, ids=[f"{p}-{c}" for p, c, _ in SESSION_CASES])
async def test_session_refusals_same_on_every_transport(path, code, status):
    answers = {}
    for kind in ("rest", "graphql", "grpc"):
        sc = Scenario(error=(code, "message from chabi", {}))
        stack, client, server = await stack_for(kind, sc)
        try:
            cookie = stack.session_cookie(expires_in=10 if path == "refresh" else 900)
            r = await stack.get("/bff/me", cookie)
            answers[kind] = (r.status_code, r.json(), r.headers.get_list("set-cookie"))
            assert [s.op for s in sc.seen] == [path]
        finally:
            await client.close()
            if server is not None:
                await server.stop(None)
    assert answers["rest"] == answers["graphql"] == answers["grpc"], answers
    got_status, body, cookies = answers["rest"]
    assert (got_status, body["error"]["code"]) == (status, code)
    assert cookies == ["chabi-nextjs-python=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"]
