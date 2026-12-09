"""The three ChabiClient implementations against fakes (CONTRACT.md sections 4.4, 4.8,
8.4 and 10): credentials per call, forwarded address and user agent, field mapping and
error reading."""

from __future__ import annotations

import re
from pathlib import Path

import grpc
import httpx
import pytest

from app.chabi.client import ClientMeta, Introspection, MFAStatus, Profile, Session, Tokens, TOTPSetup
from app.chabi.errors import ChabiError
from app.chabi.graphql import GraphQLClient, load_documents
from app.chabi.grpc import GrpcClient
from app.chabi.rest import RestClient

from .conftest import CLIENT_ID, CLIENT_SECRET, b64
from .fakes import Scenario, graphql_handler, rest_handler, start_grpc

BASIC = "Basic " + b64(f"{CLIENT_ID}:{CLIENT_SECRET}")
META = ClientMeta(user_agent="Mozilla/5.0 (Test) é", forwarded_for="203.0.113.7")
TRANSPORTS = ["rest", "graphql", "grpc"]


@pytest.fixture
async def transport(request):
    """(kind, client, scenario) for one transport."""
    sc = Scenario()
    kind = request.param
    server = None
    if kind == "rest":
        client = RestClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                            httpx.AsyncClient(transport=httpx.MockTransport(rest_handler(sc))))
    elif kind == "graphql":
        client = GraphQLClient("http://chabi.test/", CLIENT_ID, CLIENT_SECRET,
                               httpx.AsyncClient(transport=httpx.MockTransport(graphql_handler(sc))))
    else:
        server, target = await start_grpc(sc)
        client = GrpcClient(target, CLIENT_ID, CLIENT_SECRET)
    yield kind, client, sc
    await client.close()
    if server is not None:
        await server.stop(None)


def check_meta(kind: str, seen) -> None:
    assert seen.forwarded_for == "203.0.113.7"
    if kind == "grpc":
        # gRPC owns user-agent; the channel's is sent (section 4.4).
        assert seen.user_agent.startswith("chabi-example/nextjs-python")
    else:
        assert seen.user_agent == "Mozilla/5.0 (Test) é"


APP_CALLS = [
    ("register", ("ada@example.com", "pw", "Ada"), None),
    ("login", ("ada@example.com", "pw"), Tokens("access-1", 900, "refresh-1", 86400, "sess-1")),
    ("login_mfa", ("mfa-tok", "123456"), Tokens("access-1", 900, "refresh-1", 86400, "sess-1")),
    ("refresh", ("refresh-0",), Tokens("access-1", 900, "refresh-1", 86400, "sess-1")),
    ("logout", ("refresh-0",), None),
    ("introspect", ("access-0",),
     Introspection(True, "user-1", "ada@example.com", ["reader"], ["notes:read"], "sess-1")),
]
USER_CALLS = [
    ("me", (), Profile("user-1", "ada@example.com", "Ada", ["reader"], ["notes:read"])),
    ("sessions", (), [Session("sess-1", "10.0.0.1", "UA", "2026-12-09T08:11:12Z")]),
    ("revoke_session", ("sess-2",), None),
    ("mfa", (), MFAStatus(True, 7)),
    ("begin_totp", ("pw",), TOTPSetup("SECRET", "otpauth://totp/x")),
    ("confirm_totp", ("123456",), ["A-B-C-D"]),
]


@pytest.mark.parametrize("transport", TRANSPORTS, indirect=True)
@pytest.mark.parametrize("op,args,want", APP_CALLS, ids=[c[0] for c in APP_CALLS])
async def test_app_calls_use_basic(transport, op, args, want):
    kind, client, sc = transport
    got = await getattr(client, op)(*args, META)
    assert got == want
    seen = sc.last()
    assert seen.op == op
    assert seen.authorization == BASIC
    check_meta(kind, seen)
    # credentials never in the body or arguments
    assert CLIENT_SECRET not in repr(seen.args) and "client_secret" not in seen.args


@pytest.mark.parametrize("transport", TRANSPORTS, indirect=True)
@pytest.mark.parametrize("op,args,want", USER_CALLS, ids=[c[0] for c in USER_CALLS])
async def test_user_calls_use_bearer(transport, op, args, want):
    kind, client, sc = transport
    got = await getattr(client, op)("user-access", *args, META)
    assert got == want
    seen = sc.last()
    assert seen.op == op
    assert seen.authorization == "Bearer user-access"
    check_meta(kind, seen)


@pytest.mark.parametrize("transport", TRANSPORTS, indirect=True)
async def test_arguments(transport):
    kind, client, sc = transport
    await client.login_mfa("mfa-tok", "123456", META)
    await client.register("a@x", "pw", "", META)
    await client.sessions("t", META)
    await client.revoke_session("t", "sess-2", META)
    mfa, reg, sess, rev = (s.args for s in sc.seen)
    if kind == "rest":
        assert mfa == {"mfa_token": "mfa-tok", "mfa_code": "123456"}
        assert reg == {"email": "a@x", "password": "pw"}  # name omitted when ""
        assert sess == {"limit": "100"}
        assert rev == {"raw_path": "/api/v1/users/me/sessions/sess-2"}
    elif kind == "graphql":
        assert mfa == {"mfaToken": "mfa-tok", "mfaCode": "123456"}
        assert reg == {"email": "a@x", "password": "pw", "name": None}
        assert sess == {}
        assert rev == {"sessionId": "sess-2"}
    else:
        assert mfa == {"mfa_token": "mfa-tok", "mfa_code": "123456"}
        assert reg == {"email": "a@x", "password": "pw"}
        assert sess == {"limit": 100}
        assert rev == {"session_id": "sess-2"}


async def test_rest_path_escapes_session_id():
    sc = Scenario()
    client = RestClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                        httpx.AsyncClient(transport=httpx.MockTransport(rest_handler(sc))))
    await client.revoke_session("t", "a/b c", META)
    assert sc.last().args == {"raw_path": "/api/v1/users/me/sessions/a%2Fb%20c"}


async def test_no_forwarded_for_when_empty():
    sc = Scenario()
    client = RestClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                        httpx.AsyncClient(transport=httpx.MockTransport(rest_handler(sc))))
    await client.me("t", ClientMeta())
    assert sc.last().forwarded_for is None


@pytest.mark.parametrize("transport", TRANSPORTS, indirect=True)
async def test_mfa_required_details_read_from_each_transport(transport):
    kind, client, sc = transport
    sc.error = ("mfa_required", "second factor needed", {"mfa_token": "the-mfa-token", "expires_in": "300"})
    with pytest.raises(ChabiError) as e:
        await client.login("a", "b", META)
    assert e.value.code == "mfa_required"
    assert e.value.details == {"mfa_token": "the-mfa-token", "expires_in": "300"}  # request_id dropped
    assert "the-mfa-token" not in repr(e.value) and "the-mfa-token" not in str(e.value)


@pytest.mark.parametrize("transport", TRANSPORTS, indirect=True)
async def test_validation_details_read(transport):
    kind, client, sc = transport
    sc.error = ("validation_failed", "bad input", {"password": "too short"})
    with pytest.raises(ChabiError) as e:
        await client.register("a", "b", "", META)
    assert (e.value.code, e.value.message, e.value.details) == ("validation_failed", "bad input", {"password": "too short"})


# Failures that are not Chabi's error shape.


@pytest.mark.parametrize(
    "resp,code",
    [
        (httpx.Response(503), "chabi_unavailable"),
        (httpx.Response(502, text="<html>bad gateway</html>"), "chabi_unavailable"),
        (httpx.Response(504), "chabi_unavailable"),
        (httpx.Response(500, text="<html>oops</html>"), "upstream_error"),
        (httpx.Response(200, text="not json"), "upstream_error"),
        (httpx.Response(200, json={"data": {"access_token": 5}}), "upstream_error"),
        (httpx.Response(200, json={"nodata": 1}), "upstream_error"),
        (httpx.Response(302, headers={"Location": "http://elsewhere"}), "upstream_error"),
        (httpx.Response(401, json={"error": {"message": "no code"}}), "upstream_error"),
    ],
)
async def test_rest_unreadable(resp, code):
    sc = Scenario(raw=resp)
    client = RestClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                        httpx.AsyncClient(transport=httpx.MockTransport(rest_handler(sc))))
    with pytest.raises(ChabiError) as e:
        await client.login("a", "b", META)
    assert e.value.code == code


@pytest.mark.parametrize(
    "resp,code",
    [
        (httpx.Response(503), "chabi_unavailable"),
        (httpx.Response(200, json={"data": {"login": None}}), "upstream_error"),
        (httpx.Response(200, json={"data": None}), "upstream_error"),
        (httpx.Response(200, text="garbage"), "upstream_error"),
        (httpx.Response(500, text="oops"), "upstream_error"),
        (httpx.Response(400, json={"errors": [{"message": "x", "extensions": {"code": "invalid_query"}}]}),
         "invalid_query"),
        (httpx.Response(200, json={"errors": [{"message": "x"}]}), "upstream_error"),
    ],
)
async def test_graphql_unreadable(resp, code):
    sc = Scenario(raw=resp)
    client = GraphQLClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                           httpx.AsyncClient(transport=httpx.MockTransport(graphql_handler(sc))))
    with pytest.raises(ChabiError) as e:
        await client.login("a", "b", META)
    assert e.value.code == code


@pytest.mark.parametrize("transport", ["rest", "graphql"], indirect=True)
async def test_connection_refused_is_unavailable(transport):
    kind, client, sc = transport

    def refuse(request):
        raise httpx.ConnectError("refused", request=request)

    client._http = httpx.AsyncClient(transport=httpx.MockTransport(refuse))
    with pytest.raises(ChabiError) as e:
        await client.login("a", "b", META)
    assert e.value.code == "chabi_unavailable"


@pytest.mark.parametrize(
    "status,info_domain,code",
    [
        (grpc.StatusCode.UNAVAILABLE, None, "chabi_unavailable"),
        (grpc.StatusCode.DEADLINE_EXCEEDED, None, "chabi_unavailable"),
        (grpc.StatusCode.INTERNAL, None, "upstream_error"),
        (grpc.StatusCode.UNAUTHENTICATED, "other.example", "upstream_error"),
        (grpc.StatusCode.UNAVAILABLE, "chabi", "rate_limited"),  # Chabi's detail wins
    ],
)
async def test_grpc_unreadable(status, info_domain, code):
    from google.rpc import error_details_pb2

    from .fakes import grpc_abort

    async def fail(context):
        info = None
        if info_domain:
            info = error_details_pb2.ErrorInfo(reason="rate_limited", domain=info_domain)
        await grpc_abort(context, status, "x", info)

    sc = Scenario(raw=fail)
    server, target = await start_grpc(sc)
    client = GrpcClient(target, CLIENT_ID, CLIENT_SECRET)
    try:
        with pytest.raises(ChabiError) as e:
            await client.login("a", "b", META)
        assert e.value.code == code
    finally:
        await client.close()
        await server.stop(None)


async def test_grpc_connection_refused_is_unavailable():
    sc = Scenario()
    server, target = await start_grpc(sc)
    await server.stop(None)
    client = GrpcClient(target, CLIENT_ID, CLIENT_SECRET)
    try:
        with pytest.raises(ChabiError) as e:
            await client.login("a", "b", META)
        assert e.value.code == "chabi_unavailable"
    finally:
        await client.close()


def test_graphql_documents_are_the_contracts():
    contract = (Path(__file__).resolve().parents[3] / "CONTRACT.md").read_text(encoding="utf-8")
    blocks = re.findall(r"```graphql\n(.*?)```", contract, re.S)
    assert len(blocks) == 12
    want = {re.match(r"(?:query|mutation) (\w+)", b).group(1): b for b in blocks}
    assert load_documents() == want


# Answers missing a required field are upstream_error on every transport. In proto3 a
# missing field reads as its zero value, so gRPC treats "" / 0 / unset as missing.


def _grpc_missing():
    from google.protobuf.timestamp_pb2 import Timestamp

    from chabi.v1 import account_pb2, auth_pb2, types_pb2

    tok = dict(access_token="a", expires_in=900, refresh_token="r", refresh_expires_in=86400, session_id="s")
    return {
        "login expires_in 0": ("login", auth_pb2.LoginResponse(tokens=types_pb2.Tokens(**{**tok, "expires_in": 0}))),
        "login no refresh_token": (
            "login", auth_pb2.LoginResponse(tokens=types_pb2.Tokens(**{**tok, "refresh_token": ""}))),
        "login no access_token": ("login", auth_pb2.LoginResponse(tokens=types_pb2.Tokens(**{**tok, "access_token": ""}))),
        "login no tokens": ("login", auth_pb2.LoginResponse()),
        "introspect no subject": ("introspect", auth_pb2.IntrospectResponse(active=True, email="e")),
        "me no email": ("me", account_pb2.GetMeResponse(user=types_pb2.User(id="user-1"))),
        "me no id": ("me", account_pb2.GetMeResponse(user=types_pb2.User(email="e"))),
        "sessions created_at unset": ("sessions", account_pb2.ListMySessionsResponse(
            sessions=[types_pb2.Session(id="s1")])),
        "sessions created_at 0": ("sessions", account_pb2.ListMySessionsResponse(
            sessions=[types_pb2.Session(id="s1", created_at=Timestamp(seconds=0))])),
        "sessions no id": ("sessions", account_pb2.ListMySessionsResponse(
            sessions=[types_pb2.Session(created_at=Timestamp(seconds=1796803872))])),
        "begin_totp no secret": ("begin_totp", account_pb2.BeginTOTPResponse(otpauth_uri="otpauth://x")),
    }


GRPC_MISSING = list(_grpc_missing())

CALLS = {
    "login": lambda cl: cl.login("a", "b", META),
    "introspect": lambda cl: cl.introspect("t", META),
    "me": lambda cl: cl.me("t", META),
    "sessions": lambda cl: cl.sessions("t", META),
    "begin_totp": lambda cl: cl.begin_totp("t", "pw", META),
}


@pytest.mark.parametrize("case", GRPC_MISSING)
async def test_grpc_missing_required_field_is_upstream_error(case):
    op, response = _grpc_missing()[case]
    sc = Scenario(responses={op: response})
    server, target = await start_grpc(sc)
    client = GrpcClient(target, CLIENT_ID, CLIENT_SECRET)
    try:
        with pytest.raises(ChabiError) as e:
            await CALLS[op](client)
        assert e.value.code == "upstream_error"
    finally:
        await client.close()
        await server.stop(None)


REST_MISSING = {
    "login no expires_in": ("login", {"access_token": "a", "refresh_token": "r"}),
    "introspect no sub": ("introspect", {"active": True, "email": "e"}),
    "me no email": ("me", {"id": "user-1"}),
    "sessions no created_at": ("sessions", [{"id": "s1"}]),
    "begin_totp no secret": ("begin_totp", {"otpauth_uri": "otpauth://x"}),
}
GQL_MISSING = {
    "login no expiresIn": ("login", {"login": {"tokens": {"accessToken": "a", "refreshToken": "r"}}}),
    "introspect no subject": ("introspect", {"introspectToken": {"active": True, "email": "e"}}),
    "me no email": ("me", {"me": {"user": {"id": "user-1"}, "roles": [], "permissions": []}}),
    "sessions no createdAt": ("sessions", {"mySessions": {"items": [{"id": "s1"}]}}),
    "begin_totp no secret": ("begin_totp", {"beginTotp": {"otpauthUri": "otpauth://x"}}),
}


@pytest.mark.parametrize("case", list(REST_MISSING))
async def test_rest_missing_required_field_is_upstream_error(case):
    op, data = REST_MISSING[case]
    sc = Scenario(raw=httpx.Response(200, json={"data": data}))
    client = RestClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                        httpx.AsyncClient(transport=httpx.MockTransport(rest_handler(sc))))
    with pytest.raises(ChabiError) as e:
        await CALLS[op](client)
    assert e.value.code == "upstream_error"


@pytest.mark.parametrize("case", list(GQL_MISSING))
async def test_graphql_missing_required_field_is_upstream_error(case):
    op, data = GQL_MISSING[case]
    sc = Scenario(raw=httpx.Response(200, json={"data": data}))
    client = GraphQLClient("http://chabi.test", CLIENT_ID, CLIENT_SECRET,
                           httpx.AsyncClient(transport=httpx.MockTransport(graphql_handler(sc))))
    with pytest.raises(ChabiError) as e:
        await CALLS[op](client)
    assert e.value.code == "upstream_error"
