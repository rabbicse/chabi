"""Fake Chabi servers for the three transports, sharing one scenario: what each call
saw (credentials, forwarded address, user agent, arguments) and what to answer."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import grpc
import httpx
from google.protobuf.timestamp_pb2 import Timestamp
from google.rpc import error_details_pb2, status_pb2

import app.chabi.grpc  # noqa: F401  (puts app/gen on sys.path)
from app.chabi.errors import CHABI_STATUS
from app.chabi.graphql import load_documents
from chabi.v1 import account_pb2, account_pb2_grpc, auth_pb2, auth_pb2_grpc, types_pb2

TOKENS = {
    "access_token": "access-1",
    "expires_in": 900,
    "refresh_token": "refresh-1",
    "refresh_expires_in": 86400,
    "session_id": "sess-1",
}
SESSION_TIME = "2026-12-09T10:11:12.123456789+02:00"  # -> 2026-12-09T08:11:12Z
SESSION_EPOCH = 1796803872  # 2026-12-09T08:11:12Z


@dataclass
class Seen:
    op: str
    authorization: str
    forwarded_for: str | None
    user_agent: str | None
    args: dict[str, Any]


@dataclass
class Scenario:
    seen: list[Seen] = field(default_factory=list)
    error: tuple[str, str, dict[str, str]] | None = None  # Chabi's code, message, details
    raw: Any = None  # transport-specific raw failure, see each fake
    responses: dict[str, Any] = field(default_factory=dict)  # gRPC: op -> response message to send instead

    def last(self) -> Seen:
        return self.seen[-1]


def rest_status(code: str) -> int:
    return CHABI_STATUS.get(code, {"mfa_required": 401, "internal_error": 500, "invalid_query": 400}.get(code, 418))


# REST ---------------------------------------------------------------------------

REST_OPS = {
    ("POST", "/api/v1/auth/register"): "register",
    ("POST", "/api/v1/auth/login"): "login",
    ("POST", "/api/v1/auth/login/mfa"): "login_mfa",
    ("POST", "/api/v1/auth/refresh"): "refresh",
    ("POST", "/api/v1/auth/logout"): "logout",
    ("POST", "/api/v1/auth/introspect"): "introspect",
    ("GET", "/api/v1/users/me"): "me",
    ("GET", "/api/v1/users/me/sessions"): "sessions",
    ("GET", "/api/v1/users/me/mfa"): "mfa",
    ("POST", "/api/v1/users/me/mfa/totp"): "begin_totp",
    ("POST", "/api/v1/users/me/mfa/totp/confirm"): "confirm_totp",
}

REST_DATA = {
    "login": {**TOKENS, "token_type": "Bearer", "user": {"id": "user-1"}},
    "login_mfa": {**TOKENS, "token_type": "Bearer"},
    "refresh": {**TOKENS, "token_type": "Bearer"},
    "introspect": {
        "active": True,
        "sub": "user-1",
        "email": "ada@example.com",
        "roles": ["reader"],
        "permissions": ["notes:read"],
        "sid": "sess-1",
    },
    "me": {"id": "user-1", "email": "ada@example.com", "name": "Ada", "roles": ["reader"], "permissions": ["notes:read"]},
    "sessions": [{"id": "sess-1", "ip": "10.0.0.1", "user_agent": "UA", "created_at": SESSION_TIME, "user_id": "u"}],
    "mfa": {"enabled": True, "recovery_codes_left": 7},
    "begin_totp": {"secret": "SECRET", "otpauth_uri": "otpauth://totp/x"},
    "confirm_totp": {"recovery_codes": ["A-B-C-D"]},
}


def rest_handler(sc: Scenario):
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        op = REST_OPS.get((request.method, path))
        if op is None and request.method == "DELETE" and path.startswith("/api/v1/users/me/sessions/"):
            op = "revoke_session"
        if op is None:
            return httpx.Response(599, json={"refused": path})
        args = json.loads(request.content) if request.content else {}
        if op == "sessions":
            args = dict(request.url.params)
        if op == "revoke_session":
            args = {"raw_path": request.url.raw_path.decode()}
        sc.seen.append(
            Seen(op, request.headers.get("authorization", ""), request.headers.get("x-forwarded-for"),
                 request.headers.get("user-agent"), args)
        )
        if sc.raw is not None:
            return sc.raw
        if sc.error:
            code, message, details = sc.error
            err: dict[str, Any] = {"code": code, "message": message}
            if details:
                err["details"] = details
            return httpx.Response(rest_status(code), json={"error": err, "meta": {"request_id": "r"}})
        if op == "register":
            return httpx.Response(201, json={"data": {"id": "user-1"}, "meta": {}})
        if op in ("logout", "revoke_session"):
            return httpx.Response(204)
        return httpx.Response(200, json={"data": REST_DATA[op], "meta": {"request_id": "r"}})

    return handle


# GraphQL ------------------------------------------------------------------------

GQL_FIELDS = {
    "Register": ("register", "register"),
    "Login": ("login", "login"),
    "LoginMfa": ("login_mfa", "loginMfa"),
    "Refresh": ("refresh", "refresh"),
    "Logout": ("logout", "logout"),
    "IntrospectToken": ("introspect", "introspectToken"),
    "Me": ("me", "me"),
    "MySessions": ("sessions", "mySessions"),
    "RevokeMySession": ("revoke_session", "revokeMySession"),
    "MyMfa": ("mfa", "myMfa"),
    "BeginTotp": ("begin_totp", "beginTotp"),
    "ConfirmTotp": ("confirm_totp", "confirmTotp"),
}
GQL_TOKENS = {
    "accessToken": "access-1",
    "expiresIn": 900,
    "refreshToken": "refresh-1",
    "refreshExpiresIn": 86400,
    "sessionId": "sess-1",
}
GQL_DATA = {
    "register": {"id": "user-1"},
    "login": {"tokens": GQL_TOKENS},
    "loginMfa": {"tokens": GQL_TOKENS},
    "refresh": GQL_TOKENS,
    "logout": True,
    "introspectToken": {
        "active": True,
        "subject": "user-1",
        "email": "ada@example.com",
        "roles": ["reader"],
        "permissions": ["notes:read"],
        "sessionId": "sess-1",
    },
    "me": {"user": {"id": "user-1", "email": "ada@example.com", "name": "Ada"}, "roles": ["reader"],
           "permissions": ["notes:read"]},
    "mySessions": {"items": [{"id": "sess-1", "ip": "10.0.0.1", "userAgent": "UA", "createdAt": SESSION_TIME}]},
    "revokeMySession": True,
    "myMfa": {"enabled": True, "recoveryCodesLeft": 7},
    "beginTotp": {"secret": "SECRET", "otpauthUri": "otpauth://totp/x"},
    "confirmTotp": ["A-B-C-D"],
}


def graphql_handler(sc: Scenario, documents: dict[str, str] | None = None):
    documents = documents or load_documents()

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or request.url.path != "/graphql":
            return httpx.Response(599, json={"refused": request.url.path})
        if request.headers.get("content-type") != "application/json":
            return httpx.Response(415, json={"errors": [{"message": "x", "extensions": {"code": "invalid_request"}}]})
        body = json.loads(request.content)
        name = body.get("operationName")
        if name not in GQL_FIELDS or body.get("query") != documents[name]:
            return httpx.Response(200, json={"errors": [{"message": "bad", "extensions": {"code": "invalid_query"}}]})
        op, fieldname = GQL_FIELDS[name]
        sc.seen.append(
            Seen(op, request.headers.get("authorization", ""), request.headers.get("x-forwarded-for"),
                 request.headers.get("user-agent"), body.get("variables", {}))
        )
        if sc.raw is not None:
            return sc.raw
        if sc.error:
            code, message, details = sc.error
            ext: dict[str, Any] = {"code": code, "request_id": "r"}
            if details:
                ext["details"] = details
            return httpx.Response(
                200, json={"errors": [{"message": message, "path": [fieldname], "extensions": ext}], "data": None}
            )
        return httpx.Response(200, json={"data": {fieldname: GQL_DATA[fieldname]}})

    return handle


# gRPC ---------------------------------------------------------------------------

GRPC_CODE = {
    400: grpc.StatusCode.INVALID_ARGUMENT,
    401: grpc.StatusCode.UNAUTHENTICATED,
    403: grpc.StatusCode.PERMISSION_DENIED,
    404: grpc.StatusCode.NOT_FOUND,
    409: grpc.StatusCode.ALREADY_EXISTS,
    413: grpc.StatusCode.INVALID_ARGUMENT,
    423: grpc.StatusCode.FAILED_PRECONDITION,
    429: grpc.StatusCode.RESOURCE_EXHAUSTED,
}


async def grpc_abort(context, code: grpc.StatusCode, message: str, info: error_details_pb2.ErrorInfo | None):
    st = status_pb2.Status(code=code.value[0], message=message)
    if info is not None:
        st.details.add().Pack(info)
    await context.abort(code, message, trailing_metadata=(("grpc-status-details-bin", st.SerializeToString()),))


class _Base:
    def __init__(self, sc: Scenario) -> None:
        self.sc = sc

    async def _enter(self, op: str, request, context) -> None:
        md = {k: v for k, v in context.invocation_metadata()}
        args = {f.name: v for f, v in request.ListFields()}
        self.sc.seen.append(Seen(op, md.get("authorization", ""), md.get("x-forwarded-for"), md.get("user-agent"), args))
        if callable(self.sc.raw):
            await self.sc.raw(context)
        if self.sc.error:
            code, message, details = self.sc.error
            info = error_details_pb2.ErrorInfo(
                reason=code, domain="chabi", metadata={**details, "request_id": "r"}
            )
            await grpc_abort(context, GRPC_CODE.get(rest_status(code), grpc.StatusCode.INTERNAL), message, info)


def _tokens() -> types_pb2.Tokens:
    return types_pb2.Tokens(**TOKENS, token_type="Bearer")


class FakeAuth(_Base, auth_pb2_grpc.AuthServiceServicer):
    async def Register(self, request, context):
        await self._enter("register", request, context)
        if "register" in self.sc.responses:
            return self.sc.responses["register"]
        return auth_pb2.RegisterResponse(user=types_pb2.User(id="user-1"))

    async def Login(self, request, context):
        await self._enter("login", request, context)
        if "login" in self.sc.responses:
            return self.sc.responses["login"]
        return auth_pb2.LoginResponse(tokens=_tokens(), user=types_pb2.User(id="user-1"))

    async def LoginMFA(self, request, context):
        await self._enter("login_mfa", request, context)
        if "login_mfa" in self.sc.responses:
            return self.sc.responses["login_mfa"]
        return auth_pb2.LoginMFAResponse(tokens=_tokens())

    async def Refresh(self, request, context):
        await self._enter("refresh", request, context)
        if "refresh" in self.sc.responses:
            return self.sc.responses["refresh"]
        return auth_pb2.RefreshResponse(tokens=_tokens())

    async def Logout(self, request, context):
        await self._enter("logout", request, context)
        if "logout" in self.sc.responses:
            return self.sc.responses["logout"]
        return auth_pb2.LogoutResponse()

    async def Introspect(self, request, context):
        await self._enter("introspect", request, context)
        if "introspect" in self.sc.responses:
            return self.sc.responses["introspect"]
        return auth_pb2.IntrospectResponse(
            active=True, subject="user-1", email="ada@example.com", roles=["reader"], permissions=["notes:read"],
            session_id="sess-1",
        )


class FakeAccount(_Base, account_pb2_grpc.AccountServiceServicer):
    async def GetMe(self, request, context):
        await self._enter("me", request, context)
        if "me" in self.sc.responses:
            return self.sc.responses["me"]
        return account_pb2.GetMeResponse(
            user=types_pb2.User(id="user-1", email="ada@example.com", name="Ada"),
            roles=["reader"],
            permissions=["notes:read"],
        )

    async def ListMySessions(self, request, context):
        await self._enter("sessions", request, context)
        if "sessions" in self.sc.responses:
            return self.sc.responses["sessions"]
        return account_pb2.ListMySessionsResponse(
            sessions=[
                types_pb2.Session(
                    id="sess-1", ip="10.0.0.1", user_agent="UA",
                    created_at=Timestamp(seconds=SESSION_EPOCH, nanos=123456789),
                )
            ]
        )

    async def RevokeMySession(self, request, context):
        await self._enter("revoke_session", request, context)
        if "revoke_session" in self.sc.responses:
            return self.sc.responses["revoke_session"]
        return account_pb2.RevokeMySessionResponse()

    async def GetMyMFA(self, request, context):
        await self._enter("mfa", request, context)
        if "mfa" in self.sc.responses:
            return self.sc.responses["mfa"]
        return account_pb2.GetMyMFAResponse(enabled=True, recovery_codes_left=7)

    async def BeginTOTP(self, request, context):
        await self._enter("begin_totp", request, context)
        if "begin_totp" in self.sc.responses:
            return self.sc.responses["begin_totp"]
        return account_pb2.BeginTOTPResponse(secret="SECRET", otpauth_uri="otpauth://totp/x")

    async def ConfirmTOTP(self, request, context):
        await self._enter("confirm_totp", request, context)
        if "confirm_totp" in self.sc.responses:
            return self.sc.responses["confirm_totp"]
        return account_pb2.ConfirmTOTPResponse(recovery_codes=["A-B-C-D"])


async def start_grpc(sc: Scenario) -> tuple[grpc.aio.Server, str]:
    server = grpc.aio.server()
    auth_pb2_grpc.add_AuthServiceServicer_to_server(FakeAuth(sc), server)
    account_pb2_grpc.add_AccountServiceServicer_to_server(FakeAccount(sc), server)
    port = server.add_insecure_port("127.0.0.1:0")
    await server.start()
    return server, f"127.0.0.1:{port}"
