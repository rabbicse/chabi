"""Chabi over gRPC (package chabi.v1), with stubs generated into app/gen from
src/transport/grpc/proto by scripts/gen-grpc.sh.

Plaintext HTTP/2 to CHABI_GRPC_TARGET: Chabi's listener has no TLS. The browser's
user agent cannot travel per call (gRPC owns the ``user-agent`` header, CONTRACT.md
section 4.4); the channel's user agent is ``chabi-example/nextjs-python``.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Awaitable, Callable

import grpc
from google.rpc import error_details_pb2, status_pb2

from ..config import GRPC_USER_AGENT
from . import client as c
from .errors import ChabiError, from_parts, unavailable, upstream

_GEN = str(Path(__file__).resolve().parent.parent / "gen")
if _GEN not in sys.path:
    sys.path.insert(0, _GEN)

from chabi.v1 import account_pb2, account_pb2_grpc, auth_pb2, auth_pb2_grpc  # noqa: E402

ERROR_DOMAIN = "chabi"
_STATUS_DETAILS = "grpc-status-details-bin"


def _need(*values: Any) -> None:
    """proto3 reads a missing field as its zero value: treat "", 0 and unset as missing,
    which is upstream_error as on REST and GraphQL."""
    if not all(values):
        raise upstream()


def tokens_from(t: Any) -> c.Tokens:
    _need(t.access_token, t.expires_in > 0, t.refresh_token)
    return c.Tokens(
        access_token=t.access_token,
        expires_in=int(t.expires_in),
        refresh_token=t.refresh_token,
        refresh_expires_in=int(t.refresh_expires_in),
        session_id=t.session_id,
    )


def error_from(err: grpc.aio.AioRpcError) -> ChabiError:
    """Section 8.4, gRPC: the ``google.rpc.ErrorInfo`` detail whose domain is ``chabi``."""
    for key, value in err.trailing_metadata() or ():
        if key != _STATUS_DETAILS or not isinstance(value, bytes):
            continue
        st = status_pb2.Status()
        try:
            st.ParseFromString(value)
        except Exception:  # noqa: BLE001 - an unreadable detail is not Chabi's error
            break
        for any_ in st.details:
            info = error_details_pb2.ErrorInfo()
            if any_.Is(info.DESCRIPTOR) and any_.Unpack(info) and info.domain == ERROR_DOMAIN:
                return from_parts(info.reason, st.message, dict(info.metadata))
    if err.code() in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
        return unavailable()
    return upstream()


class GrpcClient:
    name = "grpc"

    def __init__(self, target: str, client_id: str, client_secret: str, user_agent: str = GRPC_USER_AGENT):
        self._app = c.basic(client_id, client_secret)
        self._target = target
        self._user_agent = user_agent
        self._channel: grpc.aio.Channel | None = None

    def _open(self) -> grpc.aio.Channel:
        # Created on first use, inside the server's event loop (grpc.aio binds to it).
        if self._channel is None:
            self._channel = grpc.aio.insecure_channel(
                self._target, options=[("grpc.primary_user_agent", self._user_agent)]
            )
        return self._channel

    @property
    def _auth(self) -> auth_pb2_grpc.AuthServiceStub:
        return auth_pb2_grpc.AuthServiceStub(self._open())

    @property
    def _account(self) -> account_pb2_grpc.AccountServiceStub:
        return account_pb2_grpc.AccountServiceStub(self._open())

    async def close(self) -> None:
        if self._channel is not None:
            await self._channel.close()
            self._channel = None

    async def _call(self, method: Callable[..., Awaitable[Any]], request: Any, auth: str, meta: c.ClientMeta) -> Any:
        md = [("authorization", auth)]
        if meta.forwarded_for:
            md.append(("x-forwarded-for", meta.forwarded_for))
        try:
            return await method(request, metadata=md, timeout=c.TIMEOUT_SECONDS)
        except grpc.aio.AioRpcError as err:
            raise error_from(err) from None

    async def register(self, email: str, password: str, name: str, meta: c.ClientMeta) -> None:
        req = auth_pb2.RegisterRequest(email=email, password=password, name=name)
        await self._call(self._auth.Register, req, self._app, meta)

    async def login(self, email: str, password: str, meta: c.ClientMeta) -> c.Tokens:
        r = await self._call(self._auth.Login, auth_pb2.LoginRequest(email=email, password=password), self._app, meta)
        return tokens_from(r.tokens)

    async def login_mfa(self, mfa_token: str, code: str, meta: c.ClientMeta) -> c.Tokens:
        req = auth_pb2.LoginMFARequest(mfa_token=mfa_token, mfa_code=code)
        r = await self._call(self._auth.LoginMFA, req, self._app, meta)
        return tokens_from(r.tokens)

    async def refresh(self, refresh_token: str, meta: c.ClientMeta) -> c.Tokens:
        req = auth_pb2.RefreshRequest(refresh_token=refresh_token)
        r = await self._call(self._auth.Refresh, req, self._app, meta)
        return tokens_from(r.tokens)

    async def logout(self, refresh_token: str, meta: c.ClientMeta) -> None:
        await self._call(self._auth.Logout, auth_pb2.LogoutRequest(refresh_token=refresh_token), self._app, meta)

    async def introspect(self, token: str, meta: c.ClientMeta) -> c.Introspection:
        r = await self._call(self._auth.Introspect, auth_pb2.IntrospectRequest(token=token), self._app, meta)
        if not r.active:
            return c.Introspection(active=False)
        _need(r.subject)
        return c.Introspection(
            active=True,
            sub=r.subject,
            email=r.email,
            roles=list(r.roles),
            permissions=list(r.permissions),
            session_id=r.session_id,
        )

    async def me(self, access: str, meta: c.ClientMeta) -> c.Profile:
        r = await self._call(self._account.GetMe, account_pb2.GetMeRequest(), c.bearer(access), meta)
        _need(r.user.id, r.user.email)
        return c.Profile(
            sub=r.user.id, email=r.user.email, name=r.user.name, roles=list(r.roles), permissions=list(r.permissions)
        )

    async def sessions(self, access: str, meta: c.ClientMeta) -> list[c.Session]:
        req = account_pb2.ListMySessionsRequest(limit=100)
        r = await self._call(self._account.ListMySessions, req, c.bearer(access), meta)
        for x in r.sessions:
            _need(x.id, x.HasField("created_at"), x.created_at.seconds > 0)
        return [
            c.Session(id=x.id, ip=x.ip, user_agent=x.user_agent, created_at=c.from_epoch(x.created_at.seconds))
            for x in r.sessions
        ]

    async def revoke_session(self, access: str, session_id: str, meta: c.ClientMeta) -> None:
        req = account_pb2.RevokeMySessionRequest(session_id=session_id)
        await self._call(self._account.RevokeMySession, req, c.bearer(access), meta)

    async def mfa(self, access: str, meta: c.ClientMeta) -> c.MFAStatus:
        r = await self._call(self._account.GetMyMFA, account_pb2.GetMyMFARequest(), c.bearer(access), meta)
        return c.MFAStatus(enabled=r.enabled, recovery_codes_left=int(r.recovery_codes_left))

    async def begin_totp(self, access: str, password: str, meta: c.ClientMeta) -> c.TOTPSetup:
        req = account_pb2.BeginTOTPRequest(password=password)
        r = await self._call(self._account.BeginTOTP, req, c.bearer(access), meta)
        _need(r.secret, r.otpauth_uri)
        return c.TOTPSetup(secret=r.secret, otpauth_uri=r.otpauth_uri)

    async def confirm_totp(self, access: str, code: str, meta: c.ClientMeta) -> list[str]:
        req = account_pb2.ConfirmTOTPRequest(mfa_code=code)
        r = await self._call(self._account.ConfirmTOTP, req, c.bearer(access), meta)
        return list(r.recovery_codes)
