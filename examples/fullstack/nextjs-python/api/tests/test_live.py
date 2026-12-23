"""The backend's Chabi clients against a real Chabi, on every transport.

Needs:
  CHABI_EXAMPLE_LIVE_URL          Chabi's HTTP base URL, e.g. http://127.0.0.1:8080
  CHABI_EXAMPLE_LIVE_GRPC_TARGET  Chabi's gRPC listener (default 127.0.0.1:9090)
  CHABI_CLIENT_ID, CHABI_CLIENT_SECRET   a confidential application; read from
                                  examples/.env (examples/setup.sh writes it) when unset

Chabi must trust X-Forwarded-For (CHABI_TRUST_PROXY_HEADERS=true), as
contract/run-stack.sh chabi-only starts it. Without CHABI_EXAMPLE_LIVE_URL the tests are
skipped; with CHABI_EXAMPLE_REQUIRE_LIVE=1 they fail instead, so a run that must reach
Chabi never passes by skipping.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from app.chabi.client import ClientMeta
from app.chabi.errors import ChabiError
from app.chabi.graphql import GraphQLClient
from app.chabi.grpc import GrpcClient
from app.chabi.rest import RestClient

TRANSPORTS = ["rest", "graphql", "grpc"]
STACK = "nextjs-python"


def _credentials() -> tuple[str, str]:
    cid, sec = os.environ.get("CHABI_CLIENT_ID", ""), os.environ.get("CHABI_CLIENT_SECRET", "")
    if cid and sec:
        return cid, sec
    envfile = Path(__file__).resolve().parents[4] / ".env"
    if not envfile.exists():
        pytest.fail(f"set CHABI_CLIENT_ID and CHABI_CLIENT_SECRET, or run examples/setup.sh: {envfile} is missing")
    for line in envfile.read_text().splitlines():
        k, _, v = line.strip().partition("=")
        if k == "CHABI_CLIENT_ID":
            cid = v
        elif k == "CHABI_CLIENT_SECRET":
            sec = v
    if not cid or not sec:
        pytest.fail("examples/.env has no CHABI_CLIENT_ID or CHABI_CLIENT_SECRET")
    return cid, sec


@pytest.fixture
async def live(request):
    transport = request.node.callspec.params["transport"]
    base = os.environ.get("CHABI_EXAMPLE_LIVE_URL", "").rstrip("/")
    if not base:
        if os.environ.get("CHABI_EXAMPLE_REQUIRE_LIVE") == "1":
            pytest.fail("CHABI_EXAMPLE_REQUIRE_LIVE=1 but CHABI_EXAMPLE_LIVE_URL is not set")
        pytest.skip("set CHABI_EXAMPLE_LIVE_URL to run against a real Chabi")
    target = os.environ.get("CHABI_EXAMPLE_LIVE_GRPC_TARGET") or "127.0.0.1:9090"
    cid, sec = _credentials()
    if transport == "rest":
        client = RestClient(base, cid, sec)
    elif transport == "graphql":
        client = GraphQLClient(base, cid, sec)
    else:
        client = GrpcClient(target, cid, sec)
    yield Live(client, transport)
    await client.close()


class Live:
    def __init__(self, client, transport: str) -> None:
        self.c = client
        self.transport = transport

    def browser(self, n: int) -> ClientMeta:
        return ClientMeta(user_agent=f"LiveTest/{self.transport}-{n}", forwarded_for=f"203.0.113.{n}")

    async def user(self, scenario: str):
        email = f"live-{self.transport}-{scenario.lower()}-{secrets.token_hex(6)}@example.com"
        password = "correct horse battery " + secrets.token_hex(6)
        m = self.browser(1)
        await self.c.register(email, password, "Live " + scenario, m)
        tok = await self.c.login(email, password, m)
        return email, password, tok


async def want_error(awaitable, code: str, status: int) -> ChabiError:
    with pytest.raises(ChabiError) as info:
        await awaitable
    e = info.value
    assert (e.code, e.status) == (code, status), (e.code, e.status, e.message)
    return e


async def want_401(awaitable) -> None:
    with pytest.raises(ChabiError) as info:
        await awaitable
    assert info.value.status == 401, info.value.code


def totp_now(uri: str, now: float) -> str:
    q = parse_qs(urlparse(uri).query)
    raw = q["secret"][0].upper().rstrip("=")
    key = base64.b32decode(raw + "=" * (-len(raw) % 8))
    digits = int(q.get("digits", ["6"])[0])
    period = int(q.get("period", ["30"])[0])
    algo = {"": hashlib.sha1, "SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}[
        q.get("algorithm", [""])[0].upper()
    ]
    digest = hmac.new(key, struct.pack(">Q", int(now) // period), algo).digest()
    off = digest[-1] & 0x0F
    n = struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF
    return str(n % 10**digits).zfill(digits)


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_live_sign_up_sign_in(live, transport):
    email, password, tok = await live.user("SignUpSignIn")
    assert tok.access_token and tok.refresh_token and tok.session_id
    assert tok.expires_in > 0 and tok.refresh_expires_in > 0
    m = live.browser(1)
    p = await live.c.me(tok.access_token, m)
    assert p.sub and p.email == email and p.name == "Live SignUpSignIn"
    in_ = await live.c.introspect(tok.access_token, m)
    assert in_.active and in_.sub == p.sub and in_.email == email and in_.session_id == tok.session_id
    await want_error(live.c.login(email, password + "x", m), "invalid_credentials", 401)
    e = await want_error(live.c.register("not-an-address", password, "", m), "validation_failed", 400)
    assert e.details.get("email"), e.details


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_live_mfa(live, transport):
    email, password, tok = await live.user("MFA")
    m = live.browser(2)
    st = await live.c.mfa(tok.access_token, m)
    assert not st.enabled
    setup = await live.c.begin_totp(tok.access_token, password, m)
    assert setup.secret and setup.otpauth_uri.startswith("otpauth://totp/")
    recovery = await live.c.confirm_totp(tok.access_token, totp_now(setup.otpauth_uri, time.time()), m)
    assert len(recovery) == 10
    st = await live.c.mfa(tok.access_token, m)
    assert st.enabled and st.recovery_codes_left == 10

    # The BFF answers mfa_required itself (CONTRACT.md section 5), so no browser status maps to it.
    with pytest.raises(ChabiError) as info:
        await live.c.login(email, password, m)
    e = info.value
    assert e.code == "mfa_required"
    mfa_token = e.details.get("mfa_token", "")
    assert mfa_token
    assert int(e.details.get("expires_in", "0")) > 0
    # A recovery code, so the test never depends on the authenticator's time step.
    tok2 = await live.c.login_mfa(mfa_token, recovery[0], m)
    assert tok2.access_token and tok2.refresh_token and tok2.session_id
    assert tok2.session_id != tok.session_id
    assert (await live.c.mfa(tok2.access_token, m)).recovery_codes_left == 9
    # The mfa_token works once: after a success it is spent, even with an unused code.
    await want_error(live.c.login_mfa(mfa_token, recovery[1], m), "invalid_mfa_token", 401)
    # A recovery code works once too: a fresh mfa_token with the used code.
    with pytest.raises(ChabiError) as info:
        await live.c.login(email, password, m)
    assert info.value.code == "mfa_required"
    await want_error(live.c.login_mfa(info.value.details["mfa_token"], recovery[0], m), "invalid_mfa_code", 401)
    await want_error(live.c.login_mfa("not-an-mfa-token", recovery[1], m), "invalid_mfa_token", 401)


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_live_refresh_rotation(live, transport):
    _, _, t1 = await live.user("RefreshRotation")
    m = live.browser(3)
    t2 = await live.c.refresh(t1.refresh_token, m)
    assert t2.refresh_token and t2.refresh_token != t1.refresh_token
    assert t2.session_id == t1.session_id and t2.expires_in > 0
    await live.c.me(t2.access_token, m)
    await want_error(live.c.refresh(t1.refresh_token, m), "refresh_token_reused", 401)
    # Reuse ends the session: its newest refresh token stops working too.
    await want_401(live.c.refresh(t2.refresh_token, m))


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_live_sessions(live, transport):
    email, password, t1 = await live.user("Sessions")  # browser 1
    m4 = live.browser(4)
    t4 = await live.c.login(email, password, m4)
    by_id = {s.id: s for s in await live.c.sessions(t4.access_token, m4)}
    for tok, m in ((t1, live.browser(1)), (t4, m4)):
        assert tok.session_id in by_id, f"session {tok.session_id} not listed"
        s = by_id[tok.session_id]
        assert s.ip == m.forwarded_for
        if transport == "grpc":
            # gRPC carries the channel's user agent, not the browser's (CONTRACT.md section 4.4).
            assert s.user_agent.startswith("chabi-example/" + STACK), s.user_agent
        else:
            assert s.user_agent == m.user_agent
        age = (datetime.now(timezone.utc) - datetime.strptime(s.created_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds()
        assert -60 < age < 3600, s.created_at
    await live.c.revoke_session(t4.access_token, t1.session_id, m4)
    assert t1.session_id not in {s.id for s in await live.c.sessions(t4.access_token, m4)}
    await want_401(live.c.refresh(t1.refresh_token, live.browser(1)))
    await want_error(live.c.revoke_session(t4.access_token, "00000000-0000-4000-8000-000000000000", m4), "not_found", 404)


@pytest.mark.parametrize("transport", TRANSPORTS)
async def test_live_logout(live, transport):
    _, _, tok = await live.user("Logout")
    m = live.browser(5)
    await live.c.logout(tok.refresh_token, m)
    await want_401(live.c.refresh(tok.refresh_token, m))
    assert not (await live.c.introspect(tok.access_token, m)).active
