"""Refresh, single-flight (CONTRACT.md section 4.2)."""

import asyncio

from app.chabi.errors import ChabiError

from .conftest import set_cookies


async def test_six_concurrent_requests_make_one_refresh(stack):
    stack.chabi.refresh_delay = 0.05
    cookie = stack.session_cookie(expires_in=10)  # under the 30 s leeway
    rs = await asyncio.gather(*(stack.get("/bff/me", cookie) for _ in range(6)))
    assert [r.status_code for r in rs] == [200] * 6
    assert stack.chabi.count("refresh") == 1
    for r in rs:
        new = stack.open_session(set_cookies(r)[stack.deps.cfg.cookie_name])
        assert new["refresh_token"] == "refresh-1"
        assert new["expires_at"] == int(stack.clock.now) + 900
        assert "Max-Age=86400" in set_cookies(r)[stack.deps.cfg.cookie_name]


async def test_no_refresh_outside_the_leeway(stack):
    r = await stack.get("/bff/me", stack.session_cookie(expires_in=31))
    assert r.status_code == 200 and stack.chabi.count("refresh") == 0 and set_cookies(r) == {}


async def test_result_remembered_for_ten_seconds(stack):
    cookie = stack.session_cookie(expires_in=10)
    assert (await stack.get("/bff/me", cookie)).status_code == 200
    stack.clock.now += 9
    assert (await stack.get("/bff/me", cookie)).status_code == 200
    assert stack.chabi.count("refresh") == 1
    stack.clock.now += 1
    await stack.get("/bff/me", cookie)
    assert stack.chabi.count("refresh") == 2


async def test_refused_clears_cookie_and_is_remembered(stack):
    stack.chabi.errors["refresh"] = ChabiError("refresh_token_reused", "reused")
    cookie = stack.session_cookie(expires_in=10)
    for _ in range(2):
        r = await stack.get("/bff/me", cookie)
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "refresh_token_reused"
        assert set_cookies(r)[stack.deps.cfg.cookie_name].startswith(stack.deps.cfg.cookie_name + "=;")
    assert stack.chabi.count("refresh") == 1
    assert stack.chabi.count("me") == 0


async def test_refused_any_400_401_403_code(stack):
    stack.chabi.errors["refresh"] = ChabiError("account_disabled")
    r = await stack.get("/bff/me", stack.session_cookie(expires_in=10))
    assert r.status_code == 403 and r.json()["error"]["code"] == "account_disabled"
    assert "Max-Age=0" in set_cookies(r)[stack.deps.cfg.cookie_name]


async def test_not_now_continues_with_unexpired_token_and_forgets(stack):
    stack.chabi.errors["refresh"] = ChabiError("chabi_unavailable")
    cookie = stack.session_cookie(expires_in=10)
    r = await stack.get("/bff/me", cookie)
    assert r.status_code == 200 and set_cookies(r) == {}
    assert len(stack.deps.refresher) == 0  # a transient failure is removed at once
    await stack.get("/bff/me", cookie)
    assert stack.chabi.count("refresh") == 2


async def test_not_now_with_expired_token_answers_the_error(stack):
    stack.chabi.errors["refresh"] = ChabiError("rate_limited", "slow down", {"retry_after_seconds": "7"})
    r = await stack.get("/bff/me", stack.session_cookie(expires_in=-1))
    assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"
    assert r.headers["retry-after"] == "7"
    assert set_cookies(r) == {}


async def test_new_session_id_kept_when_chabi_sends_none(stack):
    async def refresh(token, meta):
        stack.chabi.calls.append(("refresh", (token,)))
        t = stack.chabi.tokens()
        return type(t)(t.access_token, t.expires_in, t.refresh_token, 0, "")

    stack.chabi.refresh = refresh
    r = await stack.get("/bff/me", stack.session_cookie(expires_in=10))
    c = set_cookies(r)[stack.deps.cfg.cookie_name]
    assert stack.open_session(c)["session_id"] == "sess-1"
    assert "Max-Age=2592000" in c


async def test_signout_uses_newest_token_and_forgets(stack):
    cookie = stack.session_cookie(expires_in=10, refresh="refresh-0")
    assert (await stack.get("/bff/me", cookie)).status_code == 200
    r = await stack.post("/bff/signout", cookie=cookie)
    assert r.status_code == 204
    assert ("logout", ("refresh-1",)) == (stack.chabi.calls[-1][0], stack.chabi.calls[-1][1][:1])
    assert len(stack.deps.refresher) == 0
    # A copy of the old cookie cannot collect the rotated tokens from memory.
    await stack.get("/bff/me", cookie)
    assert stack.chabi.count("refresh") == 2


async def test_revoking_own_session_forgets(stack):
    cookie = stack.session_cookie(expires_in=10)
    await stack.get("/bff/me", cookie)
    assert len(stack.deps.refresher) == 1
    r = await stack.delete("/bff/sessions/sess-1", cookie=cookie)
    assert r.status_code == 204
    assert "Max-Age=0" in set_cookies(r)[stack.deps.cfg.cookie_name]
    assert len(stack.deps.refresher) == 0


async def test_signout_never_refreshes(stack):
    r = await stack.post("/bff/signout", cookie=stack.session_cookie(expires_in=-100))
    assert r.status_code == 204 and stack.chabi.count("refresh") == 0
