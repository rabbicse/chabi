"""Refresh, single-flight (CONTRACT.md section 4.2)."""

import asyncio

import pytest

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


def _refresh_without_session_id(stack):
    async def refresh(token, meta):
        stack.chabi.calls.append(("refresh", (token,)))
        t = stack.chabi.tokens()
        return type(t)(t.access_token, t.expires_in, t.refresh_token, 0, "")

    stack.chabi.refresh = refresh


async def test_refresh_answer_without_session_id_is_upstream_error_and_sets_no_cookie(stack):
    _refresh_without_session_id(stack)
    r = await stack.get("/bff/me", stack.session_cookie(expires_in=-1))  # expired: the error is answered
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_error"
    assert set_cookies(r) == {}
    assert len(stack.deps.refresher) == 0  # not remembered


async def test_refresh_answer_without_session_id_continues_with_unexpired_token(stack):
    _refresh_without_session_id(stack)
    r = await stack.get("/bff/me", stack.session_cookie(expires_in=10))
    assert r.status_code == 200 and set_cookies(r) == {}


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


async def test_forget_during_flight_does_not_corrupt_the_new_entry():
    """An old refresh finishing after forget() must not touch the entry a newer request made."""
    from app.chabi.client import ClientMeta, Tokens
    from app.refresher import Refresher

    first_done, second_done = asyncio.Event(), asyncio.Event()
    calls = []

    class Client:
        async def refresh(self, token, meta):
            calls.append(token)
            if len(calls) == 1:
                await first_done.wait()
                raise ChabiError("chabi_unavailable")  # transient: its own entry is dropped
            await second_done.wait()
            return Tokens("a2", 900, "r2", 86400, "s")

    r = Refresher(Client(), clock=lambda: 1000.0)
    meta = ClientMeta()
    t1 = asyncio.ensure_future(r.refresh("rt", "s", meta))
    await asyncio.sleep(0)
    r.forget("s")  # sign-out while the first refresh is in flight
    t2 = asyncio.ensure_future(r.refresh("rt", "s", meta))
    await asyncio.sleep(0)
    first_done.set()
    with pytest.raises(ChabiError):
        await t1
    assert len(r) == 1  # the newer entry survives the old one's failure
    t3 = asyncio.ensure_future(r.refresh("rt", "s", meta))  # merges into the newer refresh
    await asyncio.sleep(0)
    second_done.set()
    assert (await t2).refresh_token == (await t3).refresh_token == "r2"
    assert calls == ["rt", "rt"]


async def test_forgotten_success_does_not_mark_the_new_entry_done():
    """An old success after forget() must not start the 10 s memory of a newer, in-flight entry."""
    from app.chabi.client import ClientMeta, Tokens
    from app.refresher import Refresher

    gates = [asyncio.Event(), asyncio.Event()]
    calls = []
    now = [1000.0]

    class Client:
        async def refresh(self, token, meta):
            n = len(calls)
            calls.append(token)
            await gates[n].wait()
            return Tokens(f"a{n}", 900, f"r{n}", 86400, "s")

    r = Refresher(Client(), clock=lambda: now[0])
    t1 = asyncio.ensure_future(r.refresh("rt", "s", ClientMeta()))
    await asyncio.sleep(0)
    r.forget("s")
    t2 = asyncio.ensure_future(r.refresh("rt", "s", ClientMeta()))
    await asyncio.sleep(0)
    gates[0].set()
    await t1
    now[0] += 10  # past the memory of the old result, while the newer one is still in flight
    t3 = asyncio.ensure_future(r.refresh("rt", "s", ClientMeta()))
    await asyncio.sleep(0)
    gates[1].set()
    assert (await t2).refresh_token == (await t3).refresh_token == "r1"
    assert calls == ["rt", "rt"]  # the in-flight entry was not pruned


async def test_map_stays_bounded_across_many_distinct_refreshes():
    """Finished entries are swept once older than 10 s even if their key never comes back."""
    from app.chabi.client import ClientMeta, Tokens
    from app.refresher import Refresher

    now = [1000.0]

    class Client:
        async def refresh(self, token, meta):
            return Tokens("a", 900, token + "-next", 86400, "s-" + token)

    r = Refresher(Client(), clock=lambda: now[0])
    for i in range(500):
        await r.refresh(f"rt-{i}", f"s-{i}", ClientMeta())
        now[0] += 2.5
        assert len(r) <= 5  # at most the entries of the last 10 s
    now[0] += 10
    r.newest("anything")  # any use sweeps
    assert len(r) == 0
