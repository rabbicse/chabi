"""/api Bearer surface and every access-token check (CONTRACT.md sections 4.3 and 6)."""

import base64
import json

import httpx
import pytest

from .conftest import CLIENT_ID, KID, claims, jwk_of, make_stack, other_key, sign, token_for


async def call(stack, token, path="/api/me"):
    return await stack.http.get(path, headers={"Authorization": f"Bearer {token}"})


def assert_refused(r, code="invalid_token"):
    assert r.status_code == 401, r.text
    assert r.json()["error"]["code"] == code
    assert r.headers["www-authenticate"] == f'Bearer error="{code}"'


def assert_unavailable(r):
    assert r.status_code == 503, r.text
    assert r.json()["error"]["code"] == "chabi_unavailable"
    assert "www-authenticate" not in r.headers


async def test_valid_token(stack):
    r = await call(stack, token_for(stack.clock, "writer"))
    assert r.status_code == 200
    assert r.json() == {
        "sub": "user-1",
        "email": "ada@example.com",
        "roles": ["writer"],
        "permissions": ["notes:read", "notes:write"],
        "session_id": "sess-1",
    }


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
async def test_scheme_case_insensitive(stack, scheme):
    r = await stack.http.get("/api/me", headers={"Authorization": f"{scheme} {token_for(stack.clock)}"})
    assert r.status_code == 200


@pytest.mark.parametrize("header", [None, "", "Bearer", "Bearer ", "Basic abc", "Token x", "Bearer a b"])
async def test_missing_token(stack, header):
    h = {} if header is None else {"Authorization": header}
    h["Cookie"] = stack.session_cookie()  # cookies are ignored
    assert_refused(await stack.http.get("/api/me", headers=h), "missing_token")


# 1. Compact JWS, pinned alg, kid.
async def test_check1_not_a_jws(stack):
    assert_refused(await call(stack, "abc.def"))
    assert_refused(await call(stack, "a.b.c.d"))
    assert_refused(await call(stack, "!!.!!.!!"))


async def test_check1_alg_pinned(stack):
    t = sign(claims(stack.clock), alg="RS256")
    assert_refused(await call(stack, t))


async def test_check1_none_alg(stack):
    head = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": KID}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(claims(stack.clock)).encode()).rstrip(b"=").decode()
    assert_refused(await call(stack, f"{head}.{body}.x"))


async def test_check1_kid_required(stack):
    assert_refused(await call(stack, sign(claims(stack.clock), kid=None)))
    assert_refused(await call(stack, sign(claims(stack.clock), kid="")))


# 2. The key from the key set with that kid, RSA and the pinned alg.
async def test_check2_unknown_kid(stack):
    assert_refused(await call(stack, sign(claims(stack.clock), kid="other")))


async def test_check2_key_alg_must_match(stack):
    stack.jwks.keys = [jwk_of(other_key(), kid="k2", alg="RS256")]
    assert_refused(await call(stack, sign(claims(stack.clock), key=other_key(), kid="k2")))


async def test_check2_refetch_limits(stack):
    assert (await call(stack, token_for(stack.clock))).status_code == 200
    assert stack.jwks.fetches == 1
    # unknown kid within 30 s: no refetch
    stack.jwks.keys.append(jwk_of(other_key(), kid="k2"))
    assert_refused(await call(stack, sign(claims(stack.clock), key=other_key(), kid="k2")))
    assert stack.jwks.fetches == 1
    stack.clock.now += 30
    assert (await call(stack, sign(claims(stack.clock), key=other_key(), kid="k2"))).status_code == 200
    assert stack.jwks.fetches == 2
    # cached for 5 minutes
    stack.clock.now += 299
    assert (await call(stack, token_for(stack.clock))).status_code == 200
    assert stack.jwks.fetches == 2
    stack.clock.now += 1
    assert (await call(stack, token_for(stack.clock))).status_code == 200
    assert stack.jwks.fetches == 3


# 3. Signature.
async def test_check3_signature(stack):
    t = sign(claims(stack.clock), key=other_key())
    assert_refused(await call(stack, t))
    good = token_for(stack.clock)
    head, body, sig = good.split(".")
    other_body = base64.urlsafe_b64encode(
        json.dumps(claims(stack.clock, sub="user-2")).encode()
    ).rstrip(b"=").decode()
    assert_refused(await call(stack, f"{head}.{other_body}.{sig}"))


# 4. exp (5 s leeway) and nbf.
async def test_check4_exp(stack):
    now = int(stack.clock.now)
    assert (await call(stack, sign(claims(stack.clock, exp=now - 4)))).status_code == 200
    assert_refused(await call(stack, sign(claims(stack.clock, exp=now - 5))), "token_expired")
    assert_refused(await call(stack, sign(claims(stack.clock, exp=None))))


async def test_check4_nbf(stack):
    now = int(stack.clock.now)
    assert (await call(stack, sign(claims(stack.clock, nbf=now + 5)))).status_code == 200
    assert_refused(await call(stack, sign(claims(stack.clock, nbf=now + 6))))


# 5. iss.
async def test_check5_iss(stack):
    assert_refused(await call(stack, sign(claims(stack.clock, iss="http://other.test"))))
    assert_refused(await call(stack, sign(claims(stack.clock, iss=None))))


# 6. aud, and API_AUDIENCES.
async def test_check6_aud(stack):
    assert_refused(await call(stack, sign(claims(stack.clock, aud="someone-else"))))
    assert_refused(await call(stack, sign(claims(stack.clock, aud=None))))
    assert (await call(stack, sign(claims(stack.clock, aud=["x", CLIENT_ID])))).status_code == 200


async def test_api_audiences():
    s = make_stack(API_AUDIENCES="mobile-app, web-app")
    assert (await call(s, sign(claims(s.clock, aud="mobile-app")))).status_code == 200
    assert (await call(s, sign(claims(s.clock, aud="web-app")))).status_code == 200
    assert_refused(await call(s, sign(claims(s.clock, aud=CLIENT_ID))))  # not listed
    # the cookie's token is still checked against CHABI_CLIENT_ID only
    r = await s.get("/bff/me", s.session_cookie(aud="mobile-app"))
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"


# 7. token_use.
async def test_check7_token_use(stack):
    assert_refused(await call(stack, sign(claims(stack.clock, token_use="id"))))
    assert_refused(await call(stack, sign(claims(stack.clock, token_use=None))))


# 8. sub and sid.
@pytest.mark.parametrize("name", ["sub", "sid"])
async def test_check8_sub_sid(stack, name):
    assert_refused(await call(stack, sign(claims(stack.clock, **{name: None}))))
    assert_refused(await call(stack, sign(claims(stack.clock, **{name: ""}))))


async def test_cookie_token_checked_and_cleared(stack):
    r = await stack.get("/bff/me", stack.session_cookie(iss="http://other.test"))
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"
    assert "Max-Age=0" in r.headers["set-cookie"]
    assert stack.chabi.count("me") == 0


BAD_KEY_SETS = {
    "503": lambda: httpx.Response(503, text="unavailable"),
    "malformed JSON": lambda: httpx.Response(200, text="{not json"),
    "keys not a list": lambda: httpx.Response(200, json={"keys": 5}),
    "keys missing": lambda: httpx.Response(200, json={"other": []}),
    "not an object": lambda: httpx.Response(200, json=[1, 2]),
    "redirect": lambda: httpx.Response(302, headers={"Location": "http://elsewhere"}),
}


@pytest.mark.parametrize("bad", list(BAD_KEY_SETS), ids=list(BAD_KEY_SETS))
async def test_bad_key_set_answer_keeps_old_keys(stack, bad):
    assert (await call(stack, token_for(stack.clock))).status_code == 200
    assert stack.jwks.fetches == 1
    stack.jwks.bad = BAD_KEY_SETS[bad]()
    stack.clock.now += 300  # the cache expires: the refetch gets the bad answer
    cookie = stack.session_cookie()
    assert (await call(stack, token_for(stack.clock))).status_code == 200
    assert stack.jwks.fetches == 2
    r = await stack.get("/bff/me", cookie)
    assert r.status_code == 200 and "set-cookie" not in r.headers  # the session stays valid
    # the 30 s refetch limit still holds after a bad answer; no cached key matches an
    # unknown kid while the key set is unreadable, so the answer is 503 (section 4.3 rule 2)
    stack.clock.now += 29
    assert_unavailable(await call(stack, sign(claims(stack.clock), kid="unknown")))
    assert stack.jwks.fetches == 2
    stack.clock.now += 1
    assert_unavailable(await call(stack, sign(claims(stack.clock), kid="unknown")))
    assert stack.jwks.fetches == 3


@pytest.mark.parametrize("bad", list(BAD_KEY_SETS), ids=list(BAD_KEY_SETS))
async def test_unreadable_key_set_with_no_keys_is_503_and_keeps_the_cookie(stack, bad):
    stack.jwks.bad = BAD_KEY_SETS[bad]()
    assert_unavailable(await call(stack, token_for(stack.clock)))
    r = await stack.get("/bff/me", stack.session_cookie())
    assert r.status_code == 503 and r.json()["error"]["code"] == "chabi_unavailable"
    assert "set-cookie" not in r.headers  # the token was not shown to be bad
    stack.jwks.bad = None  # the key set comes back: the same cookie works again
    stack.clock.now += 30
    assert (await stack.get("/bff/me", stack.session_cookie())).status_code == 200


async def test_valid_empty_key_set_replaces_keys(stack):
    assert (await call(stack, token_for(stack.clock))).status_code == 200
    stack.jwks.keys = []
    stack.clock.now += 300
    assert_refused(await call(stack, token_for(stack.clock)))
