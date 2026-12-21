"""The browser API (CONTRACT.md sections 3.4, 5 and 8)."""

import re

import pytest

from app.chabi.errors import ChabiError

from .conftest import ORIGIN, make_stack, set_cookies

COOKIE_RE = re.compile(r"^[a-z-]+=[A-Za-z0-9_-]+; Path=/; Max-Age=\d+; HttpOnly; SameSite=Lax$")


async def test_info(stack):
    r = await stack.get("/bff/info")
    assert r.json() == {"stack": "nextjs-python", "backend": "python", "transport": "rest"}


async def test_signin_sets_session_cookie(stack):
    r = await stack.post("/bff/signin", {"email": "ada@example.com", "password": "pw"}, headers={"User-Agent": "UA/1"})
    assert r.status_code == 200 and r.json() == {"status": "signed_in"}
    c = set_cookies(r)
    assert list(c) == ["chabi-nextjs-python"]
    assert COOKIE_RE.match(c["chabi-nextjs-python"])
    assert "Max-Age=86400" in c["chabi-nextjs-python"]
    p = stack.open_session(c["chabi-nextjs-python"])
    assert p["refresh_token"] == "refresh-1" and p["session_id"] == "sess-1"
    assert p["expires_at"] == int(stack.clock.now) + 900
    # tokens never in the body
    assert "refresh" not in r.text and "eyJ" not in r.text
    _, (email, password, meta) = stack.chabi.calls[0]
    assert (email, password) == ("ada@example.com", "pw")
    assert meta.user_agent == "UA/1" and meta.forwarded_for == "127.0.0.1"


async def test_secure_cookie_on_https():
    s = make_stack(APP_ORIGIN="https://notes.example.com")
    r = await s.http.post(
        "/bff/signin",
        json={"email": "a", "password": "b"},
        headers={"Origin": "https://notes.example.com", "Cookie": "__Host-chabi-nextjs-python-mfa=junk"},
    )
    c = set_cookies(r)
    assert c["__Host-chabi-nextjs-python"].endswith("; HttpOnly; SameSite=Lax; Secure")
    assert c["__Host-chabi-nextjs-python-mfa"] == (
        "__Host-chabi-nextjs-python-mfa=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
    )


async def test_signin_mfa_required_sets_mfa_cookie_without_token_in_body(stack):
    stack.chabi.errors["login"] = ChabiError(
        "mfa_required", "second factor", {"mfa_token": "secret-mfa-token", "expires_in": "120"}
    )
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    assert r.status_code == 200 and r.json() == {"status": "mfa_required"}
    assert "secret-mfa-token" not in r.text
    c = set_cookies(r)
    assert list(c) == ["chabi-nextjs-python-mfa"] and "Max-Age=300" in c["chabi-nextjs-python-mfa"]
    value = c["chabi-nextjs-python-mfa"].split(";")[0].split("=", 1)[1]
    assert stack.deps.mfa_sealer.open("chabi-nextjs-python-mfa", value) == {
        "mfa_token": "secret-mfa-token",
        "expires_at": int(stack.clock.now) + 120,
    }


@pytest.mark.parametrize("raw,lifetime", [("900", 300), ("60", 60)])
async def test_mfa_lifetime(stack, raw, lifetime):
    details = {"mfa_token": "t"}
    if raw is not None:
        details["expires_in"] = raw
    stack.chabi.errors["login"] = ChabiError("mfa_required", "", details)
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    value = set_cookies(r)["chabi-nextjs-python-mfa"].split(";")[0].split("=", 1)[1]
    assert stack.deps.mfa_sealer.open("chabi-nextjs-python-mfa", value)["expires_at"] == int(stack.clock.now) + lifetime


async def test_signin_mfa_success(stack):
    r = await stack.post("/bff/signin/mfa", {"code": "123456"}, cookie=stack.mfa_cookie("tok"))
    assert r.status_code == 200 and r.json() == {"status": "signed_in"}
    c = set_cookies(r)
    assert "Max-Age=0" in c["chabi-nextjs-python-mfa"] and "Max-Age=86400" in c["chabi-nextjs-python"]
    assert stack.chabi.calls[0][0] == "login_mfa" and stack.chabi.calls[0][1][:2] == ("tok", "123456")


async def test_signin_mfa_without_cookie(stack):
    for cookie in ("", "chabi-nextjs-python-mfa=junk", stack.mfa_cookie(expires_in=0)):
        r = await stack.post("/bff/signin/mfa", {"code": "1"}, cookie=cookie)
        assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_mfa_token"
        assert "Max-Age=0" in set_cookies(r)["chabi-nextjs-python-mfa"]
    assert stack.chabi.calls == []


async def test_mfa_cookie_does_not_open_as_session(stack):
    name = stack.deps.cfg.cookie_name
    value = stack.mfa_cookie().split("=", 1)[1]
    r = await stack.get("/bff/me", f"{name}={value}")
    assert r.status_code == 401 and r.json()["error"]["code"] == "missing_session"
    assert "Max-Age=0" in set_cookies(r)[name]


@pytest.mark.parametrize(
    "code,cleared",
    [("invalid_mfa_code", False), ("invalid_mfa_token", True), ("account_locked", True), ("rate_limited", False)],
)
async def test_signin_mfa_failures(stack, code, cleared):
    stack.chabi.errors["login_mfa"] = ChabiError(code)
    r = await stack.post("/bff/signin/mfa", {"code": "1"}, cookie=stack.mfa_cookie())
    assert r.json()["error"]["code"] == code
    assert ("chabi-nextjs-python-mfa" in set_cookies(r)) is cleared
    assert "chabi-nextjs-python" not in set_cookies(r)


async def test_signup(stack):
    r = await stack.post("/bff/signup", {"name": "", "email": "a@x", "password": "pw"})
    assert r.status_code == 201 and r.json() == {"status": "signed_in"}
    assert stack.chabi.calls[0][1][:3] == ("a@x", "pw", "")


@pytest.mark.parametrize("path", ["/bff/signin", "/bff/signup"])
async def test_sign_in_answer_without_session_id_is_upstream_error_and_sets_no_cookie(stack, path):
    stack.chabi.session_id = ""
    r = await stack.post(path, {"email": "a@x", "password": "pw"})
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_error"
    assert set_cookies(r) == {}


async def test_mfa_sign_in_answer_without_session_id_is_upstream_error_and_sets_no_cookie(stack):
    stack.chabi.session_id = ""
    r = await stack.post("/bff/signin/mfa", {"code": "123456"}, cookie=stack.mfa_cookie("tok"))
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_error"
    assert "chabi-nextjs-python" not in set_cookies(r)


@pytest.mark.parametrize("path", ["/bff/me/live", "/bff/sessions", "/bff/mfa"])
async def test_session_revoked_at_chabi_is_invalid_token_and_clears_cookie(stack, path):
    for op in ("introspect", "sessions", "mfa"):
        stack.chabi.errors[op] = ChabiError("invalid_token", "revoked")
    r = await stack.get(path, stack.session_cookie())
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"
    assert "Max-Age=0" in set_cookies(r)["chabi-nextjs-python"]


@pytest.mark.parametrize("code", ["invalid_credentials", "email_not_verified", "mfa_required", "account_locked"])
async def test_signup_check_email(stack, code):
    stack.chabi.errors["login"] = ChabiError(code, "", {"mfa_token": "t"})
    r = await stack.post("/bff/signup", {"email": "a@x", "password": "pw"})
    assert r.status_code == 202 and r.json() == {"status": "check_email"}
    assert set_cookies(r) == {} and "t" not in r.json()


async def test_signup_register_error_passed_through(stack):
    stack.chabi.errors["register"] = ChabiError("validation_failed", "bad", {"password": "too short", "x": "y"})
    r = await stack.post("/bff/signup", {"email": "a@x", "password": "pw"})
    assert r.status_code == 400
    assert r.json() == {
        "error": {"code": "validation_failed", "message": "bad", "details": {"password": "too short", "x": "y"}}
    }


async def test_errors_never_carry_other_details(stack):
    stack.chabi.errors["login"] = ChabiError("invalid_credentials", "invalid email or password", {"mfa_token": "t"})
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    assert r.status_code == 401
    assert r.json() == {"error": {"code": "invalid_credentials", "message": "invalid email or password"}}


async def test_unknown_chabi_code_is_upstream_error(stack):
    for code in ("internal_error", "invalid_query", "brand_new"):
        stack.chabi.errors["login"] = ChabiError(code)
        r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
        assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_error"


async def test_mfa_required_outside_signin_is_upstream_error(stack):
    stack.chabi.errors["login_mfa"] = ChabiError("mfa_required", "", {"mfa_token": "t"})
    r = await stack.post("/bff/signin/mfa", {"code": "1"}, cookie=stack.mfa_cookie())
    assert r.status_code == 502 and "details" not in r.json()["error"]


async def test_retry_after(stack):
    stack.chabi.errors["login"] = ChabiError("account_locked", "", {"retry_after_seconds": "60"})
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    assert r.status_code == 423 and r.headers["retry-after"] == "60"


async def test_bodies(stack):
    r = await stack.post("/bff/signin", ["not", "an", "object"])
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_json"
    r = await stack.http.post(
        "/bff/signin", content=b"{nope", headers={"Origin": ORIGIN, "Content-Type": "application/json"}
    )
    assert r.json()["error"]["code"] == "invalid_json"
    r = await stack.post("/bff/signin", {"email": 5, "password": "b"})
    assert r.status_code == 400 and r.json()["error"]["details"] == {"email": "must be a string"}
    r = await stack.post("/bff/signin", {"email": "a", "pad": "x" * 17000})
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
    r = await stack.post("/bff/signin", {"unknown": 1})
    assert r.status_code == 200
    assert stack.chabi.calls[-1][1][:2] == ("", "")


async def test_body_limit_without_content_length(stack):
    async def chunks():
        yield b'{"email": "a", "pad": "'
        for _ in range(20):
            yield b"x" * 1024
        yield b'"}'

    r = await stack.http.post(
        "/bff/signin", content=chunks(), headers={"Origin": ORIGIN, "Content-Type": "application/json"}
    )
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
    assert stack.chabi.calls == []


async def test_signout(stack):
    r = await stack.post("/bff/signout")
    assert r.status_code == 204
    c = set_cookies(r)
    assert c["chabi-nextjs-python"] == "chabi-nextjs-python=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
    assert c["chabi-nextjs-python-mfa"] == "chabi-nextjs-python-mfa=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
    assert stack.chabi.calls == []
    stack.chabi.errors["logout"] = ChabiError("chabi_unavailable")
    r = await stack.post("/bff/signout", cookie=stack.session_cookie())
    assert r.status_code == 204 and stack.chabi.count("logout") == 1


async def test_missing_session(stack):
    for path in ("/bff/me", "/bff/me/live", "/bff/sessions", "/bff/mfa", "/bff/notes", "/bff/reports"):
        r = await stack.get(path)
        assert r.status_code == 401 and r.json()["error"]["code"] == "missing_session"
        assert set_cookies(r) == {}
    r = await stack.get("/bff/me", "chabi-nextjs-python=tampered")
    assert r.status_code == 401 and "Max-Age=0" in set_cookies(r)["chabi-nextjs-python"]


async def test_me(stack):
    r = await stack.get("/bff/me", stack.session_cookie())
    assert r.json() == {
        "sub": "user-1",
        "email": "ada@example.com",
        "name": "Ada",
        "roles": ["reader"],
        "permissions": ["notes:read"],
        "session_id": "sess-1",
    }
    op, (access, meta) = stack.chabi.calls[0]
    assert op == "me" and access.startswith("eyJ")


@pytest.mark.parametrize("code", ["invalid_token", "unauthenticated"])
async def test_user_call_rejected_clears_cookie(stack, code):
    stack.chabi.errors["me"] = ChabiError(code)
    r = await stack.get("/bff/me", stack.session_cookie())
    assert r.status_code == 401 and r.json()["error"]["code"] == code
    assert "Max-Age=0" in set_cookies(r)["chabi-nextjs-python"]


async def test_me_live(stack):
    r = await stack.get("/bff/me/live", stack.session_cookie())
    assert r.json() == {
        "active": True,
        "sub": "user-1",
        "email": "ada@example.com",
        "roles": ["reader"],
        "permissions": ["notes:read"],
        "session_id": "sess-1",
    }
    stack.chabi.active = False
    r = await stack.get("/bff/me/live", stack.session_cookie())
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"
    assert "Max-Age=0" in set_cookies(r)["chabi-nextjs-python"]


async def test_sessions(stack):
    r = await stack.get("/bff/sessions", stack.session_cookie())
    assert r.json() == {
        "items": [
            {"id": "sess-2", "ip": "10.0.0.2", "user_agent": "Other", "created_at": "2026-12-09T10:11:12Z", "current": False},
            {"id": "sess-1", "ip": "10.0.0.1", "user_agent": "Mine", "created_at": "2026-12-08T10:11:12Z", "current": True},
        ]
    }


async def test_revoke_other_session(stack):
    r = await stack.delete("/bff/sessions/sess-2", cookie=stack.session_cookie())
    assert r.status_code == 204 and set_cookies(r) == {}
    assert stack.chabi.calls[-1][1][1] == "sess-2"


@pytest.mark.parametrize("sid", ["a_b", "a.b", "x" * 65, "%20"])
async def test_revoke_bad_id(stack, sid):
    r = await stack.delete(f"/bff/sessions/{sid}", cookie=stack.session_cookie())
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert stack.chabi.calls == []


@pytest.mark.parametrize("sid", ["abc%0A", "abc%0a", "%0Aabc", "abc%0D%0A"])
async def test_revoke_id_with_newline_is_not_found_without_chabi_call(stack, sid):
    r = await stack.delete(f"/bff/sessions/{sid}", cookie=stack.session_cookie())
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert stack.chabi.calls == []


async def test_trailing_slash_is_404_without_redirect(stack):
    r = await stack.get("/bff/me/", stack.session_cookie())
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert "location" not in r.headers
    assert stack.chabi.calls == []


async def test_trailing_slash_ignores_host_header(stack):
    r = await stack.get("/bff/me/", stack.session_cookie(), headers={"Host": "evil.example"})
    assert r.status_code == 404 and "location" not in r.headers


@pytest.mark.parametrize("expires_in", ["0", "-5", "-1", "soon", "", "1.5", "12\n", None])
async def test_signin_mfa_required_bad_expiry_is_upstream_error(stack, expires_in):
    stack.chabi.errors["login"] = ChabiError(
        "mfa_required",
        "second factor",
        {"mfa_token": "secret-mfa-token", **({} if expires_in is None else {"expires_in": expires_in})},
    )
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    assert r.status_code == 502 and r.json()["error"]["code"] == "upstream_error"
    assert set_cookies(r) == {}
    assert "secret-mfa-token" not in r.text


async def test_logs_hold_no_secrets(stack, caplog):
    stack.chabi.errors["login"] = ChabiError(
        "mfa_required", "second factor", {"mfa_token": "secret-mfa-token-77", "expires_in": "120"}
    )
    with caplog.at_level("DEBUG"):
        await stack.post("/bff/signin", {"email": "a@example.com", "password": "pw-secret-99"})
        stack.chabi.errors.clear()
        await stack.post("/bff/signin/mfa", {"code": "123456"}, cookie=stack.mfa_cookie("secret-mfa-token-77"))
        r = await stack.post("/bff/signin", {"email": "a@example.com", "password": "pw-secret-99"})
        issued = stack.open_session(set_cookies(r)["chabi-nextjs-python"])

        async def boom(access, meta):
            raise RuntimeError("pw-secret-99 refresh-secret-55")

        stack.chabi.me = boom
        await stack.get("/bff/me", stack.session_cookie(refresh="refresh-secret-55"))
    assert r.status_code == 200
    for secret in (
        "pw-secret-99",
        "secret-mfa-token-77",
        "refresh-secret-55",
        issued["access_token"],
        issued["refresh_token"],
    ):
        assert secret not in caplog.text


async def test_revoke_not_found_passthrough(stack):
    stack.chabi.errors["revoke_session"] = ChabiError("not_found")
    r = await stack.delete("/bff/sessions/sess-9", cookie=stack.session_cookie())
    assert r.status_code == 404


async def test_mfa_endpoints(stack):
    c = stack.session_cookie()
    assert (await stack.get("/bff/mfa", c)).json() == {"enabled": False, "recovery_codes_left": 0}
    r = await stack.post("/bff/mfa/totp", {"password": "pw"}, cookie=c)
    assert r.json() == {"secret": "SECRET", "otpauth_uri": "otpauth://totp/x"}
    r = await stack.post("/bff/mfa/totp/confirm", {"code": "123456"}, cookie=c)
    assert len(r.json()["recovery_codes"]) == 10
    assert stack.chabi.calls[-1][1][1] == "123456"


async def test_client_address(stack):
    await stack.post("/bff/signin", {}, headers={"X-Forwarded-For": "203.0.113.9"})
    assert stack.chabi.calls[-1][1][2].forwarded_for == "127.0.0.1"  # not trusted by default


@pytest.mark.parametrize(
    "lines,expected",
    [
        (["203.0.113.9"], "203.0.113.9"),
        (["1.1.1.1, 203.0.113.9"], "203.0.113.9"),
        (["1.1.1.1", "2.2.2.2, 2001:db8::1"], "2001:db8::1"),
        (["1.1.1.1, not-an-ip"], "127.0.0.1"),
    ],
)
async def test_trusted_client_address(lines, expected):
    s = make_stack(TRUST_PROXY_HEADERS="true")
    headers = [("Origin", ORIGIN), ("Content-Type", "application/json")] + [("X-Forwarded-For", v) for v in lines]
    await s.http.post("/bff/signin", content=b"{}", headers=headers)
    assert s.chabi.calls[-1][1][2].forwarded_for == expected


async def test_user_agent_cut_to_512_bytes(stack):
    await stack.post("/bff/signin", {}, headers={"User-Agent": "u" * 600})
    assert stack.chabi.calls[-1][1][2].user_agent == "u" * 512


async def test_unexpected_exception_logs_type_only(stack, caplog):
    async def boom(access, meta):
        raise RuntimeError("secret-detail-xyz")

    stack.chabi.me = boom
    with caplog.at_level("DEBUG"):
        r = await stack.get("/bff/me", stack.session_cookie())
    assert r.status_code == 500
    assert r.headers["content-security-policy"].startswith("default-src 'self'")
    assert r.headers["cache-control"] == "no-store"
    assert r.status_code == 500 and r.headers["content-type"].startswith("application/json")
    assert r.json() == {"error": {"code": "internal_error", "message": "internal error"}}
    assert "secret-detail-xyz" not in r.text
    assert "RuntimeError" in caplog.text
    assert "secret-detail-xyz" not in caplog.text


async def test_unexpected_exception_on_api(stack, caplog):
    def boom(*a, **k):
        raise KeyError("secret-detail-xyz")

    stack.deps.notes.list = boom
    from .conftest import token_for

    with caplog.at_level("DEBUG"):
        r = await stack.http.get("/api/notes", headers={"Authorization": "Bearer " + token_for(stack.clock)})
    assert r.status_code == 500 and r.headers["x-content-type-options"] == "nosniff"
    assert r.json() == {"error": {"code": "internal_error", "message": "internal error"}}
    assert "secret-detail-xyz" not in caplog.text and "KeyError" in caplog.text


@pytest.mark.parametrize("raw", ["²", "١٢", "60x", ""])
async def test_non_ascii_digits_in_details(stack, raw):
    stack.chabi.errors["login"] = ChabiError("rate_limited", "", {"retry_after_seconds": raw})
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    assert r.status_code == 429 and "retry-after" not in r.headers
    stack.chabi.errors["login"] = ChabiError("mfa_required", "", {"mfa_token": "t", "expires_in": raw})
    r = await stack.post("/bff/signin", {"email": "a", "password": "b"})
    assert r.status_code == 502 and set_cookies(r) == {}
