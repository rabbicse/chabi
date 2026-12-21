"""Cross-site request check (section 4.1) and response headers (section 4.5)."""

import pytest

from app.headers import CSP

from .conftest import ORIGIN, make_stack, set_cookies


@pytest.mark.parametrize(
    "headers",
    [
        {"Content-Type": "application/json"},  # no Origin
        {"Origin": "null", "Content-Type": "application/json"},
        {"Origin": "http://evil.example", "Content-Type": "application/json"},
        {"Origin": "https://localhost:3003", "Content-Type": "application/json"},
        {"Origin": "http://localhost:3004", "Content-Type": "application/json"},
        {"Origin": "http://localhost:3003/", "Content-Type": "application/json"},
        {"Origin": "http://localhost:3003.evil.example", "Content-Type": "application/json"},
        {"Origin": "http://localhost.evil.example:3003", "Content-Type": "application/json"},
        {"Origin": "http://LOCALHOST:3003", "Content-Type": "application/json"},
        {"Origin": ORIGIN},  # no Content-Type
        {"Origin": ORIGIN, "Content-Type": "text/plain"},
        {"Origin": ORIGIN, "Content-Type": "application/x-www-form-urlencoded"},
        {"Origin": ORIGIN, "Content-Type": "multipart/form-data; boundary=x"},
        {"Origin": ORIGIN, "Content-Type": "application/jsonx"},
    ],
)
@pytest.mark.parametrize(
    "method,path", [("POST", "/bff/signin"), ("POST", "/bff/signout"), ("DELETE", "/bff/notes/x"), ("PUT", "/bff/nope")]
)
async def test_csrf_refused(stack, headers, method, path):
    headers = {**headers, "Cookie": stack.session_cookie()}
    r = await stack.http.request(method, path, headers=headers, content=b'{"email":"a","password":"b"}')
    assert r.status_code == 403
    assert r.json() == {"error": {"code": "forbidden_origin", "message": r.json()["error"]["message"]}}
    assert set_cookies(r) == {}
    assert stack.chabi.calls == []


@pytest.mark.parametrize("ctype", ["application/json", "Application/JSON; charset=utf-8", "application/json ;x=y"])
async def test_csrf_passes(stack, ctype):
    r = await stack.http.post(
        "/bff/signin", headers={"Origin": ORIGIN, "Content-Type": ctype}, content=b'{"email":"a","password":"b"}'
    )
    assert r.status_code == 200
    assert stack.chabi.count("login") == 1


async def test_get_and_api_have_no_csrf_check(stack):
    assert (await stack.http.get("/bff/info", headers={"Origin": "http://evil.example"})).status_code == 200
    r = await stack.http.post("/api/notes", headers={"Origin": "http://evil.example"}, content=b"{}")
    assert r.json()["error"]["code"] == "missing_token"


async def test_two_origin_headers_refused(stack):
    headers = [
        ("Origin", ORIGIN),
        ("Origin", "http://evil.example"),
        ("Content-Type", "application/json"),
        ("Cookie", stack.session_cookie()),
    ]
    r = await stack.http.post("/bff/signin", headers=headers, content=b'{"email":"a","password":"b"}')
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden_origin"
    assert set_cookies(r) == {} and stack.chabi.calls == []
    # the same value twice is still more than one header
    r = await stack.http.post(
        "/bff/signin",
        headers=[("Origin", ORIGIN), ("Origin", ORIGIN), ("Content-Type", "application/json")],
        content=b"{}",
    )
    assert r.status_code == 403 and stack.chabi.calls == []


@pytest.mark.parametrize("path", ["/%62ff/signin", "/b%66f/signin", "/%62ff/signin/"])
async def test_encoded_path_with_bad_origin_never_reaches_signin(stack, path):
    r = await stack.http.post(
        path,
        headers={"Origin": "http://evil.example", "Content-Type": "application/json"},
        content=b'{"email":"a","password":"b"}',
    )
    assert r.status_code in (403, 404)
    assert set_cookies(r) == {} and stack.chabi.calls == []


async def test_encoded_path_with_good_origin_never_signs_in(stack):
    r = await stack.http.post(
        "/%62ff/signin",
        headers={"Origin": ORIGIN, "Content-Type": "application/json"},
        content=b'{"email":"a","password":"b"}',
    )
    assert r.status_code in (403, 404, 405), r.text
    assert set_cookies(r) == {} and "location" not in r.headers
    assert stack.chabi.calls == []


@pytest.mark.parametrize("path", ["/BFF/me", "/Bff/me", "/%62ff/me", "/bff/%6De"])
async def test_other_path_spellings_never_answer_a_session_get(stack, path):
    r = await stack.get(path, stack.session_cookie())
    assert r.status_code in (403, 404, 405), r.text
    assert "location" not in r.headers and stack.chabi.calls == []


def check_headers(r, https=False, api=True):
    csp = CSP + ("; upgrade-insecure-requests" if https else "")
    assert r.headers["content-security-policy"] == csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    if https:
        assert r.headers["strict-transport-security"] == "max-age=63072000; includeSubDomains"
    else:
        assert "strict-transport-security" not in r.headers
    if api:
        assert r.headers["cache-control"] == "no-store"
    assert not [k for k in r.headers if k.lower().startswith("access-control-")]


async def test_headers_on_200_404_405_403(stack):
    for r in (
        await stack.http.get("/bff/info"),
        await stack.http.get("/bff/nope"),
        await stack.http.get("/api/nope"),
        await stack.http.get("/bff/signin"),
        await stack.http.post("/bff/signin"),
        await stack.http.get("/api/me"),
    ):
        check_headers(r)
    r = await stack.http.get("/elsewhere")
    assert r.status_code == 404
    check_headers(r, api=False)


async def test_headers_on_https():
    s = make_stack(APP_ORIGIN="https://notes.example.com")
    r = await s.http.get("/bff/info", headers={"Origin": "https://evil.example"})
    check_headers(r, https=True)
    r = await s.http.get("/bff/nope")
    check_headers(r, https=True)


async def test_not_found_and_method_not_allowed_shapes(stack):
    r = await stack.http.get("/bff/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    r = await stack.http.get("/api/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    r = await stack.http.get("/bff/signin")
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"
    assert "POST" in r.headers["allow"]
    r = await stack.http.put("/api/me")
    assert r.status_code == 405 and "GET" in r.headers["allow"]
    assert (await stack.http.get("/docs")).status_code == 404
    assert (await stack.http.get("/openapi.json")).status_code == 404
