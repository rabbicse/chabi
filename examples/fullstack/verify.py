#!/usr/bin/env python3
"""End-to-end checks for the full-stack example, standard library only.

Drives the running Next.js app the way a browser does (form posts, cookies,
redirects) and checks authentication, authorization and the browser-facing
defences. Needs the whole stack running, configured by configure.sh, and the
web server started with SESSION_REFRESH_LEEWAY_SECONDS=58 so that refreshes
happen within seconds instead of after most of a minute:

    python3 examples/fullstack/verify.py http://localhost:3000
"""

import concurrent.futures
import html
import http.client
import os
import re
import subprocess
import sys
import time
import urllib.parse

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
HERE = os.path.dirname(os.path.abspath(__file__))
COOKIE = "keyora-session"  # "__Host-keyora-session" when served over https
RUN = str(int(time.time()))
PASSWORD = "a long passphrase for the example"
failures = []


def request(method, path, form=None, cookie=None, origin=BASE):
    """One request, no redirect following. Returns (status, headers, body)."""
    u = urllib.parse.urlsplit(BASE)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
    headers = {"User-Agent": "keyora-fullstack-verify"}
    body = None
    if form is not None:
        body = urllib.parse.urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if origin and method != "GET":
        headers["Origin"] = origin
    if cookie:
        headers["Cookie"] = f"{COOKIE}={cookie}"
    conn.request(method, path, body=body, headers=headers)
    res = conn.getresponse()
    data = res.read().decode("utf-8", "replace")
    hdrs = res.getheaders()
    conn.close()
    return res.status, hdrs, data


def header(hdrs, name):
    return next((v for k, v in hdrs if k.lower() == name.lower()), None)


def set_cookie(hdrs):
    """The session cookie a response leaves in the browser: (value, attributes) or None.
    A response may set it twice (refreshed, then cleared); the browser keeps the last."""
    found = None
    for k, v in hdrs:
        if k.lower() == "set-cookie" and v.startswith(COOKIE + "="):
            value, _, attrs = v.partition(";")
            found = (value.split("=", 1)[1], attrs.lower())
    return found


def location(hdrs):
    loc = header(hdrs, "location") or ""
    return urllib.parse.urlsplit(loc)


def updated(cookie, hdrs):
    """The cookie the browser holds after a response: replaced if the response set a new one."""
    c = set_cookie(hdrs)
    return c[0] if c and c[0] else cookie


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else f"  -- {detail}"))
    if not ok:
        failures.append(name)


def page(path, cookie):
    """GET a page: (status, headers, visible text, raw HTML)."""
    status, hdrs, body = request("GET", path, cookie=cookie)
    text = html.unescape(re.sub(r"<[^>]+>", "", body))
    return status, hdrs, text, body


def sign_up(email, password=PASSWORD):
    return request("POST", "/auth/signup", {"email": email, "password": password, "name": "Verify"})


def sign_in(email, password=PASSWORD, next_path=None):
    form = {"email": email, "password": password}
    if next_path is not None:
        form["next"] = next_path
    return request("POST", "/auth/signin", form)


def grant(email, role):
    subprocess.run([os.path.join(HERE, "grant-role.sh"), email, role], check=True, capture_output=True)


# ---- browser-facing defences ------------------------------------------------

status, hdrs, body = request("GET", "/")
csp = header(hdrs, "content-security-policy") or ""
nonce = re.search(r"'nonce-([^']+)'", csp)
check("home page renders", status == 200, status)
check("CSP has a per-request script nonce and strict-dynamic", bool(nonce) and "'strict-dynamic'" in csp, csp)
for directive in ("object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'"):
    check(f"CSP sets {directive}", directive in csp, csp)
scripts = re.findall(r"<script[^>]*>", body)
check("every script tag carries the nonce", scripts and all(f'nonce="{nonce.group(1)}"' in s for s in scripts), scripts[:2])
check("a new nonce per response", nonce.group(1) not in (header(request("GET", "/")[1], "content-security-policy") or ""))
for name, want in [("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"),
                   ("cross-origin-opener-policy", "same-origin")]:
    check(f"{name}: {want}", header(hdrs, name) == want, header(hdrs, name))
check("no X-Powered-By", header(hdrs, "x-powered-by") is None)

status, hdrs, _ = request("GET", "/dashboard")
check("a protected page sends visitors to sign in",
      status in (303, 307) and location(hdrs).path == "/signin" and "next=%2Fdashboard" in location(hdrs).query,
      (status, header(hdrs, "location")))

status, _, _ = request("POST", "/auth/signin", {"email": "a@example.com", "password": "x"}, origin=None)
check("a form post without Origin is refused (CSRF)", status == 403, status)
status, _, _ = request("POST", "/auth/signin", {"email": "a@example.com", "password": "x"}, origin="https://evil.example")
check("a form post from another origin is refused (CSRF)", status == 403, status)
status, _, _ = request("POST", "/auth/signout", {}, origin="http://localhost:3000.evil.example")
check("a look-alike origin is refused", status == 403, status)

# ---- sign-up and sign-in ------------------------------------------------------

ada = f"ada-{RUN}@example.com"
status, hdrs, _ = sign_up(ada, "Password1")
check("a breached password is refused at sign-up",
      status == 303 and "error=weak_password" in location(hdrs).query, (status, header(hdrs, "location")))

status, hdrs, _ = sign_up(ada)
cookie = set_cookie(hdrs)
check("sign-up signs the user in", status == 303 and location(hdrs).path == "/dashboard" and cookie, (status, hdrs))
ada_cookie, attrs = cookie
check("session cookie is HttpOnly", "httponly" in attrs, attrs)
check("session cookie is SameSite=Lax", "samesite=lax" in attrs, attrs)
check("session cookie is scoped to /", "path=/" in attrs, attrs)
check("session cookie holds no readable token or email",
      "eyJ" not in ada_cookie and "ada" not in ada_cookie and ada_cookie.startswith("v1."), ada_cookie[:40])

status, _, text, _ = page("/dashboard", ada_cookie)
check("dashboard shows the signed-in user", status == 200 and ada in text, status)
check("a user without roles is told the API refused (403)", "has no notes:read permission" in text and "403" in text)

status, hdrs, _ = sign_up(ada)
check("registering a taken address is reported", "error=email_taken" in location(hdrs).query, header(hdrs, "location"))

status, hdrs, _ = sign_in(ada, "wrong password entirely")
check("a wrong password is refused", "error=invalid_credentials" in location(hdrs).query and not set_cookie(hdrs),
      header(hdrs, "location"))

for evil in ("//evil.example/steal", "/\\evil.example", "https://evil.example/", "javascript:alert(1)"):
    status, hdrs, _ = sign_in(ada, next_path=evil)
    loc = location(hdrs)
    check(f"no open redirect via next={evil}", loc.netloc == urllib.parse.urlsplit(BASE).netloc and loc.path == "/dashboard",
          header(hdrs, "location"))
status, hdrs, _ = sign_in(ada, next_path="/sessions")
check("a local next path is honoured", location(hdrs).path == "/sessions", header(hdrs, "location"))

tampered = ada_cookie[:-4] + ("AAAA" if not ada_cookie.endswith("AAAA") else "BBBB")
status, hdrs, _ = request("GET", "/dashboard", cookie=tampered)
cleared = set_cookie(hdrs)
check("a tampered cookie is not accepted", status in (303, 307) and location(hdrs).path == "/signin", status)
check("a tampered cookie is cleared", cleared is not None and cleared[0] == "", cleared)

status, _, _ = request("GET", "/dashboard", cookie="v1.forged")
check("a forged cookie is not accepted", status in (303, 307), status)

# ---- authorization --------------------------------------------------------------

grant(ada, "writer")
status, hdrs, _ = sign_in(ada)
ada_cookie = set_cookie(hdrs)[0]
status, _, text, _ = page("/dashboard", ada_cookie)
check("a writer sees the notes and the add form", "Write a note" in text and "Welcome!" in text, status)

payload = f"<script>alert('xss-{RUN}')</script><img src=x onerror=alert(1)>"
status, hdrs, _ = request("POST", "/notes/create", {"text": payload}, cookie=ada_cookie)
check("a writer can add a note", "notice=note_added" in location(hdrs).query, header(hdrs, "location"))
_, _, _, raw = page("/dashboard", ada_cookie)
check("note text is escaped, not executed (XSS)",
      f"&lt;script&gt;alert(&#x27;xss-{RUN}&#x27;)&lt;/script&gt;" in raw and f"<script>alert('xss-{RUN}')" not in raw,
      re.findall(r".{0,40}xss-" + RUN + ".{0,40}", raw)[:2])
note_id = re.findall(r'name="id" value="([0-9a-f]{16})"', raw)
check("the author gets a delete button for their note", bool(note_id), "no delete form")

_, _, text, _ = page("/reports", ada_cookie)
check("a writer is refused the editor-only reports by the API", "answered 403" in text, text[:200])

bob = f"bob-{RUN}@example.com"
sign_up(bob)
grant(bob, "reader")
status, hdrs, _ = sign_in(bob)
bob_cookie = set_cookie(hdrs)[0]
_, _, text, _ = page("/dashboard", bob_cookie)
check("a reader sees notes but no add form", f"xss-{RUN}" in text and "Write a note" not in text)
status, hdrs, _ = request("POST", "/notes/create", {"text": "sneaky"}, cookie=bob_cookie)
check("a reader posting directly is refused by the API", "error=forbidden" in location(hdrs).query, header(hdrs, "location"))
status, hdrs, _ = request("POST", "/notes/delete", {"id": note_id[0]}, cookie=bob_cookie)
check("a reader cannot delete someone else's note", "error=forbidden" in location(hdrs).query, header(hdrs, "location"))

eve = f"eve-{RUN}@example.com"
sign_up(eve)
grant(eve, "editor")
status, hdrs, _ = sign_in(eve)
eve_cookie = set_cookie(hdrs)[0]
_, _, text, _ = page("/reports", eve_cookie)
check("an editor sees the reports", "notes" in text and ada in text, text[:200])
status, hdrs, _ = request("POST", "/notes/delete", {"id": note_id[0]}, cookie=eve_cookie)
check("an editor can delete any note", "notice=note_deleted" in location(hdrs).query, header(hdrs, "location"))

# ---- transparent refresh ----------------------------------------------------------

time.sleep(3)  # the web server refreshes once fewer than 58 seconds remain
results = []
with concurrent.futures.ThreadPoolExecutor(6) as pool:
    results = list(pool.map(lambda _: request("GET", "/dashboard", cookie=ada_cookie), range(6)))
statuses = [r[0] for r in results]
new_cookies = [set_cookie(r[1]) for r in results]
check("concurrent requests with an expiring cookie all succeed", statuses == [200] * 6, statuses)
check("each gets a refreshed cookie", all(c and c[0] for c in new_cookies), new_cookies)
# Had the six requests each spent the same refresh token, Keyora would have
# seen a reused token and revoked the session. Refreshing again proves it is alive.
refreshed = new_cookies[-1][0] if new_cookies[-1] else ada_cookie
time.sleep(3)
status, hdrs, text, _ = page("/dashboard", refreshed)
check("the session survived the burst and refreshes again", status == 200 and ada in text and set_cookie(hdrs), status)
refreshed = set_cookie(hdrs)[0] if set_cookie(hdrs) else refreshed

# ---- sessions and sign-out ----------------------------------------------------------

def own_session_id(cookie):
    _, _, _, raw = page("/sessions", cookie)
    m = re.search(r'this browser.*?name="id" value="([0-9a-f-]{36})"', raw, re.S)
    return m.group(1) if m else None


status, hdrs, _ = sign_in(ada)
second = set_cookie(hdrs)[0]
second_id = own_session_id(second)
_, _, text, raw = page("/sessions", refreshed)
ids = re.findall(r'name="id" value="([0-9a-f-]{36})"', raw)
check("the sessions page lists every sign-in and marks this one", second_id in ids and "this browser" in text, len(ids))
status, hdrs, _ = request("POST", "/sessions/revoke", {"id": second_id}, cookie=refreshed)
check("another session can be signed out", "notice=session_revoked" in location(hdrs).query, header(hdrs, "location"))
refreshed = updated(refreshed, hdrs)
time.sleep(3)
status, hdrs, _ = request("GET", "/dashboard", cookie=second)
check("the revoked session is signed out at its next refresh",
      status in (303, 307) and location(hdrs).path == "/signin" and set_cookie(hdrs) and set_cookie(hdrs)[0] == "",
      (status, header(hdrs, "location")))

status, hdrs, _ = request("POST", "/auth/signout", {}, cookie=refreshed)
check("sign-out clears the cookie", set_cookie(hdrs) is not None and set_cookie(hdrs)[0] == "", hdrs)
time.sleep(3)
status, hdrs, _ = request("GET", "/dashboard", cookie=refreshed)
# Depending on timing the dead session is caught by the refresh in proxy.ts
# (straight to /signin) or by Keyora answering 401 to the page (via /auth/expired).
if location(hdrs).path == "/auth/expired":
    status, hdrs, _ = request("GET", "/auth/expired", cookie=updated(refreshed, hdrs))
check("a copy of the signed-out cookie is dead (Keyora revoked the session)",
      status in (303, 307) and location(hdrs).path == "/signin" and set_cookie(hdrs) and set_cookie(hdrs)[0] == "",
      (status, header(hdrs, "location")))

status, hdrs, _ = request("GET", "/auth/expired", cookie=eve_cookie)
check("/auth/expired leaves a live session alone (no sign-out by link)",
      location(hdrs).path == "/dashboard" and not (set_cookie(hdrs) and set_cookie(hdrs)[0] == ""),
      (status, header(hdrs, "location")))

print()
if failures:
    print(f"{len(failures)} check(s) failed")
    sys.exit(1)
print("all checks passed")
