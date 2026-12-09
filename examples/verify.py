#!/usr/bin/env python3
"""Black-box check that an example application integrates Chabi correctly.

Every server example in this directory exposes the same small HTTP contract
(see examples/README.md). This script drives that contract against a running
example and a running Chabi, so all languages are held to the same bar.

    python3 examples/verify.py http://localhost:9001
    python3 examples/verify.py http://localhost:9001 --skip-expiry   # ~60s faster

Needs Python 3.8+ and nothing else. Reads examples/.env (written by setup.sh).
"""
import base64
import hashlib
import json
import os
import sys
import time
import secrets
import urllib.error
import urllib.parse
import urllib.request
import uuid

ENV = {}
env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(env_path):
    for line in open(env_path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            ENV[k] = v
ENV.update({k: v for k, v in os.environ.items() if k.startswith("CHABI_")})

args = [a for a in sys.argv[1:] if not a.startswith("--")]
if len(args) != 1:
    sys.exit(__doc__)
APP = args[0].rstrip("/")
SKIP_EXPIRY = "--skip-expiry" in sys.argv
# From the host, Chabi is always reachable here even if the example runs in a container.
CHABI = ENV.get("CHABI_VERIFY_URL", ENV.get("CHABI_URL", "http://localhost:8080")).replace("host.docker.internal", "localhost")

passed = failed = 0


def call(method, url, body=None, token=None, basic=None):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(":".join(basic).encode()).decode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as res:
            raw, status = res.read(), res.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {"_raw": raw.decode(errors="replace")[:200]}
    return status, parsed


def check(name, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  ok    {name}")
    else:
        failed += 1
        print(f"  FAIL  {name}  {detail}")


def expect(name, result, status, code=None):
    got_status, body = result
    got_code = (body.get("error") or {}).get("code") if isinstance(body, dict) and isinstance(body.get("error"), dict) else None
    ok = got_status == status and (code is None or got_code == code)
    check(name, ok, f"-> got {got_status} {json.dumps(body)[:160]}, want {status}" + (f" with error.code={code}" if code else ""))
    return body


def chabi_admin(method, path):
    status, body = call(method, CHABI + path, token=ENV["CHABI_ADMIN_KEY"])
    if status >= 300:
        sys.exit(f"setup problem: {method} {path} -> {status} {body}")


def tamper(token):
    head, payload, sig = token.split(".")
    flipped = ("A" if sig[10] != "A" else "B")
    return ".".join([head, payload, sig[:10] + flipped + sig[11:]])


def alg_of(token):
    """Reads the algorithm from a token's header, without verifying anything."""
    head = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))).get("alg")


def id_token_for(email, password):
    """Runs the authorization code flow with PKCE (scope=openid) as the example
    application, entirely through the API, and returns
    the ID token."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    redirect_uri = ENV["CHABI_VERIFY_REDIRECT_URI"]
    status, body = call("POST", CHABI + "/api/v1/oauth/authorize", {
        "client_id": ENV["CHABI_CLIENT_ID"], "redirect_uri": redirect_uri, "response_type": "code",
        "state": secrets.token_urlsafe(16), "scope": "openid email", "nonce": secrets.token_urlsafe(16),
        "code_challenge": challenge, "code_challenge_method": "S256", "email": email, "password": password})
    code = (body.get("data") or {}).get("code", "") if isinstance(body, dict) else ""
    if status != 200 or not code:
        sys.exit(f"setup problem: no authorization code: {status} {body}")
    form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                                   "code_verifier": verifier, "client_id": ENV["CHABI_CLIENT_ID"],
                                   "client_secret": ENV["CHABI_CLIENT_SECRET"]}).encode()
    with urllib.request.urlopen(urllib.request.Request(CHABI + "/api/v1/oauth/token", data=form), timeout=20) as res:
        return json.loads(res.read()).get("id_token", "")


for key in ("CHABI_ADMIN_KEY", "CHABI_TENANT_ID", "CHABI_READER_ROLE_ID", "CHABI_EDITOR_ROLE_ID", "CHABI_OTHER_CLIENT_ID",
            "CHABI_CLIENT_ID", "CHABI_CLIENT_SECRET", "CHABI_VERIFY_REDIRECT_URI"):
    if key not in ENV:
        sys.exit(f"{key} is missing: run examples/setup.sh first")

email = f"user-{uuid.uuid4().hex[:12]}@example.com"
password = "correct horse battery staple"
print(f"Verifying {APP} against Chabi at {CHABI}\n")

print("Public and unauthenticated access")
expect("GET /public needs no token", call("GET", APP + "/public"), 200)
expect("GET /me without a token is 401", call("GET", APP + "/me"), 401, "missing_token")
expect("GET /me with garbage is 401", call("GET", APP + "/me", token="not-a-token"), 401, "invalid_token")

print("Registration and login")
reg = expect("POST /register creates the user", call("POST", APP + "/register", {"email": email, "password": password, "name": "Example User"}), 201)
user_id = reg.get("id", "")
check("  registration returns the user id and no password", bool(user_id) and "password" not in json.dumps(reg), json.dumps(reg)[:160])
expect("POST /register twice is a conflict", call("POST", APP + "/register", {"email": email, "password": password}), 409, "email_taken")
expect("POST /login with a wrong password is 401", call("POST", APP + "/login", {"email": email, "password": "wrong password"}), 401, "invalid_credentials")
tokens = expect("POST /login returns tokens", call("POST", APP + "/login", {"email": email, "password": password}), 200)
access, refresh = tokens.get("access_token", ""), tokens.get("refresh_token", "")
check("  login returns access_token, refresh_token and expires_in", bool(access and refresh and tokens.get("expires_in")), json.dumps(tokens)[:160])

print("Token verification")
me = expect("GET /me with a valid token", call("GET", APP + "/me", token=access), 200)
check("  /me reports the token's subject and email", me.get("sub") == user_id and me.get("email") == email, json.dumps(me)[:200])
expect("a token with a tampered signature is 401", call("GET", APP + "/me", token=tamper(access)), 401, "invalid_token")
_, other = call("POST", CHABI + "/api/v1/auth/register", {"email": email, "password": password},
                basic=(ENV["CHABI_OTHER_CLIENT_ID"], ENV["CHABI_OTHER_CLIENT_SECRET"]))
_, foreign = call("POST", CHABI + "/api/v1/auth/login", {"email": email, "password": password},
                  basic=(ENV["CHABI_OTHER_CLIENT_ID"], ENV["CHABI_OTHER_CLIENT_SECRET"]))
foreign_token = (foreign.get("data") or {}).get("access_token", "")
if not foreign_token:
    sys.exit(f"setup problem: could not mint a token for the other application: {foreign}")
expect("a token issued to another application (wrong audience) is 401", call("GET", APP + "/me", token=foreign_token), 401, "invalid_token")
id_token = id_token_for(email, password)
if not id_token:
    sys.exit("setup problem: Chabi returned no ID token")
expect("an ID token is not accepted as an access token (token_use) is 401", call("GET", APP + "/me", token=id_token), 401, "invalid_token")
if alg_of(id_token) != alg_of(access):
    print(f"        note: the ID token is {alg_of(id_token)} and access tokens are {alg_of(access)}, so the algorithm alone may have\n"
          f"        refused it. To test token_use itself, start Chabi with CHABI_ID_TOKEN_ALG={alg_of(access)}.")

print("Authorization")
expect("GET /notes without the notes:read permission is 403", call("GET", APP + "/notes", token=access), 403, "forbidden")
base = f"/api/v1/tenants/{ENV['CHABI_TENANT_ID']}/users/{user_id}/roles/"
chabi_admin("PUT", base + ENV["CHABI_READER_ROLE_ID"])
tokens = expect("POST /refresh rotates the tokens", call("POST", APP + "/refresh", {"refresh_token": refresh}), 200)
first_refresh, access, refresh = refresh, tokens.get("access_token", ""), tokens.get("refresh_token", "")
check("  refresh returns a different refresh token", bool(refresh) and refresh != first_refresh)
expect("GET /notes with notes:read is 200", call("GET", APP + "/notes", token=access), 200)
expect("POST /notes without notes:write is 403", call("POST", APP + "/notes", {"text": "hello"}, token=access), 403, "forbidden")
expect("GET /reports without the editor role is 403", call("GET", APP + "/reports", token=access), 403, "forbidden")
chabi_admin("PUT", base + ENV["CHABI_EDITOR_ROLE_ID"])
tokens = expect("POST /refresh picks up the new role", call("POST", APP + "/refresh", {"refresh_token": refresh}), 200)
access, refresh = tokens.get("access_token", ""), tokens.get("refresh_token", "")
expect("POST /notes with notes:write is 201", call("POST", APP + "/notes", {"text": "hello"}, token=access), 201)
expect("GET /reports with the editor role is 200", call("GET", APP + "/reports", token=access), 200)
live = expect("GET /me/live (remote introspection) is 200", call("GET", APP + "/me/live", token=access), 200)
check("  introspection reports the current permissions", sorted(live.get("permissions") or []) == ["notes:read", "notes:write"], json.dumps(live)[:200])

if SKIP_EXPIRY:
    print("Expired tokens (skipped)")
else:
    print("Expired tokens (waiting for the 60-second access token to expire)")
    payload = access.split(".")[1]
    exp = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]
    time.sleep(max(0, exp - time.time()) + 3)
    expect("an expired access token is 401 token_expired", call("GET", APP + "/me", token=access), 401, "token_expired")
    tokens = expect("POST /refresh still works after the access token expired", call("POST", APP + "/refresh", {"refresh_token": refresh}), 200)
    access, refresh = tokens.get("access_token", ""), tokens.get("refresh_token", "")
    expect("the refreshed access token works", call("GET", APP + "/me", token=access), 200)

print("Logout and revocation")
status, _ = call("POST", APP + "/logout", {"refresh_token": refresh})
check("POST /logout succeeds", status in (200, 204), f"-> got {status}")
expect("POST /refresh after logout is 401", call("POST", APP + "/refresh", {"refresh_token": refresh}), 401)
expect("GET /me/live after logout is 401 (introspection sees the revocation)", call("GET", APP + "/me/live", token=access), 401, "invalid_token")
expect("GET /me after logout is still 200 until expiry (local verification cannot see it)", call("GET", APP + "/me", token=access), 200)

print("Refresh token reuse")
tokens = expect("login again", call("POST", APP + "/login", {"email": email, "password": password}), 200)
stolen = tokens.get("refresh_token", "")
expect("first use of a refresh token works", call("POST", APP + "/refresh", {"refresh_token": stolen}), 200)
expect("second use of the same refresh token is 401", call("POST", APP + "/refresh", {"refresh_token": stolen}), 401, "refresh_token_reused")

print("Passkeys (new, not independently reviewed; on only when Chabi has CHABI_PASSKEYS)")
status, body = call("POST", CHABI + "/api/v1/auth/passkey/start", {"client_id": ENV["CHABI_CLIENT_ID"], "client_secret": ENV["CHABI_CLIENT_SECRET"]})
err = (body.get("error") or {}) if isinstance(body, dict) else {}
if status == 404:
    check("passkeys are off: /auth/passkey/start is 404 not_found", err.get("code") == "not_found", json.dumps(body)[:160])
    status, body = call("POST", CHABI + "/api/v1/auth/passkey/finish", {"client_id": ENV["CHABI_CLIENT_ID"], "client_secret": ENV["CHABI_CLIENT_SECRET"],
                                                                         "challenge_id": "x", "credential": {"id": "AAAA", "type": "public-key"}})
    check("passkeys are off: /auth/passkey/finish is 404 not_found", status == 404 and (body.get("error") or {}).get("code") == "not_found", json.dumps(body)[:160])
else:
    data = body.get("data") or {} if isinstance(body, dict) else {}
    options = data.get("public_key") or {}
    check("passkeys are on: start returns 200", status == 200, f"-> got {status} {json.dumps(body)[:160]}")
    check("  start returns a challenge_id", bool(data.get("challenge_id")))
    check("  allowCredentials is empty (the authenticator offers its passkeys)", options.get("allowCredentials") == [], json.dumps(options)[:160])
    check("  userVerification is required", options.get("userVerification") == "required", json.dumps(options)[:160])
    check("  expires_in is 300", data.get("expires_in") == 300, json.dumps(data)[:160])
    expect("an answer that is not a passkey is 401 invalid_passkey",
           call("POST", CHABI + "/api/v1/auth/passkey/finish", {"client_id": ENV["CHABI_CLIENT_ID"], "client_secret": ENV["CHABI_CLIENT_SECRET"],
                                                                 "challenge_id": data.get("challenge_id", ""), "credential": {"id": "AAAA", "type": "public-key"}}),
           401, "invalid_passkey")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
