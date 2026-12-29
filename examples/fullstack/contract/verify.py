#!/usr/bin/env python3
"""Black-box checks of a full-stack example backend against examples/fullstack/CONTRACT.md.

Drives /bff and /api the way a browser and a mobile app would, against a running stack and
a running Chabi (Python 3 standard library only):

    python3 verify.py --base http://127.0.0.1:3004 --stack vite-go --transport rest \
        --witness http://127.0.0.1:8090 [--skip-slow] [--origin http://localhost:3004]

--witness is required. --no-witness runs without proof of the transport: it prints
"transport UNPROVEN" and counts it as a failed check.

Needs examples/.env (written by examples/setup.sh) for the tenant, the admin key (it grants
roles) and the public application; CHABI_* variables in the environment win. The stack must
run with API_AUDIENCES holding both CHABI_CLIENT_ID and CHABI_PKCE_CLIENT_ID, and, with
--witness, with its CHABI_URL pointing at contract/witness.py (contract/run-stack.sh does both).

Without --skip-slow it waits about 70 seconds: it needs an access token that is about to
expire (single-flight refresh) and one that has expired (token_expired).

Prints "N checks, M failed" and exits 1 on any failure. Never prints a token, a cookie
value or a password.
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
TEXT_ERROR = "must be 1 to 500 characters without control characters"
HEX16 = re.compile(r"^[0-9a-f]{16}$")
TIME_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
RECOVERY = re.compile(r"^[0-9A-Za-z]{4}(-[0-9A-Za-z]{4}){3}$")
JWT_LIKE = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


# ---------------------------------------------------------------- helpers (unit-tested)

def totp(secret, at=None):
    """RFC 6238 TOTP: HMAC-SHA1, 30-second steps, six digits. `secret` is base32 text."""
    s = re.sub(r"[\s=]", "", secret).upper()
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    counter = int((time.time() if at is None else at) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)


def parse_set_cookie(header):
    """Splits one Set-Cookie header into name, value and lower-cased attributes
    (a flag attribute is True)."""
    parts = [p.strip() for p in header.split(";")]
    name, _, value = parts[0].partition("=")
    attrs = {}
    for part in parts[1:]:
        if not part:
            continue
        k, eq, v = part.partition("=")
        attrs[k.strip().lower()] = v.strip() if eq else True
    return {"name": name.strip(), "value": value, "attrs": attrs}


def cookie_problems(cookie, secure, max_age=None):
    """What differs from CONTRACT.md 3.1 for a cookie that is set (not cleared)."""
    a, bad = cookie["attrs"], []
    if a.get("path") != "/":
        bad.append("Path is not /")
    if a.get("httponly") is not True:
        bad.append("no HttpOnly")
    if str(a.get("samesite", "")).lower() != "lax":
        bad.append("SameSite is not Lax")
    if "domain" in a:
        bad.append("has Domain")
    if "partitioned" in a:
        bad.append("has Partitioned")
    if secure and a.get("secure") is not True:
        bad.append("no Secure")
    if not secure and "secure" in a:
        bad.append("Secure on http")
    ma = a.get("max-age")
    if not (isinstance(ma, str) and ma.isdigit() and int(ma) > 0):
        bad.append("Max-Age is not a positive integer")
    elif max_age is not None and int(ma) != max_age:
        bad.append("Max-Age is %s, want %s" % (ma, max_age))
    return bad


def is_cleared(cookie):
    """A cleared cookie: empty value and Max-Age=0."""
    return cookie["value"] == "" and cookie["attrs"].get("max-age") == "0"


def pkce_challenge(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")


def pkce_pair():
    """A code_verifier and its S256 code_challenge (RFC 7636)."""
    verifier = secrets.token_urlsafe(48)
    return verifier, pkce_challenge(verifier)


# ---------------------------------------------------------------- the run

class Resp:
    def __init__(self, status, headers, raw):
        self.status, self.headers, self.raw = status, headers, raw
        try:
            self.json = json.loads(raw) if raw else None
        except ValueError:
            self.json = None

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def cookies(self):
        return [parse_set_cookie(v) for k, v in self.headers if k.lower() == "set-cookie"]

    def cookie(self, name):
        found = [c for c in self.cookies() if c["name"] == name]
        return found[-1] if found else None

    @property
    def code(self):
        e = self.json.get("error") if isinstance(self.json, dict) else None
        return e.get("code") if isinstance(e, dict) else None

    @property
    def details(self):
        e = self.json.get("error") if isinstance(self.json, dict) else None
        return e.get("details") if isinstance(e, dict) else None

    def brief(self):
        return "-> %s %s" % (self.status, self.code or "")


def stack_entry(name):
    """The stacks.json entry of a stack, or {} for a name that is not there."""
    with open(os.path.join(HERE, "stacks.json")) as f:
        for s in json.load(f):
            if s["name"] == name:
                return s
    return {}


def api_base(entry, base):
    """Where /api/* checks go. A stack with a separate web server (start.web set: the Next.js
    stacks) does not proxy /api, so they go to the backend's own address, the origin of its
    api_health. A stack where one process serves both keeps the base it was given."""
    if (entry.get("start") or {}).get("web") and entry.get("api_health"):
        u = urllib.parse.urlsplit(entry["api_health"])
        return "%s://%s" % (u.scheme, u.netloc)
    return base


def same_server(a, b):
    ua, ub = urllib.parse.urlsplit(a), urllib.parse.urlsplit(b)
    return (ua.scheme, ua.hostname, ua.port or 80) == (ub.scheme, ub.hostname, ub.port or 80)


def is_api_path(path):
    """True for the exact spelling /api or /api/...; look-alikes (/%61pi/me, /api;x/me) stay on the base."""
    p = path.split("?")[0]
    return p == "/api" or p.startswith("/api/")


def collapse_slashes(path):
    return re.sub("/{2,}", "/", path)


class Run:
    def __init__(self, a):
        self.base = a.base.rstrip("/")
        u = urllib.parse.urlsplit(self.base)
        self.host, self.port = u.hostname, u.port or 80
        self.stack, self.transport = a.stack, a.transport
        self.entry = stack_entry(self.stack)
        # /api/* is the backend's own: when a separate web server is in front, it is not proxied there.
        au = urllib.parse.urlsplit(getattr(a, "api_base", None).rstrip("/") if getattr(a, "api_base", None) else api_base(self.entry, self.base))
        self.api_host, self.api_port = au.hostname, au.port or 80
        # The framework exception (CONTRACT.md 4.1) is for the Next.js web only: not when --base is the backend itself.
        self.nextjs = self.entry.get("frontend") == "nextjs" and not same_server(self.base, "%s://%s" % (au.scheme, au.netloc))
        self.origin = (a.origin or self.stack_origin()).rstrip("/")
        self.secure = self.origin.startswith("https://")
        name = os.environ.get("SESSION_COOKIE") or "chabi-" + self.stack
        self.cookie_name = ("__Host-" if self.secure else "") + name
        self.mfa_name = self.cookie_name + "-mfa"
        self.witness = a.witness.rstrip("/") if a.witness else None
        self.no_witness = a.no_witness
        self.skip_slow = a.skip_slow
        self.ua = "chabi-verify/1 (contract checks)"
        self.passed = self.failed = 0
        self.problems = {}  # kind -> first "METHOD path" that broke a rule that holds for every response
        self.lock = threading.Lock()
        self.env = self.load_env()
        self.chabi_url = self.env.get("CHABI_VERIFY_URL", self.env.get("CHABI_URL", "http://127.0.0.1:8080")).rstrip("/")
        self.forbidden_in_bodies = [v for v in (self.env.get("CHABI_CLIENT_SECRET"),) if v]

    def stack_origin(self):
        if "origin" in self.entry:
            return self.entry["origin"]
        sys.exit("unknown stack %s (see stacks.json), or pass --origin" % self.stack)

    @staticmethod
    def load_env():
        env = {}
        path = os.path.join(HERE, "..", "..", ".env")
        if os.path.exists(path):
            for line in open(path):
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k] = v
        env.update({k: v for k, v in os.environ.items() if k.startswith("CHABI_")})
        return env

    # ---- reporting
    def check(self, name, ok, detail=""):
        with self.lock:
            if ok:
                self.passed += 1
                print("  ok    " + name, flush=True)
            else:
                self.failed += 1
                print("  FAIL  %s  %s" % (name, detail), flush=True)
        return ok

    def expect(self, name, r, status, code=None):
        ok = r.status == status and (code is None or r.code == code)
        self.check(name, ok, "%s, want %s%s" % (r.brief(), status, " " + code if code else ""))
        return r

    # ---- the stack under test
    def send(self, method, path, body=None, raw=None, cookies=None, origin="default", ctype="default",
             headers=None, bearer=None, ua="default", track=True, extra=None):
        h = {"User-Agent": self.ua if ua == "default" else ua, "Accept": "application/json"}
        if origin == "default":
            origin = self.origin if method not in ("GET", "HEAD") and path.startswith("/bff/") else False
        if origin is not False:
            h["Origin"] = origin
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
        if ctype == "default":
            ctype = "application/json" if path.startswith("/bff/") and method not in ("GET", "HEAD") else False
        if ctype is not False:
            h["Content-Type"] = ctype
        if cookies:
            h["Cookie"] = "; ".join("%s=%s" % kv for kv in cookies.items())
        if bearer:
            h["Authorization"] = "Bearer " + bearer
        h.update(headers or {})
        if is_api_path(path):
            conn = http.client.HTTPConnection(self.api_host, self.api_port, timeout=30)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=30)
        if extra:  # headers that must appear more than once: sent one by one, as (name, value) pairs
            conn.putrequest(method, path, skip_accept_encoding=True)
            for k, v in list(h.items()) + list(extra):
                conn.putheader(k, v)
            if data is not None:
                conn.putheader("Content-Length", str(len(data)))
            conn.endheaders(data)
        else:
            conn.request(method, path, body=data, headers=h)
        res = conn.getresponse()
        r = Resp(res.status, res.getheaders(), res.read())
        conn.close()
        if track:
            self.audit(method, path, r)
        return r

    def audit(self, method, path, r):
        """Rules that hold for every response (CONTRACT.md 4.5, 4.6, 3.1)."""
        what = "%s %s" % (method, path.split("?")[0])
        found = []
        csp = CSP + ("; upgrade-insecure-requests" if self.secure else "")
        if r.header("Content-Security-Policy") != csp:
            found.append("csp")
        if r.header("X-Content-Type-Options") != "nosniff":
            found.append("nosniff")
        if r.header("Referrer-Policy") != "no-referrer":
            found.append("referrer")
        if self.secure and r.header("Strict-Transport-Security") != "max-age=63072000; includeSubDomains":
            found.append("hsts")
        if (path.startswith("/bff") or path.startswith("/api")) and r.header("Cache-Control") != "no-store":
            found.append("no-store")
        if any(k.lower().startswith("access-control-") for k, _ in r.headers):
            found.append("cors")
        if any(c["name"] not in (self.cookie_name, self.mfa_name) for c in r.cookies()):
            found.append("cookie-name")
        if JWT_LIKE.search(r.raw) or any(s.encode() in r.raw for s in self.forbidden_in_bodies):
            found.append("secret-in-body")
        with self.lock:
            for f in found:
                self.problems.setdefault(f, what)

    # ---- Chabi directly (set-up and the Bearer tokens)
    def chabi(self, method, path, body=None, form=None, bearer=None, basic=None):
        h, data = {"Accept": "application/json"}, None
        if body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        if form is not None:
            data, h["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        if bearer:
            h["Authorization"] = "Bearer " + bearer
        if basic:
            h["Authorization"] = "Basic " + base64.b64encode(":".join(basic).encode()).decode()
        req = urllib.request.Request(self.chabi_url + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=20) as res:
                status, raw = res.status, res.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        try:
            return status, (json.loads(raw) if raw else {})
        except ValueError:
            return status, {}

    def admin(self, method, path, body=None):
        return self.chabi(method, "/api/v1/tenants/%s%s" % (self.env["CHABI_TENANT_ID"], path), body, bearer=self.env["CHABI_ADMIN_KEY"])

    def setup_problem(self, msg):
        print("setup problem: " + msg, file=sys.stderr)
        sys.exit(2)

    def grant(self, email, role):
        st, body = self.admin("GET", "/users?email=" + urllib.parse.quote(email))
        users = body.get("data") or []
        if st != 200 or not users:
            self.setup_problem("no user %s in Chabi (%s)" % (email, st))
        if role == "writer":
            st, body = self.admin("GET", "/roles?limit=100")
            ids = [r["id"] for r in body.get("data") or [] if r.get("name") == "writer"]
            if not ids:
                self.setup_problem("no writer role: run the stack's configure.sh")
            rid = ids[0]
        else:
            rid = self.env["CHABI_%s_ROLE_ID" % role.upper()]
        st, _ = self.admin("PUT", "/users/%s/roles/%s" % (users[0]["id"], rid))
        if st >= 300:
            self.setup_problem("granting %s returned %s" % (role, st))

    def oauth_tokens(self, client_id, redirect_uri, email, password, scope, client_secret=None):
        verifier, challenge = pkce_pair()
        st, body = self.chabi("POST", "/api/v1/oauth/authorize", {
            "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
            "state": secrets.token_urlsafe(12), "scope": scope, "nonce": secrets.token_urlsafe(12),
            "code_challenge": challenge, "code_challenge_method": "S256", "email": email, "password": password})
        code = (body.get("data") or {}).get("code")
        if st != 200 or not code:
            self.setup_problem("no authorization code (%s)" % st)
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "code_verifier": verifier, "client_id": client_id}
        if client_secret:
            form["client_secret"] = client_secret
        st, tok = self.chabi("POST", "/api/v1/oauth/token", form=form)
        if st != 200:
            self.setup_problem("token exchange returned %s" % st)
        return tok

    def basic_login_token(self, client_id, client_secret, email, password):
        st, body = self.chabi("POST", "/api/v1/auth/login", {"email": email, "password": password}, basic=(client_id, client_secret))
        token = (body.get("data") or {}).get("access_token")
        if st != 200 or not token:
            self.setup_problem("login as application %s returned %s" % (client_id[:6], st))
        return token


class Browser:
    """One browser's cookie jar, talking to the stack."""

    def __init__(self, run):
        self.run, self.jar = run, {}

    def call(self, method, path, body=None, **kw):
        kw.setdefault("cookies", dict(self.jar))
        r = self.run.send(method, path, body, **kw)
        for c in r.cookies():
            if is_cleared(c):
                self.jar.pop(c["name"], None)
            else:
                self.jar[c["name"]] = c["value"]
        return r

    def copy(self):
        b = Browser(self.run)
        b.jar = dict(self.jar)
        return b


def decode_jwt_exp(token):
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["exp"]


def flip(value):
    """The same string with one character changed."""
    if not value:
        return "A"
    i = len(value) // 2
    return value[:i] + ("A" if value[i] != "A" else "B") + value[i + 1:]


JWKS_PATH = "/.well-known/jwks.json"


def refresh_count(transport, counts):
    """How many Refresh calls the witness has seen: by path for REST, by operation name
    for GraphQL; None for gRPC (the witness only counts bytes and connections there)."""
    if transport == "rest":
        return (counts.get("allowed") or {}).get("/api/v1/auth/refresh", 0)
    if transport == "graphql":
        return (counts.get("graphql_ops") or {}).get("Refresh", 0)
    return None


def transport_findings(transport, w):
    """(name, ok, detail) for what the witness saw, per CONTRACT.md 4.7."""
    refused, allowed = w.get("refused") or {}, w.get("allowed") or {}
    conns = (w.get("grpc") or {}).get("connections", 0)
    out = [("the witness refused nothing", not refused, "refused: %s" % ", ".join("%s x%d" % kv for kv in sorted(refused.items()))),
           ("the key set was fetched over HTTP", allowed.get(JWKS_PATH, 0) > 0, "")]
    if transport == "rest":
        n = sum(v for k, v in allowed.items() if k.startswith("/api/v1/"))
        out.append(("calls to Chabi went to /api/v1/ (%d calls)" % n, n > 0, ""))
    elif transport == "graphql":
        n = allowed.get("/graphql", 0)
        out.append(("calls to Chabi went to /graphql (%d calls)" % n, n > 0, ""))
    else:
        others = {k: v for k, v in allowed.items() if k != JWKS_PATH}
        out.append(("over gRPC only the key set went over HTTP", not others, str(others)))
        out.append(("the gRPC listener was used (%d connections through the counting forwarder)" % conns, conns > 0, "no connection"))
    if transport != "grpc":
        out.append(("no gRPC connection was opened (%d)" % conns, conns == 0, "the backend dialled the gRPC listener"))
    return out


# Ways to spell a state-changing BFF route that a router might still send to the handler
# (CONTRACT.md 4.1: the check runs before routing; 5.17: unknown paths are 404). Each is sent
# with a bad Origin, as text/plain, and with a good Origin and JSON: the answer must be 403,
# 404 or 405 (or, through Next.js, the repeated-slash 308).
PATH_SPELLINGS = ["/%62ff/signin", "/bff/%73ignin", "/bff/signin;x", "//bff/signin", "/bff/./signin",
                  "/bff/%2e/signin", "/bff/signin/", "/BFF/signin", "/bff//signin", "/bff\\signin",
                  "/api/%2e%2e/bff/signin"]

# Spellings of POST /bff/notes (and of the {id} route) that decode, or lose a dot segment, to it.
NOTE_SPELLINGS = ["/bff/notes/%2e", "/bff/notes/%2E", "/bff/notes/.", "/bff/notes/%2e%2e", "/bff/notes/x/..",
                  "/bff/notes/", "/bff/%6eotes", "/bff/./notes", "/bff/notes;x", "/%62ff/notes"]


def spelling_problem(r):
    """What is wrong with an answer to a mis-spelled state-changing BFF path, or None.
    Allowed: 403, 404 or 405, no cookie, no 2xx, no redirect."""
    if r.status not in (403, 404, 405):
        return "status %s, want 403, 404 or 405" % r.status
    if r.cookies():
        return "it set a cookie"
    if r.header("Location") is not None:
        return "it sent a Location header"
    return None


def repeated_slash_problem(r, path, base):
    """The one framework exception to the never-redirect rule (CONTRACT.md 4.1), for Next.js
    frontends: a repeated-slash spelling may be answered 308 whose Location is the same-origin
    canonical path (repeated slashes collapsed), with no Set-Cookie. Returns what is wrong, or None."""
    canon = collapse_slashes(path)
    if canon == path:
        return "not a repeated-slash spelling"
    if r.status != 308:
        return "status %s, want 308" % r.status
    if r.cookies():
        return "it set a cookie"
    loc = r.header("Location")
    if not loc:
        return "no Location"
    bu, lu = urllib.parse.urlsplit(base), urllib.parse.urlsplit(loc)
    if loc.startswith("//") or lu.scheme not in ("", bu.scheme) or (lu.netloc and lu.netloc != bu.netloc):
        return "Location %r is not on this origin" % loc
    if lu.path != canon or lu.query or lu.fragment:
        return "Location %r is not the canonical path %s" % (loc, canon)
    return None


def spelling_verdict(r, path, base, nextjs):
    """spelling_problem, except that a Next.js frontend may redirect a repeated-slash spelling
    of /bff/signin to its canonical path (repeated_slash_problem)."""
    why = spelling_problem(r)
    if why is None or not nextjs or collapse_slashes(path) != "/bff/signin":
        return why
    return None if repeated_slash_problem(r, path, base) is None else why


def no_store_problem(r):
    """What is wrong with an answer to a mis-spelled GET of a session route, or None:
    never a redirect; a 2xx must carry Cache-Control: no-store."""
    if 300 <= r.status < 400:
        return "a redirect"
    if 200 <= r.status < 300 and r.header("Cache-Control") != "no-store":
        return "2xx without no-store"
    return None


def login_count(transport, counts):
    """Login calls the witness has seen (REST path, GraphQL operation); None for gRPC."""
    if transport == "rest":
        return (counts.get("allowed") or {}).get("/api/v1/auth/login", 0)
    if transport == "graphql":
        return (counts.get("graphql_ops") or {}).get("Login", 0)
    return None


def revoke_count(transport, counts):
    """RevokeMySession calls the witness has seen; None for gRPC."""
    if transport == "rest":
        return sum(v for k, v in (counts.get("allowed") or {}).items() if k.startswith("/api/v1/users/me/sessions/"))
    if transport == "graphql":
        return (counts.get("graphql_ops") or {}).get("RevokeMySession", 0)
    return None


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", required=True, help="where the stack listens, e.g. http://127.0.0.1:3004")
    ap.add_argument("--stack", required=True, help="stack id (CONTRACT.md 2.1)")
    ap.add_argument("--transport", required=True, choices=("rest", "graphql", "grpc"))
    ap.add_argument("--witness", help="the witness URL; its counters are checked at the end (required unless --no-witness)")
    ap.add_argument("--no-witness", action="store_true", help="run without proof of the transport: reported as UNPROVEN and counted as a failed check")
    ap.add_argument("--origin", help="APP_ORIGIN of the stack (default: from stacks.json)")
    ap.add_argument("--api-base", help="where /api/* is sent (default: the backend's own address from stacks.json for stacks with a separate web server, else --base)")
    ap.add_argument("--skip-slow", action="store_true", help="skip the checks that wait for tokens to expire (about 70 s)")
    a = ap.parse_args(argv)
    if a.witness and a.no_witness:
        ap.error("--witness and --no-witness exclude each other")
    if not a.witness and not a.no_witness:
        ap.error("--witness URL is required (the witness proves which transport the backend used); --no-witness runs without it, UNPROVEN")
    return a


def main(argv=None):
    run = Run(parse_args(argv))
    for key in ("CHABI_ADMIN_KEY", "CHABI_TENANT_ID", "CHABI_READER_ROLE_ID", "CHABI_EDITOR_ROLE_ID", "CHABI_CLIENT_ID",
                "CHABI_CLIENT_SECRET", "CHABI_OTHER_CLIENT_ID", "CHABI_OTHER_CLIENT_SECRET", "CHABI_PKCE_CLIENT_ID",
                "CHABI_PKCE_REDIRECT_URI", "CHABI_VERIFY_REDIRECT_URI"):
        if key not in run.env:
            run.setup_problem("%s is missing: run examples/setup.sh first" % key)
    checks(run)
    print("\n%d checks, %d failed" % (run.passed + run.failed, run.failed))
    return 1 if run.failed else 0


def checks(run):
    r_ = run
    expect, check = r_.expect, r_.check
    tag = secrets.token_hex(5)
    password = "correct horse battery staple " + tag

    def person(label):
        return {"email": "verify-%s-%s@example.com" % (label, tag), "name": "Verify " + label, "password": password}

    def sign_up(b, p):
        return b.call("POST", "/bff/signup", p)

    def sign_in(b, p, **kw):
        return b.call("POST", "/bff/signin", {"email": p["email"], "password": p["password"]}, **kw)

    print("Stack %s, transport %s, against %s" % (r_.stack, r_.transport, r_.base))

    # ------------------------------------------------------------ info
    print("\nInfo")
    r = r_.send("GET", "/bff/info")
    check("GET /bff/info answers 200", r.status == 200, r.brief())
    check("  with exactly stack, backend and transport", isinstance(r.json, dict) and sorted(r.json) == ["backend", "stack", "transport"], str(sorted(r.json or {})))
    check("  the stack and the transport are the ones under test", isinstance(r.json, dict) and r.json.get("stack") == r_.stack and r.json.get("transport") == r_.transport, "")
    check("  the backend is go, java, dotnet or python", isinstance(r.json, dict) and r.json.get("backend") in ("go", "java", "dotnet", "python"), "")
    expect("GET /bff/info ignores a foreign Origin (GET is not checked)", r_.send("GET", "/bff/info", origin="http://evil.example"), 200)

    # ------------------------------------------------------------ CSRF
    print("\nCross-site request check")
    u = urllib.parse.urlsplit(r_.origin)
    other_scheme = ("http" if r_.secure else "https") + "://" + u.netloc
    other_port = "%s://%s:%d" % (u.scheme, u.hostname, (u.port or 80) + 1)
    bogus = {"email": "nobody-%s@example.com" % tag, "password": "x"}
    origins = [("no Origin", False), ("a foreign Origin", "http://evil.example"), ("a look-alike host", r_.origin + ".evil.example"),
               ("a trailing slash", r_.origin + "/"), ("Origin: null", "null"), ("another scheme", other_scheme),
               ("another port", other_port), ("an upper-case host", r_.origin.replace(u.hostname, u.hostname.upper()) if u.hostname.isalpha() else r_.origin + "x")]
    for label, origin in origins:
        r = r_.send("POST", "/bff/signin", bogus, origin=origin)
        check("POST /bff/signin with %s is 403 forbidden_origin, no cookie" % label,
              r.status == 403 and r.code == "forbidden_origin" and not r.cookies(), r.brief())
    for label, ctype in (("text/plain", "text/plain"), ("a form type", "application/x-www-form-urlencoded"), ("no Content-Type", False), ("a look-alike type", "application/jsonx")):
        r = r_.send("POST", "/bff/signin", bogus, ctype=ctype)
        check("POST /bff/signin as %s is 403 forbidden_origin" % label, r.status == 403 and r.code == "forbidden_origin", r.brief())
    r = r_.send("POST", "/bff/signin", bogus, ctype="APPLICATION/JSON; charset=utf-8")
    check("a Content-Type with a different case and a charset is accepted", r.status == 401 and r.code == "invalid_credentials", r.brief())
    expect("a bodiless POST /bff/signout without Content-Type is 403", r_.send("POST", "/bff/signout", ctype=False), 403, "forbidden_origin")
    expect("a bodiless DELETE without Content-Type is 403", r_.send("DELETE", "/bff/sessions/abc", ctype=False), 403, "forbidden_origin")
    expect("DELETE /bff/sessions/abc without Origin is 403", r_.send("DELETE", "/bff/sessions/abc", origin=False), 403, "forbidden_origin")
    expect("the check runs before routing: an unknown path is 403, not 404", r_.send("POST", "/bff/nope", {}, origin=False), 403, "forbidden_origin")
    expect("the check runs before the body is read: bad JSON with a foreign Origin is 403", r_.send("POST", "/bff/signin", raw=b"{", origin="http://evil.example"), 403, "forbidden_origin")
    expect("the check runs before the size limit: 20 KiB with a foreign Origin is 403", r_.send("POST", "/bff/signin", raw=b'{"a":"' + b"x" * 20000 + b'"}', origin="http://evil.example"), 403, "forbidden_origin")

    # ------------------------------------------------------------ request rules
    print("\nRequest bodies, routing")
    expect("a body that is not JSON is 400 invalid_json", r_.send("POST", "/bff/signin", raw=b"{"), 400, "invalid_json")
    expect("a JSON array is 400 invalid_json", r_.send("POST", "/bff/signin", raw=b"[1]"), 400, "invalid_json")
    r = r_.send("POST", "/bff/signin", {"email": 5, "password": "x"})
    check("a member of the wrong type is 400 validation_failed naming it", r.status == 400 and r.code == "validation_failed" and isinstance(r.details, dict) and "email" in r.details, r.brief())
    expect("a body over 16 KiB is 413 payload_too_large", r_.send("POST", "/bff/signin", raw=b'{"email":"' + b"x" * 17000 + b'"}'), 413, "payload_too_large")
    expect("an unknown /bff path is 404 not_found", r_.send("GET", "/bff/nope"), 404, "not_found")
    expect("an unknown /api path is 404 not_found", r_.send("GET", "/api/nope"), 404, "not_found")
    r = r_.send("POST", "/bff/me", {})
    check("a known path with another method is 405 method_not_allowed with Allow", r.status == 405 and r.code == "method_not_allowed" and bool(r.header("Allow")), r.brief())
    expect("a session ID with a bad format is 404 not_found", r_.send("DELETE", "/bff/sessions/a%20b!"), 404, "not_found")
    expect("a session endpoint without a cookie is 401 missing_session", r_.send("GET", "/bff/me"), 401, "missing_session")
    expect("sign-out without a cookie is 204", r_.send("POST", "/bff/signout", {}), 204)
    r = r_.send("POST", "/bff/signout", {})
    check("  it clears both cookies anyway", all(r.cookie(n) is not None and is_cleared(r.cookie(n)) for n in (r_.cookie_name, r_.mfa_name)), "")

    # ------------------------------------------------------------ sign-up and sign-in
    print("\nSign-up and sign-in")
    A, B, R, C, M = (person(x) for x in ("a", "b", "r", "c", "m"))
    weak = dict(person("weak"), password="a")
    r = sign_up(Browser(r_), weak)
    check("sign-up with a weak password is 400 validation_failed with details.password", r.status == 400 and r.code == "validation_failed" and isinstance(r.details, dict) and "password" in r.details, r.brief())
    r = sign_up(Browser(r_), dict(person("bad"), email="not-an-email"))
    check("sign-up with a bad email is 400 validation_failed with details.email", r.status == 400 and r.code == "validation_failed" and isinstance(r.details, dict) and "email" in r.details, r.brief())

    a0 = Browser(r_)
    r = sign_up(a0, A)
    check("POST /bff/signup is 201 signed_in", r.status == 201 and r.json == {"status": "signed_in"}, r.brief())
    c = r.cookie(r_.cookie_name)
    check("  it sets the session cookie", c is not None and not is_cleared(c), "")
    if c:
        problems = cookie_problems(c, r_.secure)
        check("  with the attributes of CONTRACT.md 3.1", not problems, "; ".join(problems))
        check("  and a value of base64url characters only", re.fullmatch(r"[A-Za-z0-9_-]{39,}", c["value"]) is not None, "")
    check("  and no MFA cookie", r.cookie(r_.mfa_name) is None, "")
    r = sign_up(Browser(r_), A)
    check("signing up the same address again is 409 email_taken or 202 check_email", (r.status, r.code) == (409, "email_taken") or (r.status == 202 and r.json == {"status": "check_email"}), r.brief())
    for p in (B, R, C, M):
        r = sign_up(Browser(r_), p)
        check("sign-up of %s" % p["name"], r.status == 201, r.brief())

    r = Browser(r_).call("POST", "/bff/signin", {"email": A["email"], "password": "wrong " + tag})
    check("sign-in with a wrong password is 401 invalid_credentials and sets no cookie", r.status == 401 and r.code == "invalid_credentials" and not r.cookies(), r.brief())

    me = a0.call("GET", "/bff/me")
    check("GET /bff/me is 200", me.status == 200, me.brief())
    j = me.json if isinstance(me.json, dict) else {}
    check("  it has sub, email, name, roles, permissions, session_id", all(k in j for k in ("sub", "email", "name", "roles", "permissions", "session_id")), str(sorted(j)))
    check("  the email and name are the ones given", j.get("email") == A["email"] and j.get("name") == A["name"], "")
    check("  a new account has no roles and no permissions", j.get("roles") == [] and j.get("permissions") == [], "")
    expect("GET /bff/notes without notes:read is 403 forbidden", a0.call("GET", "/bff/notes"), 403, "forbidden")
    expect("POST /bff/notes without notes:write is 403 forbidden", a0.call("POST", "/bff/notes", {"text": "hello"}), 403, "forbidden")
    expect("GET /bff/reports without the editor role is 403 forbidden", a0.call("GET", "/bff/reports"), 403, "forbidden")
    live = a0.call("GET", "/bff/me/live")
    lj = live.json if isinstance(live.json, dict) else {}
    check("GET /bff/me/live is 200 active", live.status == 200 and lj.get("active") is True, live.brief())
    check("  it has sub, email, roles, permissions, session_id and no name", all(k in lj for k in ("sub", "email", "roles", "permissions", "session_id")) and "name" not in lj and lj.get("sub") == j.get("sub"), str(sorted(lj)))

    # ------------------------------------------------------------ cookies that are not ours
    print("\nTampered and forged cookies")
    good = a0.jar.get(r_.cookie_name, "")
    for label, value in (("a tampered", flip(good)), ("a forged random", secrets.token_urlsafe(60)), ("a truncated", good[:20]),
                         ("a padded (=)", good + "="), ("a foreign-character", good[:-4] + "!!!!"), ("an empty", "")):
        r = r_.send("GET", "/bff/me", cookies={r_.cookie_name: value})
        cc = r.cookie(r_.cookie_name)
        check("%s session cookie is 401 missing_session" % label, r.status == 401 and r.code == "missing_session", r.brief())
        if value:
            check("  and is cleared in the answer", cc is not None and is_cleared(cc) and cc["attrs"].get("path") == "/" and cc["attrs"].get("httponly") is True, "")
    r = r_.send("POST", "/bff/signin/mfa", {"code": "123456"}, cookies={r_.mfa_name: secrets.token_urlsafe(60)})
    cc = r.cookie(r_.mfa_name)
    check("a forged MFA cookie is 401 invalid_mfa_token and is cleared", r.status == 401 and r.code == "invalid_mfa_token" and cc is not None and is_cleared(cc), r.brief())
    r = r_.send("POST", "/bff/signin/mfa", {"code": "123456"})
    cc = r.cookie(r_.mfa_name)
    check("no MFA cookie at all is 401 invalid_mfa_token and the cookie is cleared", r.status == 401 and r.code == "invalid_mfa_token" and cc is not None and is_cleared(cc), r.brief())
    r = r_.send("GET", "/bff/me", cookies={r_.mfa_name: good})
    check("an MFA-named cookie is not a session: 401 missing_session", r.status == 401 and r.code == "missing_session", r.brief())

    # ------------------------------------------------------------ the client cannot choose its address
    forged_ip = "203.0.113.9"
    bx = Browser(r_)
    sign_in(bx, A, headers={"X-Forwarded-For": forged_ip})
    items = (bx.call("GET", "/bff/sessions").json or {}).get("items") or []
    cur = [s for s in items if s.get("current")]
    check("a forged X-Forwarded-For is ignored: Chabi records the socket peer 127.0.0.1, not %s (the stack runs with TRUST_PROXY_HEADERS=false)" % forged_ip,
          len(cur) == 1 and cur[0].get("ip") == "127.0.0.1", str(cur[:1] and cur[0].get("ip")))

    # ------------------------------------------------------------ path spellings
    print("\nPath spellings, trailing slash, duplicate Origin")

    def counted(fn):
        return fn(r_.transport, witness_counts(r_)) if r_.witness else None

    logins_before = counted(login_count)
    for path in PATH_SPELLINGS:
        good = {"origin": r_.origin, "ctype": "application/json"}
        for label, kw in (("a foreign Origin", {"origin": "http://evil.example", "ctype": "application/json"}),
                          ("a good Origin and text/plain", {"origin": r_.origin, "ctype": "text/plain"}),
                          ("a good Origin and JSON", good)):
            r = r_.send("POST", path, bogus, track=False, **kw)
            why = spelling_verdict(r, path, r_.base, r_.nextjs)
            check("POST %s with %s is 403, 404 or 405, never sign-in (4.1, 5.17)" % (path, label), why is None, "%s %s" % (r.brief(), why))
    if r_.nextjs:
        # The framework exception only holds if the canonical path, hit directly, still refuses the same request.
        for label, kw, code in (("the foreign Origin", {"origin": "http://evil.example"}, "forbidden_origin"), ("text/plain", {"ctype": "text/plain"}, "forbidden_origin")):
            r = r_.send("POST", "/bff/signin", bogus, track=False, **kw)
            check("POST /bff/signin (the canonical path of a redirected spelling) with %s is still 403 %s" % (label, code), r.status == 403 and r.code == code, r.brief())
    logins_after = counted(login_count)
    if logins_before is not None:
        check("  none of them reached Chabi's Login (4.1)", logins_after == logins_before, "%s -> %s" % (logins_before, logins_after))
    for path in ("/%62ff/me", "/BFF/me"):
        r = r_.send("GET", path, cookies=dict(a0.jar), track=False)
        check("GET %s is not a redirect, and is either not 2xx or 2xx with Cache-Control: no-store (4.5)" % path,
              no_store_problem(r) is None, "%s %s" % (r.brief(), no_store_problem(r)))
    for path in ("/%61pi/me", "/api;x/me"):
        r = r_.send("GET", path, track=False)
        check("GET %s is 404, or 401 missing_token with WWW-Authenticate (6)" % path,
              r.status == 404 or (r.status == 401 and r.code == "missing_token" and r.header("WWW-Authenticate") == 'Bearer error="missing_token"'), r.brief())
    r = r_.send("GET", "/bff/me/", cookies=dict(a0.jar))
    check("GET /bff/me/ is 404 not_found, never a redirect (5.17)", r.status == 404 and r.code == "not_found" and r.header("Location") is None, r.brief())
    r = r_.send("POST", "/bff/signin/", bogus)
    check("POST /bff/signin/ with a good Origin is 404 not_found, never a redirect (5.17)", r.status == 404 and r.code == "not_found" and r.header("Location") is None, r.brief())
    r = r_.send("POST", "/bff/signin", bogus, origin=False, extra=[("Origin", r_.origin), ("Origin", "http://evil.example")])
    check("two Origin headers are 403 forbidden_origin (4.1)", r.status == 403 and r.code == "forbidden_origin", r.brief())
    r = r_.send("POST", "/bff/signin", bogus, origin=False, extra=[("Origin", r_.origin), ("Origin", r_.origin)])
    check("  even two equal ones (4.1)", r.status == 403 and r.code == "forbidden_origin", r.brief())

    # ------------------------------------------------------------ roles and notes
    print("\nRoles and notes")
    for p, role in ((A, "writer"), (B, "writer"), (R, "reader"), (C, "editor")):
        r_.grant(p["email"], role)
    a, b, rd, ed = Browser(r_), Browser(r_), Browser(r_), Browser(r_)
    for br, p in ((a, A), (b, B), (rd, R), (ed, C)):
        r = sign_in(br, p)
        check("sign-in of %s is 200 signed_in" % p["name"], r.status == 200 and r.json == {"status": "signed_in"}, r.brief())
    # A separate session that nothing touches until it is about to expire.
    slow = Browser(r_)
    sign_in(slow, A)
    slow_start = time.time()
    app_token = None
    if not r_.skip_slow:
        app_token = r_.basic_login_token(r_.env["CHABI_CLIENT_ID"], r_.env["CHABI_CLIENT_SECRET"], A["email"], A["password"])
    jm = a.call("GET", "/bff/me").json or {}
    check("a writer has role writer and notes:read, notes:write", jm.get("roles") == ["writer"] and sorted(jm.get("permissions") or []) == ["notes:read", "notes:write"], str(jm.get("roles")))
    expect("GET /bff/notes with notes:read is 200", a.call("GET", "/bff/notes"), 200)

    hostile = "<script>alert(1)</script> & \"quotes\" 'single' \u00e9\u4e2d\U0001F600 {{.x}} ${x} %s"
    r1 = a.call("POST", "/bff/notes", {"text": hostile})
    n1 = r1.json if isinstance(r1.json, dict) else {}
    check("POST /bff/notes is 201", r1.status == 201, r1.brief())
    check("  the text comes back exactly as sent", n1.get("text") == hostile, "")
    check("  id is 16 hex characters", bool(HEX16.match(str(n1.get("id")))), "")
    check("  author is the author's email, created_at is RFC 3339 UTC with Z", n1.get("author") == A["email"] and bool(TIME_Z.match(str(n1.get("created_at")))), "")
    check("  can_delete is true for the author", n1.get("can_delete") is True, "")
    check("  a note has exactly id, text, author, created_at, can_delete", sorted(n1) == ["author", "can_delete", "created_at", "id", "text"], str(sorted(n1)))
    spaced = "  two  spaces and\na newline \n"
    n2 = a.call("POST", "/bff/notes", {"text": spaced}).json or {}
    check("text is not trimmed or normalised", n2.get("text") == spaced, "")
    n_max = a.call("POST", "/bff/notes", {"text": "\U0001F600" * 500})
    check("500 code points of emoji (1000 UTF-16 units) are accepted", n_max.status == 201, n_max.brief())
    listing = (a.call("GET", "/bff/notes").json or {}).get("items") or []
    check("GET /bff/notes lists the notes newest first", [n.get("id") for n in listing[:3]] == [(n_max.json or {}).get("id"), n2.get("id"), n1.get("id")], "")
    check("  and returns the stored text unchanged", any(n.get("text") == hostile for n in listing), "")
    # Spellings of the notes routes, from a writer with a good Origin and JSON: only the path check
    # can refuse them, and a router that decodes or removes dot segments would make a note (4.1).
    spelled = "spelled-" + tag
    for path in NOTE_SPELLINGS:
        r = a.call("POST", path, {"text": spelled}, track=False, origin=r_.origin, ctype="application/json")
        check("a writer's POST %s with a good Origin and JSON is 403, 404 or 405, never 201 (4.1)" % path,
              spelling_problem(r) is None, "%s %s" % (r.brief(), spelling_problem(r)))
    for path in ("/bff/notes/%2e", "/bff/notes/."):
        r = a.call("DELETE", path, track=False, origin=r_.origin, ctype="application/json")
        check("a writer's DELETE %s is 403, 404 or 405 (4.1)" % path, spelling_problem(r) is None, "%s %s" % (r.brief(), spelling_problem(r)))
    listing = (a.call("GET", "/bff/notes").json or {}).get("items") or []
    check("  no spelling made a note", not any(n.get("text") == spelled for n in listing), "")

    invalid = [("an empty text", ""), ("only spaces", "   "), ("only spaces and newlines", " \n \n"), ("501 code points", "x" * 501),
               ("501 emoji", "\U0001F600" * 501), ("a tab", "a\tb"), ("U+0000", "a\u0000b"), ("a carriage return", "a\rb"),
               ("U+007F", "a\u007fb"), ("U+FFFD", "a\ufffdb")]
    for label, text in invalid:
        r = a.call("POST", "/bff/notes", {"text": text})
        check("a note with %s is 400 validation_failed with the exact details.text" % label, r.status == 400 and r.code == "validation_failed" and r.details == {"text": TEXT_ERROR}, r.brief() + " " + str(r.details))
    r = a.call("POST", "/bff/notes", raw=b'{"text":"a\\ud800b"}')
    check("a note with an unpaired surrogate is 400 validation_failed", r.status == 400 and r.code == "validation_failed" and r.details == {"text": TEXT_ERROR}, r.brief())
    r = a.call("POST", "/bff/notes", {"text": 5})
    check("a note whose text is not a string is 400 validation_failed with details.text", r.status == 400 and r.code == "validation_failed" and isinstance(r.details, dict) and "text" in r.details, r.brief())

    nb = b.call("POST", "/bff/notes", {"text": "from b"}).json or {}
    seen_by_b = (b.call("GET", "/bff/notes").json or {}).get("items") or []
    by_id = {n["id"]: n for n in seen_by_b}
    check("a writer sees can_delete true only for their own notes", by_id.get(n1.get("id"), {}).get("can_delete") is False and by_id.get(nb.get("id"), {}).get("can_delete") is True, "")
    expect("a writer cannot delete another writer's note: 403 forbidden", b.call("DELETE", "/bff/notes/" + str(n1.get("id"))), 403, "forbidden")
    seen_by_r = (rd.call("GET", "/bff/notes").json or {}).get("items") or []
    check("a reader can read notes and can_delete is false everywhere", len(seen_by_r) >= 3 and all(n.get("can_delete") is False for n in seen_by_r), "")
    expect("a reader cannot write: 403 forbidden", rd.call("POST", "/bff/notes", {"text": "x"}), 403, "forbidden")
    expect("a reader cannot delete: 403 forbidden", rd.call("DELETE", "/bff/notes/" + str(n1.get("id"))), 403, "forbidden")
    expect("a reader cannot see reports: 403 forbidden", rd.call("GET", "/bff/reports"), 403, "forbidden")
    expect("a writer cannot see reports: 403 forbidden", a.call("GET", "/bff/reports"), 403, "forbidden")
    expect("deleting an unknown note is 404 not_found", a.call("DELETE", "/bff/notes/0000000000000000"), 404, "not_found")
    expect("a writer deletes their own note: 204", b.call("DELETE", "/bff/notes/" + str(nb.get("id"))), 204)
    check("  and it is gone", all(n.get("id") != nb.get("id") for n in (b.call("GET", "/bff/notes").json or {}).get("items") or []), "")
    seen_by_c = (ed.call("GET", "/bff/notes").json or {}).get("items") or []
    check("an editor has can_delete true for everyone's notes", len(seen_by_c) >= 3 and all(n.get("can_delete") is True for n in seen_by_c), "")
    rep = ed.call("GET", "/bff/reports")
    rj = rep.json if isinstance(rep.json, dict) else {}
    check("an editor sees reports: 200", rep.status == 200, rep.brief())
    counts = {}
    for n in seen_by_c:
        counts[n["author"]] = counts.get(n["author"], 0) + 1
    want = sorted(({"email": e, "count": n} for e, n in counts.items()), key=lambda x: (-x["count"], x["email"]))
    check("  notes is the number of notes and authors are sorted by count, then email", rj.get("notes") == len(seen_by_c) and rj.get("authors") == want, str(rj)[:120])
    nc = ed.call("POST", "/bff/notes", {"text": "from the editor"}).json or {}
    expect("an editor deletes another user's note: 204", ed.call("DELETE", "/bff/notes/" + str(n2.get("id"))), 204)
    expect("  and the editor's own: 204", ed.call("DELETE", "/bff/notes/" + str(nc.get("id"))), 204)

    # ------------------------------------------------------------ sessions
    print("\nSessions")
    s1, s2 = Browser(r_), Browser(r_)
    sign_in(s1, A)
    sign_in(s2, A)
    mine = s1.call("GET", "/bff/sessions")
    items = (mine.json or {}).get("items") if isinstance(mine.json, dict) else None
    check("GET /bff/sessions is 200 with items", mine.status == 200 and isinstance(items, list), mine.brief())
    items = items or []
    cur = [s for s in items if s.get("current")]
    sid1 = (s1.call("GET", "/bff/me").json or {}).get("session_id")
    sid2 = (s2.call("GET", "/bff/me").json or {}).get("session_id")
    check("  at least two sessions, exactly one is current and it is this cookie's", len(items) >= 2 and len(cur) == 1 and cur[0].get("id") == sid1, "")
    check("  each has id, ip, user_agent, created_at (RFC 3339 UTC)", all(all(k in s for k in ("id", "ip", "user_agent", "created_at", "current")) and TIME_Z.match(str(s["created_at"])) for s in items), "")
    check("  the sessions are newest first", [s["created_at"] for s in items] == sorted((s["created_at"] for s in items), reverse=True), "")
    if r_.transport in ("rest", "graphql"):
        check("  the user agent is the browser's (REST and GraphQL forward it)", cur and cur[0].get("user_agent") == r_.ua, str(cur[:1] and cur[0].get("user_agent")))
    check("  the session of the other browser is listed", any(s.get("id") == sid2 for s in items), "")
    revokes_before = r_.witness and revoke_count(r_.transport, witness_counts(r_))
    for label, sid in (("65 characters", "a" * 65), ("a trailing newline", "abc%0A"), ("a trailing newline after a real-looking ID", "a" * 20 + "%0A")):
        expect("DELETE /bff/sessions/{id} with %s is 404 not_found (5.9)" % label, s1.call("DELETE", "/bff/sessions/" + sid), 404, "not_found")
    sid2s = str(sid2 or "x")
    for label, path in (("the other session's ID with its first character percent-encoded", "/bff/sessions/%%%02X%s" % (ord(sid2s[0]), sid2s[1:])),
                        ("%2e", "/bff/sessions/%2e"), ("a dot segment", "/bff/sessions/x/.."), ("an escaped prefix", "/%62ff/sessions/" + sid2s)):
        r = s1.call("DELETE", path, track=False, origin=r_.origin, ctype="application/json")
        check("DELETE with %s (good Origin and JSON) is 403, 404 or 405 (4.1)" % label, spelling_problem(r) is None, "%s %s" % (r.brief(), spelling_problem(r)))
    r = s2.copy().call("GET", "/bff/me")
    check("  and the other session still works", r.status == 200, r.brief())
    if r_.witness and revokes_before is not None:
        now = revoke_count(r_.transport, witness_counts(r_))
        check("  and made no call to Chabi (5.9)", now == revokes_before, "%s -> %s" % (revokes_before, now))
    expect("DELETE /bff/sessions/{id} of another session is 204", s1.call("DELETE", "/bff/sessions/" + str(sid2)), 204)
    live2 = s2.copy().call("GET", "/bff/me/live")
    check("  the revoked session on /bff/me/live is 401 invalid_token and its cookie is cleared (5.7, 3.4)",
          live2.status == 401 and live2.code == "invalid_token" and live2.cookie(r_.cookie_name) is not None and is_cleared(live2.cookie(r_.cookie_name)), live2.brief())
    r = s2.call("GET", "/bff/me")
    check("  the revoked session's cookie is then refused (401 invalid_token) and cleared", r.status == 401 and r.code == "invalid_token" and r_.cookie_name not in s2.jar, r.brief())
    check("  and it is no longer listed", all(s.get("id") != sid2 for s in ((s1.call("GET", "/bff/sessions").json or {}).get("items") or [])), "")
    expect("revoking an already-revoked session is 204 (Chabi keeps it; 5.9)", s1.call("DELETE", "/bff/sessions/" + sid2), 204)
    expect("revoking a session ID that never existed is 404 not_found (5.9)", s1.call("DELETE", "/bff/sessions/never-existed-" + tag), 404, "not_found")
    r = s1.call("DELETE", "/bff/sessions/" + str(sid1))
    check("revoking the caller's own session is 204 and clears the cookie", r.status == 204 and r.cookie(r_.cookie_name) is not None and is_cleared(r.cookie(r_.cookie_name)), r.brief())

    if r_.transport in ("rest", "graphql"):
        ua_long = "u" * 600
        ub = Browser(r_)
        sign_in(ub, A, ua=ua_long)
        cur = [x for x in ((ub.call("GET", "/bff/sessions").json or {}).get("items") or []) if x.get("current")]
        check("a 600-byte User-Agent is stored as its first 256 bytes: the backend forwards at most 512, Chabi keeps 256 (4.4)", bool(cur) and cur[0].get("user_agent") == ua_long[:256], str(len(str((cur or [{}])[0].get("user_agent", "")))))
    lk = person("lock")
    sign_up(Browser(r_), lk)
    last = None
    for _ in range(6):
        last = Browser(r_).call("POST", "/bff/signin", {"email": lk["email"], "password": "wrong " + tag})
    ra = last.header("Retry-After")
    check("six wrong passwords lock the account: 423 account_locked, Retry-After digits when sent (8.1)",
          last.status == 423 and last.code == "account_locked" and (ra is None or ra.isdigit()), last.brief() + " Retry-After=%s" % ra)

    # ------------------------------------------------------------ sign-out
    print("\nSign-out")
    so = Browser(r_)
    sign_in(so, A)
    stolen = so.copy()
    expect("a copy of the cookie works before sign-out", stolen.call("GET", "/bff/me"), 200)
    r = so.call("POST", "/bff/signout", {})
    check("POST /bff/signout is 204 and clears both cookies", r.status == 204 and all(r.cookie(n) is not None and is_cleared(r.cookie(n)) for n in (r_.cookie_name, r_.mfa_name)), r.brief())
    r = stolen.call("GET", "/bff/me")
    check("a copy of the cookie is refused after sign-out (401 invalid_token: the session is revoked at Chabi)", r.status == 401 and r.code == "invalid_token", r.brief())
    check("signing out twice is harmless", so.call("POST", "/bff/signout", {}).status == 204, "")

    # ------------------------------------------------------------ two-step sign-in
    print("\nTwo-step sign-in")
    m = Browser(r_)
    sign_in(m, M)
    st = m.call("GET", "/bff/mfa")
    check("GET /bff/mfa is 200 {enabled false, recovery_codes_left 0}", st.status == 200 and st.json == {"enabled": False, "recovery_codes_left": 0}, st.brief())
    expect("turning on with a wrong password is 401 invalid_credentials", m.call("POST", "/bff/mfa/totp", {"password": "wrong " + tag}), 401, "invalid_credentials")
    begin = m.call("POST", "/bff/mfa/totp", {"password": M["password"]})
    bj = begin.json if isinstance(begin.json, dict) else {}
    check("POST /bff/mfa/totp is 200 with secret and otpauth_uri", begin.status == 200 and bool(bj.get("secret")) and str(bj.get("otpauth_uri", "")).startswith("otpauth://totp/"), begin.brief())
    secret = bj.get("secret", "")
    r = m.call("POST", "/bff/mfa/totp/confirm", {"code": "000000" if totp(secret) != "000000" else "000001"})
    check("confirming with a wrong code is 401 invalid_mfa_code", r.status == 401 and r.code == "invalid_mfa_code", r.brief())
    m2 = Browser(r_)
    sign_in(m2, M)
    confirm = m.call("POST", "/bff/mfa/totp/confirm", {"code": totp(secret)})
    codes = (confirm.json or {}).get("recovery_codes") if isinstance(confirm.json, dict) else None
    confirmed_step = int(time.time() // 30)
    check("confirming with the right code is 200 with ten recovery codes", confirm.status == 200 and isinstance(codes, list) and len(codes) == 10 and all(RECOVERY.match(str(c)) for c in codes), confirm.brief())
    codes = codes or [""] * 10
    st = m.call("GET", "/bff/mfa")
    check("GET /bff/mfa is now {enabled true, recovery_codes_left 10}", st.json == {"enabled": True, "recovery_codes_left": 10}, str(st.json))
    expect("the session that turned it on stays signed in", m.call("GET", "/bff/me"), 200)
    r = m2.call("GET", "/bff/me")
    check("confirming ended the user's other sessions: the other browser is 401 invalid_token and cleared (5.12)",
          r.status == 401 and r.code == "invalid_token" and r_.cookie_name not in m2.jar, r.brief())
    expect("turning it on twice is 409 mfa_already_enabled", m.call("POST", "/bff/mfa/totp", {"password": M["password"]}), 409, "mfa_already_enabled")

    t = Browser(r_)
    r = sign_in(t, M)
    mc = r.cookie(r_.mfa_name)
    check("sign-in of a user with two-step sign-in is 200 mfa_required", r.status == 200 and r.json == {"status": "mfa_required"}, r.brief())
    check("  it sets the MFA cookie with Max-Age 300 and the contract's attributes", mc is not None and not cookie_problems(mc, r_.secure, 300), "; ".join(cookie_problems(mc, r_.secure, 300)) if mc else "no cookie")
    check("  and no session cookie", r.cookie(r_.cookie_name) is None and r_.cookie_name not in t.jar, "")
    r = t.call("POST", "/bff/signin/mfa", {"code": "000000" if codes[0] != "000000" else "000001"})
    check("a wrong code is 401 invalid_mfa_code and changes no cookie", r.status == 401 and r.code == "invalid_mfa_code" and not r.cookies(), r.brief())
    expect("  and the user may try again: a recovery code is 200 signed_in", t.call("POST", "/bff/signin/mfa", {"code": codes[0]}), 200)
    check("  the session cookie is set and the MFA cookie is cleared", r_.cookie_name in t.jar and r_.mfa_name not in t.jar, "")
    expect("  and it works", t.call("GET", "/bff/me"), 200)
    t2 = Browser(r_)
    sign_in(t2, M)
    r = t2.call("POST", "/bff/signin/mfa", {"code": codes[0]})
    check("a recovery code works once: the second use is 401 invalid_mfa_code", r.status == 401 and r.code == "invalid_mfa_code", r.brief())
    expect("another recovery code is 200 signed_in", t2.call("POST", "/bff/signin/mfa", {"code": codes[1]}), 200)
    t3 = Browser(r_)
    sign_in(t3, M)
    t3.jar[r_.mfa_name] = flip(t3.jar.get(r_.mfa_name, "AAAA"))
    r = t3.call("POST", "/bff/signin/mfa", {"code": codes[2]})
    cc = r.cookie(r_.mfa_name)
    check("a tampered MFA cookie is 401 invalid_mfa_token and is cleared", r.status == 401 and r.code == "invalid_mfa_token" and cc is not None and is_cleared(cc), r.brief())
    st = m.call("GET", "/bff/mfa")
    check("recovery_codes_left is 8 after two were used", st.json == {"enabled": True, "recovery_codes_left": 8}, str(st.json))
    t4 = Browser(r_)
    sign_in(t4, M)
    r = t4.call("POST", "/bff/signin/mfa", {"code": 123456})
    check("a code of the wrong type is 400 validation_failed with details.code", r.status == 400 and r.code == "validation_failed" and isinstance(r.details, dict) and "code" in r.details, r.brief())

    # sign-in and sign-up clear an MFA cookie the browser carried (3.4, 5.3)
    for label, call in (("sign-in", lambda x: sign_in(x, B)), ("sign-up", lambda x: sign_up(x, person("n")))):
        x = Browser(r_)
        sign_in(x, M)  # M has two-step sign-in: this sets the MFA cookie
        had = r_.mfa_name in x.jar
        r = call(x)
        cc = r.cookie(r_.mfa_name)
        check("%s with an MFA cookie answers signed_in and clears the MFA cookie (3.4)" % label,
              had and r.status in (200, 201) and r.json == {"status": "signed_in"} and cc is not None and is_cleared(cc), r.brief() + ("" if had else " (no MFA cookie to start with)"))

    # ------------------------------------------------------------ Bearer
    print("\nBearer API")
    pk = r_.oauth_tokens(r_.env["CHABI_PKCE_CLIENT_ID"], r_.env["CHABI_PKCE_REDIRECT_URI"], A["email"], A["password"], "openid email")
    token = pk.get("access_token", "")
    me = r_.send("GET", "/api/me", bearer=token)
    mj = me.json if isinstance(me.json, dict) else {}
    check("GET /api/me with a public client's token is 200", me.status == 200, me.brief())
    check("  it has sub, email, roles, permissions, session_id from the claims", all(k in mj for k in ("sub", "email", "roles", "permissions", "session_id")) and mj.get("email") == A["email"] and mj.get("roles") == ["writer"], str(sorted(mj)))
    r = r_.send("GET", "/api/me", headers={"Authorization": "bearer " + token})
    check("the Bearer scheme is case-insensitive", r.status == 200, r.brief())
    for label, hdr in (("no Authorization header", {}), ("a Basic scheme", {"Authorization": "Basic dXNlcjpwYXNz"}), ("an empty token", {"Authorization": "Bearer "}), ("no scheme", {"Authorization": token})):
        r = r_.send("GET", "/api/me", headers=hdr)
        check("%s is 401 missing_token with WWW-Authenticate" % label, r.status == 401 and r.code == "missing_token" and (r.header("WWW-Authenticate") or "").startswith("Bearer") and 'error="missing_token"' in (r.header("WWW-Authenticate") or ""), r.brief())
    r = r_.send("GET", "/api/me", cookies={r_.cookie_name: a.jar.get(r_.cookie_name, "")})
    check("a cookie alone is 401 missing_token (cookies are ignored)", r.status == 401 and r.code == "missing_token", r.brief())
    r = r_.send("GET", "/api/me", bearer=flip(token))
    check("a token with a tampered signature is 401 invalid_token", r.status == 401 and r.code == "invalid_token" and 'error="invalid_token"' in (r.header("WWW-Authenticate") or ""), r.brief())
    expect("garbage is 401 invalid_token", r_.send("GET", "/api/me", bearer="not-a-token"), 401, "invalid_token")
    h_, p_, s_ = token.split(".")
    for label, header in (("alg none", {"alg": "none", "kid": "x"}), ("alg HS256", {"alg": "HS256", "kid": "x"})):
        forged = ".".join([base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("="), p_, s_])
        expect("a token with %s is 401 invalid_token" % label, r_.send("GET", "/api/me", bearer=forged), 401, "invalid_token")
    foreign = r_.basic_login_token(r_.env["CHABI_OTHER_CLIENT_ID"], r_.env["CHABI_OTHER_CLIENT_SECRET"], A["email"], A["password"])
    expect("a token issued to another application (wrong audience) is 401 invalid_token", r_.send("GET", "/api/me", bearer=foreign), 401, "invalid_token")
    idt = r_.oauth_tokens(r_.env["CHABI_CLIENT_ID"], r_.env["CHABI_VERIFY_REDIRECT_URI"], A["email"], A["password"], "openid email", r_.env["CHABI_CLIENT_SECRET"]).get("id_token", "")
    expect("an ID token is not an access token: 401 invalid_token", r_.send("GET", "/api/me", bearer=idt), 401, "invalid_token")
    expect("GET /api/notes with notes:read is 200", r_.send("GET", "/api/notes", bearer=token), 200)
    r = r_.send("POST", "/api/notes", raw=json.dumps({"text": "from the api"}).encode(), bearer=token)
    na = r.json if isinstance(r.json, dict) else {}
    check("POST /api/notes needs no Content-Type and is 201", r.status == 201 and na.get("author") == A["email"], r.brief())
    check("  /api and /bff share one note store", any(n.get("id") == na.get("id") for n in (a.call("GET", "/bff/notes").json or {}).get("items") or []), "")
    expect("GET /api/reports without the editor role is 403 forbidden", r_.send("GET", "/api/reports", bearer=token), 403, "forbidden")
    expect("DELETE /api/notes/{id} of an unknown note is 404", r_.send("DELETE", "/api/notes/0000000000000000", bearer=token), 404, "not_found")
    expect("DELETE /api/notes/{id} of one's own note is 204", r_.send("DELETE", "/api/notes/" + str(na.get("id")), bearer=token), 204)
    rtok = r_.oauth_tokens(r_.env["CHABI_PKCE_CLIENT_ID"], r_.env["CHABI_PKCE_REDIRECT_URI"], R["email"], R["password"], "openid email").get("access_token", "")
    expect("a reader's token cannot write: 403 forbidden", r_.send("POST", "/api/notes", {"text": "x"}, bearer=rtok), 403, "forbidden")
    etok = r_.oauth_tokens(r_.env["CHABI_PKCE_CLIENT_ID"], r_.env["CHABI_PKCE_REDIRECT_URI"], C["email"], C["password"], "openid email").get("access_token", "")
    expect("an editor's token sees reports: 200", r_.send("GET", "/api/reports", bearer=etok), 200)
    r = r_.send("OPTIONS", "/api/me", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
    check("a CORS preflight gets no Access-Control header", not any(k.lower().startswith("access-control-") for k, _ in r.headers), r.brief())

    # ------------------------------------------------------------ slow: refresh and expiry
    if r_.skip_slow:
        print("\nExpiring tokens (skipped)")
    else:
        print("\nExpiring tokens (waiting for a 60-second access token)")
        app_exp = decode_jwt_exp(app_token)
        expect("a fresh access token for the application works on /api", r_.send("GET", "/api/me", bearer=app_token), 200)
        wait = slow_start + 33 - time.time()
        if wait > 0:
            time.sleep(wait)
        before = witness_counts(r_)
        outcomes = [None] * 6

        def one(i):
            outcomes[i] = slow.call("GET", "/bff/me")

        threads = [threading.Thread(target=one, args=(i,)) for i in range(6)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        check("six concurrent requests on an expiring session are all 200", all(o and o.status == 200 for o in outcomes), ",".join(str(o.status if o else "?") for o in outcomes))
        check("  and each carries the refreshed session cookie", all(o and (o.cookie(r_.cookie_name) is not None and not is_cleared(o.cookie(r_.cookie_name))) for o in outcomes), "")
        if r_.witness:
            after = witness_counts(r_)
            if r_.transport == "grpc":
                print("  grpc: single-flight inferred, not counted (six 200s and a session that survives; the witness sees bytes, not calls)")
                check("  gRPC connections were open during the run (sanity)", (after.get("grpc") or {}).get("connections", 0) > 0, "")
            else:
                n = refresh_count(r_.transport, after) - refresh_count(r_.transport, before)
                check("  Chabi saw exactly one refresh (%s): single-flight" % ("path /api/v1/auth/refresh" if r_.transport == "rest" else "operation Refresh"), n == 1, "saw %d" % n)
        expect("  and the session still works afterwards (the refresh token was not reused)", slow.call("GET", "/bff/me"), 200)
        r = Browser(r_)
        r.jar = {r_.cookie_name: [o for o in outcomes if o][0].cookie(r_.cookie_name)["value"]}
        check("  a request that still carries the new cookie of one response also works", r.call("GET", "/bff/me").status == 200, "")
        wait = app_exp + 6 - time.time()
        if wait > 0:
            time.sleep(wait)
        expect("an expired access token is 401 token_expired on /api", r_.send("GET", "/api/me", bearer=app_token), 401, "token_expired")
        # The two-step sign-in with an authenticator code: wait for a new 30-second step
        # (the confirmation used the earlier one).
        while int(time.time() // 30) <= confirmed_step:
            time.sleep(1)
        tt = Browser(r_)
        sign_in(tt, M)
        expect("sign-in with an authenticator code is 200 signed_in", tt.call("POST", "/bff/signin/mfa", {"code": totp(secret)}), 200)

    # ------------------------------------------------------------ whole run
    print("\nEvery response")
    labels = {"csp": "carried the Content-Security-Policy of CONTRACT.md 4.5", "nosniff": "carried X-Content-Type-Options: nosniff",
              "referrer": "carried Referrer-Policy: no-referrer", "hsts": "carried Strict-Transport-Security (https)",
              "no-store": "/bff and /api responses carried Cache-Control: no-store", "cors": "carried no Access-Control-* header",
              "cookie-name": "set only the session and MFA cookies", "secret-in-body": "held no JWT and no client secret in its body"}
    for k, text in labels.items():
        check("every response " + text if k != "no-store" else "every " + text, k not in r_.problems, "first: " + r_.problems.get(k, ""))

    print("\nTransport (witness)")
    if r_.witness:
        for name, good, detail in transport_findings(r_.transport, witness_counts(r_)):
            check(name, good, detail)
    else:
        print("  transport UNPROVEN: run without a witness (--no-witness)")
        check("the transport was proven by the witness", False, "transport UNPROVEN")


def witness_counts(run):
    if not run.witness:
        return {}
    try:
        with urllib.request.urlopen(run.witness + "/_witness", timeout=10) as res:
            return json.load(res)
    except (OSError, ValueError):
        run.check("the witness answers GET /_witness", False, "")
        return {}


if __name__ == "__main__":
    sys.exit(main())
