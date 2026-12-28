#!/usr/bin/env python3
"""Not ready: single sign-on is still being built and has not been independently
reviewed. Do not use this as the base of a production system.

Single sign-on through Chabi's API, with no browser. This one program plays
three servers: the sign-in app, which alone holds the sso_token, and App A and
App B, which hold only their own tokens. It makes the calls in the order those
servers would, and checks every answer.

    python3 examples/sso/api/walkthrough.py
    python3 examples/sso/api/walkthrough.py --transport graphql

Needs Python 3.8+ and nothing else. Reads examples/sso/.env (written by
examples/sso/configure.sh); the environment overrides it. Prints one line for
each step, never a token, a code, a secret or a password, and exits 1 if a step
failed. It does not check the signatures of ID tokens (see the README).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NEEDED = ("CHABI_URL", "SIGNIN_CLIENT_ID", "SIGNIN_CLIENT_SECRET", "APP_A_CLIENT_ID", "APP_A_CLIENT_SECRET",
          "APP_B_CLIENT_ID", "APP_B_CLIENT_SECRET")


def settings():
    env = {}
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k] = v
    env.update({k: os.environ[k] for k in NEEDED + ("CHABI_ISSUER",) if os.environ.get(k)})
    missing = [k for k in NEEDED if not env.get(k)]
    if missing:
        sys.exit(", ".join(missing) + " missing: run examples/setup.sh and examples/sso/configure.sh first")
    return env


class App:
    """An application's own settings. The secret stays on its server."""

    def __init__(self, client_id, client_secret, redirect_uri=""):
        self.client_id, self.redirect_uri = client_id, redirect_uri
        self.basic = "Basic " + base64.b64encode((client_id + ":" + client_secret).encode()).decode()


class Request:
    """An application's authorization request. The application keeps the PKCE
    verifier; only the challenge leaves it."""

    def __init__(self, app, prompt=""):
        self.app, self.prompt = app, prompt
        self.state, self.nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        self.verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(self.verifier.encode()).digest()
        self.challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")


class Answer:
    """What Chabi answered: data if it worked, otherwise the error's code and
    details. status is 0 when there was no answer."""

    def __init__(self, status, ok, data=None, code="", details=None):
        self.status, self.ok = status, ok
        self.data = data if isinstance(data, dict) else {}
        # Only something that looks like an error code is ever printed.
        self.code = code if isinstance(code, str) and re.match(r"[a-z0-9_]{1,64}\Z", code) else ""
        self.details = details if isinstance(details, dict) else {}

    def __str__(self):
        return " ".join(["got", str(self.status) if self.status else "no answer", self.code]).strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Chabi's API never redirects. Following one could take credentials to
    another server."""

    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def send(method, url, authorization, body=None, form=None):
    """Sends one request, as a server does: with no Origin header. Returns the
    status and the decoded JSON object ({} if there is none)."""
    headers = {"Accept": "application/json", "Authorization": authorization}
    data = None
    if form is not None:
        data, headers["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    elif body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    try:
        with opener.open(urllib.request.Request(url, data=data, method=method, headers=headers), timeout=20) as res:
            status, raw = res.status, res.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except OSError:
        return 0, {}
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {}
    return status, parsed if isinstance(parsed, dict) else {}


class Rest:
    """The calls of the walk-through over REST."""

    def __init__(self, url):
        self.url = url

    def call(self, method, path, authorization, want, body=None):
        status, res = send(method, self.url + path, authorization, body)
        err = res.get("error") if isinstance(res.get("error"), dict) else {}
        return Answer(status, status == want, res.get("data"), err.get("code"), err.get("details"))

    def register(self, app, email, password):
        return self.call("POST", "/api/v1/auth/register", app.basic, 201, {"email": email, "password": password})

    def me(self, access_token):
        return self.call("GET", "/api/v1/users/me", "Bearer " + access_token, 200)

    def sso_authorize(self, sign_in, req, **more):
        body = {"client_id": req.app.client_id, "redirect_uri": req.app.redirect_uri, "response_type": "code",
                "scope": "openid", "state": req.state, "nonce": req.nonce,
                "code_challenge": req.challenge, "code_challenge_method": "S256"}
        if req.prompt:
            body["prompt"] = req.prompt
        body.update(more)  # email and password, or sso_token
        return self.call("POST", "/api/v1/sso/authorize", sign_in.basic, 200, body)

    def sso_logout(self, sign_in, sso_token):
        return self.call("POST", "/api/v1/sso/logout", sign_in.basic, 204, {"sso_token": sso_token})

    def exchange(self, app, req, code):
        # The token endpoint speaks the form and the JSON of OAuth 2.0, not
        # Chabi's envelope.
        status, res = send("POST", self.url + "/api/v1/oauth/token", app.basic, form={
            "grant_type": "authorization_code", "code": code, "redirect_uri": app.redirect_uri,
            "code_verifier": req.verifier})
        return Answer(status, status == 200, res, res.get("error"))

    def refresh(self, app, refresh_token):
        return self.call("POST", "/api/v1/auth/refresh", app.basic, 200, {"refresh_token": refresh_token})

    def sign_out(self, app, refresh_token):
        return self.call("POST", "/api/v1/auth/logout", app.basic, 204, {"refresh_token": refresh_token})


class GraphQL(Rest):
    """The single sign-on calls and the token calls through POST /graphql.
    Registering and /users/me stay on REST."""

    def query(self, authorization, query, variables):
        status, res = send("POST", self.url + "/graphql", authorization, {"query": query, "variables": variables})
        errors = res.get("errors")
        if errors:
            ext = errors[0].get("extensions") or {}
            return Answer(status, False, None, ext.get("code"), ext.get("details"))
        # Every query here has one field, called "result".
        result = (res.get("data") or {}).get("result")
        return Answer(status, status == 200 and bool(result), result)

    def sso_authorize(self, sign_in, req, **more):
        given = {"clientId": req.app.client_id, "redirectUri": req.app.redirect_uri, "responseType": "code",
                 "scope": "openid", "state": req.state, "nonce": req.nonce,
                 "codeChallenge": req.challenge, "codeChallengeMethod": "S256"}
        if req.prompt:
            given["prompt"] = req.prompt
        if "sso_token" in more:
            more["ssoToken"] = more.pop("sso_token")
        given.update(more)
        return self.query(sign_in.basic, "mutation($in: SSOAuthorizeInput!) "
                          "{ result: ssoAuthorize(input: $in) { code sso_token: ssoToken } }", {"in": given})

    def sso_logout(self, sign_in, sso_token):
        return self.query(sign_in.basic, "mutation($t: String!) { result: ssoLogout(ssoToken: $t) }", {"t": sso_token})

    def exchange(self, app, req, code):
        return self.query(app.basic, "mutation($in: TokenInput!) { result: token(input: $in) "
                          "{ access_token: accessToken refresh_token: refreshToken id_token: idToken } }",
                          {"in": {"grantType": "AUTHORIZATION_CODE", "code": code, "redirectUri": app.redirect_uri,
                                  "codeVerifier": req.verifier}})

    def refresh(self, app, refresh_token):
        return self.query(app.basic, "mutation($r: String!) { result: refresh(refreshToken: $r) "
                          "{ access_token: accessToken refresh_token: refreshToken } }", {"r": refresh_token})

    def sign_out(self, app, refresh_token):
        return self.query(app.basic, "mutation($r: String!) { result: logout(refreshToken: $r) }", {"r": refresh_token})


class Stop(Exception):
    """A step failed that the later ones need."""


passed = failed = 0


def check(step, ok, why=""):
    """Prints the step's line. why says what was wrong, without any value."""
    global passed, failed
    if ok:
        passed += 1
        print("ok    " + step)
    else:
        failed += 1
        print("FAIL  " + step + (" (" + why + ")" if why else ""))
    return ok


def works(step, answer, *fields):
    """The call must work and return these fields. Later steps need them."""
    lacking = [f for f in fields if not answer.data.get(f)]
    if not check(step, answer.ok and not lacking, "no " + ", ".join(lacking) if answer.ok else str(answer)):
        raise Stop()
    return answer.data


def refused(step, answer, code):
    """The call must fail with this error code."""
    return check(step, not answer.ok and answer.code == code, "it worked" if answer.ok else str(answer))


def claims(id_token):
    """The claims of an ID token, or {}. This does not check the signature."""
    try:
        payload = id_token.split(".")[1]
        parsed = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def leads_back(redirect_to, req, code, issuer):
    """redirect_to is the request's redirect URI with exactly the error, the
    request's state and Chabi's issuer."""
    if not isinstance(redirect_to, str):
        return False
    base, _, query = redirect_to.partition("?")
    # An empty extra member counts too, so it is not dropped.
    return base == req.app.redirect_uri and urllib.parse.parse_qs(query, keep_blank_values=True) == {
        "error": [code], "state": [req.state], "iss": [issuer]}


def walk(chabi, issuer, sign_in, app_a, app_b):
    email, password = "sso-" + secrets.token_hex(6) + "@example.com", secrets.token_urlsafe(18)
    works("App A registers a user", chabi.register(app_a, email, password))

    # App A sends the user to the sign-in app, which asks for the password. The
    # sign-in app keeps the sso_token and gives App A only the code.
    req_a = Request(app_a)
    got = works("the sign-in app signs the user in for App A",
                chabi.sso_authorize(sign_in, req_a, email=email, password=password), "code", "sso_token")
    sso_token = got["sso_token"]
    a = works("App A exchanges its code, with PKCE", chabi.exchange(app_a, req_a, got["code"]),
              "access_token", "refresh_token", "id_token")

    # auth_time is in whole seconds. App B must open in a later second than the
    # sign-in, or a wrong auth_time (when App B was opened) would look the same.
    time.sleep(1.1)

    # The user opens App B. The sign-in app has the sso_token, so it asks for
    # nothing.
    req_b = Request(app_b, prompt="none")
    got = works("App B opens with prompt=none and the sso_token, without a password",
                chabi.sso_authorize(sign_in, req_b, sso_token=sso_token), "code")
    check("using the sso_token returns no new one", not got.get("sso_token"))
    b = works("App B exchanges its code, with PKCE", chabi.exchange(app_b, req_b, got["code"]),
              "access_token", "refresh_token", "id_token")

    id_a, id_b = claims(a["id_token"]), claims(b["id_token"])
    check("both ID tokens come from Chabi's issuer", id_a.get("iss") == issuer and id_b.get("iss") == issuer)
    check("both ID tokens name the same user", bool(id_a.get("sub")) and id_a["sub"] == id_b.get("sub"))
    check("both ID tokens have the same auth_time", bool(id_a.get("auth_time")) and id_a["auth_time"] == id_b.get("auth_time"))
    check("each ID token has its own app's aud",
          id_a.get("aud") == app_a.client_id and id_b.get("aud") == app_b.client_id and id_a["aud"] != id_b["aud"])
    check("each ID token has its own request's nonce",
          id_a.get("nonce") == req_a.nonce and id_b.get("nonce") == req_b.nonce)

    # A browser without a shared sign-in: Chabi says where App B expects to
    # hear about it. The sign-in app sends the browser there; Chabi does not.
    req = Request(app_b, prompt="none")
    answer = chabi.sso_authorize(sign_in, req)
    refused("prompt=none without an sso_token is login_required", answer, "login_required")
    check("its redirect_to leads back to App B, with error, state and iss",
          leads_back(answer.details.get("redirect_to"), req, "login_required", issuer))

    # What an app holds is not an sso_token.
    refused("App A's refresh token does not work as an sso_token",
            chabi.sso_authorize(sign_in, Request(app_b), sso_token=a["refresh_token"]), "login_required")
    refused("App A's access token does not work as an sso_token",
            chabi.sso_authorize(sign_in, Request(app_b), sso_token=a["access_token"]), "login_required")

    # App A's "Sign out" ends its own session only.
    works("App A signs out", chabi.sign_out(app_a, a["refresh_token"]))
    refused("App A's refresh token no longer works", chabi.refresh(app_a, a["refresh_token"]), "invalid_refresh_token")
    b = works("App B still refreshes its tokens", chabi.refresh(app_b, b["refresh_token"]), "access_token", "refresh_token")
    works("App B's access token still works at Chabi", chabi.me(b["access_token"]))

    # "Sign out everywhere", which only the sign-in app can do.
    works("the sign-in app ends the shared sign-in", chabi.sso_logout(sign_in, sso_token))
    refused("App B can no longer refresh", chabi.refresh(app_b, b["refresh_token"]), "invalid_refresh_token")
    answer = chabi.me(b["access_token"])
    check("Chabi refuses App B's access token with 401", answer.status == 401, str(answer))
    refused("the sso_token opens nothing any more",
            chabi.sso_authorize(sign_in, Request(app_b), sso_token=sso_token), "login_required")
    works("a second shared logout is accepted too", chabi.sso_logout(sign_in, sso_token))


def main():
    parser = argparse.ArgumentParser(description="Not ready: single sign-on is still being built and has not been "
                                     "independently reviewed. Walks through it with API calls only.")
    parser.add_argument("--transport", choices=("rest", "graphql"), default="rest")
    transport = parser.parse_args().transport
    env = settings()
    url = env["CHABI_URL"].rstrip("/")
    # The redirect URIs that configure.sh registers. Nothing is sent to them.
    sign_in = App(env["SIGNIN_CLIENT_ID"], env["SIGNIN_CLIENT_SECRET"])
    app_a = App(env["APP_A_CLIENT_ID"], env["APP_A_CLIENT_SECRET"], "https://localhost:4001/callback")
    app_b = App(env["APP_B_CLIENT_ID"], env["APP_B_CLIENT_SECRET"], "https://localhost:4002/callback")
    print("Single sign-on (not ready) over " + {"rest": "REST", "graphql": "GraphQL"}[transport])
    try:
        walk({"rest": Rest, "graphql": GraphQL}[transport](url), env.get("CHABI_ISSUER") or url, sign_in, app_a, app_b)
    except Stop:
        print("Stopped: the later steps need the one that failed.")
    except Exception as e:  # its message or traceback could hold a value
        check("unexpected " + type(e).__name__, False)
    print("{} ok, {} failed".format(passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
