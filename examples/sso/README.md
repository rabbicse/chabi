# Single sign-on example

> **Not ready: single sign-on has not been independently reviewed.**
> This example shows how the pieces fit. Do not use it as the base of a production system.

Three small Go programs show Chabi's single sign-on (SSO) on one machine:

- the **sign-in app** (`https://localhost:4000`) owns the sign-in pages and keeps each
  browser's `sso_token` encrypted in its server memory, behind a random browser ID in its own cookie;
- **App A** (`https://localhost:4001`) and **App B** (`https://localhost:4002`) are two
  web apps (one program, run twice). Each sends the browser to the sign-in app, exchanges
  the code with Chabi from its server, and keeps every token on the server. The browser
  only gets a random session ID.

Sign in at App A, then open App B: it gets a code from the shared sign-in without asking
for a password again. Signing out of one app ends only that app's session. "Sign out
everywhere" on the sign-in app (`https://localhost:4000`) ends the shared sign-in and every
app session opened from it.

This uses OAuth 2.0 with PKCE and OpenID Connect ID tokens as Chabi implements them. It
makes no claim of OpenID certification or conformance.

## Run it

You need Go, curl and openssl, and a running Chabi started with its **root** admin key
(setting a tenant's sign-in app is root only).

```sh
CHABI_ADMIN_KEY=... examples/setup.sh     # tenant and settings: examples/.env
examples/sso/configure.sh                 # three applications and examples/sso/.env
examples/sso/run.sh                       # builds and starts all three
```

`configure.sh` can be run again: it finds the applications by name and rotates their
secrets. `examples/sso/.env` holds secrets (mode 600, ignored by git); `.env.example`
shows its shape with placeholders.

Open `https://localhost:4001` and `https://localhost:4002`.

### The certificate warning

The apps need https because Chabi allows single sign-on only for applications whose
redirect URIs are all https (http is refused, even for `localhost`). Their `__Host-` cookies
need https too. Without a certificate the programs make a **self-signed** one at start, so
the browser warns once per address: accept it for ports 4000, 4001 and 4002. To use your own
(for example from `mkcert`), set `TLS_CERT` and `TLS_KEY` to the PEM files in the
environment before `run.sh`; both are used by all three programs. (Do not put them in
`examples/sso/.env`: `configure.sh` rewrites that file.)

### Things to know

- On `localhost` all three apps are **one site** (cookies ignore the port), so `SameSite`
  behaves differently here than with separate domains. The cookies have distinct names
  (`__Host-signin`, `__Host-app-a`, `__Host-app-b`) so they do not collide.
- Because cookies ignore the port, every program here receives every cookie, including the
  sign-in app's session ID, and can set any of them. In production the sign-in app must be
  on its own host name.
- The sign-in app keeps its browser sessions in memory, and its cookie is a session
  cookie. Restarting it, or closing the browser, forgets the shared sign-in: "Sign out
  everywhere" is then gone while the apps stay signed in until their own sessions end. A
  browser left unused for 8 hours is dropped too; the sign-in app then ends its shared
  sign-in at Chabi itself (best effort). A real sign-in app must keep tokens at least as long
  as the app sessions they opened.
- The sign-in app cannot set up MFA. If the tenant requires it (`mfa_required`) and the user has
  none, Chabi answers `mfa_enrollment_required`, and the sign-in app shows its "Sign-in did not
  finish" page. The user has to set MFA up in another application first.
- Mobile apps are not part of this example yet.

## Without a browser

[`api/walkthrough.py`](api) goes through the same single sign-on with API calls only, in one
Python file that plays the sign-in app's server and both apps' servers. It is not ready for
production either. It needs Chabi, `setup.sh` and `configure.sh`, but not `run.sh`:

```sh
python3 examples/sso/api/walkthrough.py                       # REST
python3 examples/sso/api/walkthrough.py --transport graphql   # the same through GraphQL
```

## What the sign-in app must do

Each rule below is done by the sign-in app, in `signin/` (with `internal/web/` for the
parts both programs share):

| Rule | Where |
|---|---|
| Call `POST /api/v1/sso/authorize` and `/sso/logout` only from its server, as the tenant's sign-in app (client ID and secret in HTTP Basic), without an `Origin` header | `signin/chabi.go` (`Chabi.call`) |
| Keep each browser's `sso_token` only on its server, sealed with AES-256-GCM (key from `SIGNIN_TOKEN_KEY`); never put it in a URL, log, page or cookie, or give it to the apps | `signin/session.go` (`Sealer`), `signin/server.go` (`signedIn`, the request log) |
| Keep the token after it expires, so "Sign out everywhere" can still end the shared sign-in; when a signed-in browser is dropped after 8 idle hours, end its shared sign-in at Chabi (best effort) | `signin/server.go` (`signedIn`, `endIdle`), `signin/session.go` (`OnIdleDrop`) |
| Give the browser only a random session ID, in a `__Host-` cookie with `Secure`, `HttpOnly`, `SameSite=Lax` and `Path=/` | `internal/web/web.go` (`SetCookie`), `signin/session.go` |
| Change the session ID at every sign-in, after the password and after the MFA step | `signin/session.go` (`Rotate`), `signin/server.go` (`signedIn`) |
| Check a CSRF token, compared in constant time, on every form (`/login`, `/mfa`, `/logout`) | `internal/web/web.go` (`CSRFOK`), `signin/server.go` (`postForm`) |
| Refuse to be framed and load no scripts: `X-Frame-Options: DENY`, a `Content-Security-Policy` with `default-src 'none'` and `frame-ancestors 'none'`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on every response; serve only https | `internal/web/web.go` (`Secure`), `internal/devtls/` |
| Keep each authorization request separately (random request ID, bound to the browser session, single use, 10 minutes), so two tabs cannot mix them; accept only the parameters Chabi takes, each once, and forward them unchanged | `signin/session.go` (`AddRequest`, `TakeRequest`), `signin/server.go` (`checkRequest`, `authorize`) |
| Send the old `sso_token` with the new credentials, so Chabi ends the old shared sign-in when another account signs in | `signin/server.go` (`login`, `mfa`) |
| Show the login and MFA forms for `login_required`, `account_selection_required` and `mfa_required`, but never with `prompt=none`: then ask Chabi even when the browser has no shared sign-in, and send the browser back to the app with the error, to the `redirect_to` in Chabi's error details. Show an error page if there is no such address or it breaks the next rule. Any other refusal (`consent_required`, say) gets a "Sign-in did not finish" page with the code | `signin/server.go` (`authorize`, `signedIn`, `chabiFailed`), `signin/pages.go` |
| Redirect only to the `redirect_to` Chabi returned, with a code or with a `prompt=none` error, and only when it is the request's `redirect_uri` followed by `?`, with no fragment, space or line break; for anything else, show a page | `signin/server.go` (`leadsBack`, `redirect`, `authorize`, `fail`) |
| Show which account is signed in, offer "Use another account" on the login form, and "Sign out everywhere" on its account page (`/`), which ends the shared sign-in at Chabi and keeps the token if that fails | `signin/pages.go`, `signin/server.go` (`account`, `logout`) |

Each web app (`webapp/`) does its part of the contract: PKCE and `state` on every
sign-in (`webapp/oauth.go`), checking the ID token's issuer, audience and nonce and the
`iss` in the redirect (`webapp/oauth.go`, `webapp/server.go`), and server-side sessions
(`webapp/session.go`).

## Tests

```sh
cd examples/sso && go vet ./... && go test ./...
```

The browser tests in `examples/sso/e2e` drive all three programs with Playwright. They need
Chabi running with `CHABI_MFA_KEY` set (one test uses two-step sign-in), `examples/setup.sh` and `examples/sso/configure.sh` done, and
`examples/sso/run.sh` serving ports 4000 to 4002:

```sh
cd examples/sso/e2e && npm ci && npx playwright test
```

There are seven browser tests; all must pass, with none skipped.
