# Single sign-on example

> **Not ready: single sign-on is still being built and has not been independently reviewed.**
> This example shows how the pieces fit. Do not use it as the base of a production system.

Three small Go programs show Chabi's single sign-on (SSO) on one machine:

- the **sign-in app** (`https://localhost:4000`) owns the sign-in pages and keeps each
  browser's `sso_token` encrypted in its server memory, behind a random browser ID in its own cookie;
- **App A** (`https://localhost:4001`) and **App B** (`https://localhost:4002`) are two
  web apps (one program, run twice). Each sends the browser to the sign-in app, exchanges
  the code with Chabi from its server, and keeps every token on the server. The browser
  only gets a random session ID.

Sign in at App A, then open App B: it gets a code from the shared sign-in without asking
for a password again. Signing out at either app ends the shared sign-in.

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

The apps need https (their cookies are `__Host-` cookies, which browsers only accept over
https). Without a certificate the programs make a **self-signed** one at start, so the
browser warns once per address: accept it for ports 4000, 4001 and 4002. To use your own
(for example from `mkcert`), set `TLS_CERT` and `TLS_KEY` to the PEM files, in
`examples/sso/.env` or the environment before `run.sh`; both are used by all three programs.

### Things to know

- On `localhost` all three apps are **one site** (cookies ignore the port), so `SameSite`
  behaves differently here than with separate domains. The cookies have distinct names
  (`__Host-signin`, `__Host-app-a`, `__Host-app-b`) so they do not collide.
- Mobile apps are not part of this example yet.

## What the sign-in app must do

Each rule below is done by the sign-in app, in `signin/`:

| Rule | Where |
|---|---|
| Authenticate to Chabi as the tenant's sign-in app (client credentials) when calling `POST /api/v1/sso/authorize` and `/sso/logout` | `signin/chabi.go` |
| Keep each browser's `sso_token` only on the server, encrypted with AES-256-GCM; the browser holds just a random ID in a `__Host-` cookie (`Secure`, `HttpOnly`); never show the token to a page or to the apps | `signin/session.go`, `internal/web/web.go` |
| Show its own pages for the login, MFA, account choice and consent answers (`login_required`, `mfa_required`, `account_selection_required`, `consent_required`) | `signin/server.go`, `signin/pages.go` |
| Send the browser back to the app's `redirect_uri` with the code, `state` and `iss` | `signin/server.go` |
| Reject stale browsers and expired shared sign-ins, and cap how many are kept | `signin/session.go` |
| End the shared sign-in at Chabi on sign-out (`/sso/logout`) | `signin/server.go`, `signin/chabi.go` |

Each web app (`webapp/`) does its part of the contract: PKCE and `state` on every
sign-in (`webapp/oauth.go`), checking the ID token's issuer, audience and nonce and the
`iss` in the redirect (`webapp/oauth.go`, `webapp/server.go`), and server-side sessions
(`webapp/session.go`).

## Tests

```sh
cd examples/sso && go vet ./... && go test ./...
```
