# Full-stack examples

A notes application built seven ways, all signed in with Chabi, none letting a token reach
the browser's JavaScript. Stacks 2 to 7 follow [`CONTRACT.md`](CONTRACT.md); `nextjs-go`
(stack 1, this folder's `api/` and `web/`) has not moved to it yet, and its Next.js server is
the BFF and holds the client secret. The design and the choices are explained in [docs/examples/fullstack.md](../../docs/examples/fullstack.md).

| Stack | Front end | Backend | Port | Chabi transports |
|---|---|---|---|---|
| `nextjs-go` (this folder's `api/` and `web/`, below) | Next.js | Go | 3000 | REST |
| [`nextjs-java`](nextjs-java) | Next.js | Java 21, Spring Boot | 3001 | REST, GraphQL, gRPC |
| [`nextjs-dotnet`](nextjs-dotnet) | Next.js | .NET 10 | 3002 | REST, GraphQL, gRPC |
| [`nextjs-python`](nextjs-python) | Next.js | Python, FastAPI | 3003 | REST, GraphQL, gRPC |
| [`vite-go`](vite-go) | React + Vite | Go | 3004 | REST, GraphQL, gRPC |
| [`angular-go`](angular-go) | Angular | Go | 3005 | REST, GraphQL, gRPC |
| [`go-htmx`](go-htmx) | Go templates + htmx | Go | 3006 | REST, GraphQL, gRPC |

The first stack's walkthrough follows.

---

# Full-stack example: Next.js + Go + Chabi

A notes application with a React front end (Next.js), a Go API, and Chabi for
sign-up, sign-in and authorization. It is the reference for building a web app on
Chabi the secure way: **tokens never reach the browser's JavaScript.**

```
 Browser ──── cookie ────▶ Next.js server (BFF) ──── client secret ────▶ Chabi
 (HTML, forms;                │  holds the tokens in a                  (accounts, sessions,
  no tokens)                  │  sealed httpOnly cookie                  tokens, roles)
                              │                                             ▲
                              └── access token ──▶ Go notes API ── JWKS ────┘
                                                   (verifies every token,
                                                    checks permissions/roles)
```

| Part | Directory | Port | Holds |
|---|---|---|---|
| Chabi | repository root | 8080 | Users, password hashes, sessions, signing keys |
| Go notes API | [`api/`](api) | 9020 | No secrets; verifies tokens with Chabi's public keys |
| Next.js web app | [`web/`](web) | 3000 | The client secret, and each user's tokens inside their sealed cookie |

## What it looks like

Screenshots of the example running with made-up demo accounts.

<table>
  <tr>
    <td colspan="2"><img src="../../docs/images/fullstack/home.png" alt="Home page: the headline Sign-in that stays on the server, and a diagram of where each secret lives: the browser holds a cookie, the Next.js server holds the client secret, and it talks to Chabi and the Go notes API."><br><sub><b>Home.</b> Where each secret lives: the browser only ever talks to the Next.js server.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="../../docs/images/fullstack/signin.png" alt="Sign-in page: an email and password form, next to a dark panel that explains the three steps behind the form."><br><sub><b>Sign in.</b> A plain form that posts to the Next.js server.</sub></td>
    <td width="50%"><img src="../../docs/images/fullstack/signup.png" alt="Sign-up page with name, email and password fields, and a panel explaining what happens after sign-up."><br><sub><b>Create an account.</b> Chabi refuses common and breached passwords.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="../../docs/images/fullstack/dashboard-no-role.png" alt="Dashboard for a new account: a No role yet notice explains that the notes API answered 403, with the grant-role.sh command to run."><br><sub><b>No role yet.</b> The notes API refuses a new account until it is given a role.</sub></td>
    <td width="50%"><img src="../../docs/images/fullstack/dashboard-writer.png" alt="Dashboard for a writer: a form to add a note, notes with their authors and times, and a panel listing the account's roles and permissions."><br><sub><b>Notes as a writer.</b> Add notes and delete your own.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="../../docs/images/fullstack/reports-editor.png" alt="Reports page for an editor: the number of notes and authors, and a table of notes per author."><br><sub><b>Reports.</b> Only the <code>editor</code> role may call the API behind it.</sub></td>
    <td width="50%"><img src="../../docs/images/fullstack/sessions.png" alt="Sessions page listing four sign-ins by device, IP address and time, with the current one marked this browser and a sign-out button on each."><br><sub><b>Sessions.</b> Every sign-in, and a way to end each one.</sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="../../docs/images/fullstack/signin-phone.png" alt="Sign-in page at phone width." width="260"><br><sub><b>Phone width.</b> Sign-in.</sub></td>
    <td width="50%" align="center"><img src="../../docs/images/fullstack/dashboard-phone.png" alt="Notes dashboard at phone width, with the navigation under the top bar." width="260"><br><sub><b>Phone width.</b> Notes.</sub></td>
  </tr>
</table>

The pages use plain CSS ([`web/app/globals.css`](web/app/globals.css)) and the system
font, with light and dark colours that follow the operating system's setting. Nothing
is loaded from another site.

## Run it

You need Go 1.27+, Node.js 20.9+, Python 3 (for the checks), `curl` and `openssl`.
From the repository root:

```sh
# 1. Chabi (in-memory database, fine for trying things out)
export CHABI_ADMIN_KEY=$(openssl rand -hex 24)
# CHABI_MFA_KEY (32+ characters) is only needed for the Security page (two-step sign-in)
make -C src build && CHABI_MFA_KEY=$(openssl rand -hex 24) CHABI_DB_DRIVER=memory ./src/bin/chabi serve &

# 2. A tenant, an application, permissions and roles, then the example's settings
./examples/setup.sh
./examples/fullstack/configure.sh

# 3. The Go API
(cd examples/fullstack/api && go run .) &

# 4. The web app (it imports the OPAQUE client, so build that first)
(cd sdk/typescript/opaque && npm ci && npm run build)
cd examples/fullstack/web && npm install && npm run dev
```

The web app copies the OPAQUE client into `node_modules` when `npm install` runs
(`install-links`). After rebuilding the client, run `npm install` in `web/` again.

Open <http://localhost:3000>, create an account, and you land on a dashboard with a
"No role yet" notice: the notes API refused you, because a new account has no roles.
Grant one:

```sh
./examples/fullstack/grant-role.sh you@example.com writer   # or reader, or editor
```

Reload the dashboard. Access tokens live 60 seconds in this example and are refreshed
when under 30 seconds remain, so within half a minute the refreshed token carries the
role and the notes appear. `editor` also unlocks Reports and
deleting anyone's note.

| Role | Permissions | Can |
|---|---|---|
| `reader` | `notes:read` | Read notes |
| `writer` | `notes:read`, `notes:write` | Also add notes and delete their own |
| `editor` | `notes:read`, `notes:write` | Also delete any note and see reports |

### Sign in with Google or GitHub (new, not independently reviewed)

The sign-in page shows "Continue with ..." buttons for the providers in `SOCIAL_PROVIDERS`
(`google`, `github`; empty hides them). To try it, start Chabi with `CHABI_SOCIAL_KEY` set
(base64 of at least 32 random bytes, for example `openssl rand -base64 32`) and run
`configure.sh` with the same variable in its environment. It then registers
`http://localhost:3000/auth/callback` with the application, configures Google for the tenant
and sets `SOCIAL_PROVIDERS=google`.

The credentials it uses are **placeholders** (`placeholder-google-client-id.apps.googleusercontent.com`):
the button takes you to Google, which rejects them. For a working sign-in, create an OAuth client
in the Google Cloud Console (type "Web application", with `http://localhost:3000/auth/callback`
as an authorized redirect URI) and put its ID and secret into the tenant with
`PUT /api/v1/tenants/{tenant_id}/identity-providers/google` (see the
[API reference](../../src/api/openapi.yaml)); GitHub works the same way from a GitHub OAuth app.
New users sign up with a provider only if the provider is configured with `allow_sign_up`.

How it flows: the button is a plain link to `/auth/external/google` on this app's server, which asks
Chabi (with the client secret, which never reaches the browser) where to send the user, keeps
Chabi's `state` in a sealed httpOnly `SameSite=Lax` cookie for 10 minutes, and redirects to the
provider. The provider sends the browser to `/auth/callback`, which refuses the request unless
`state` equals the cookie (compared in constant time), then finishes the sign-in with Chabi and
seals the tokens into the session cookie, or continues to the second step if the user has two-step
sign-in. The state cookie is cleared whatever the outcome. The browser tests check the first
redirect without contacting Google, and that a callback this browser did not start is refused.

### Sign in with a passkey (new, not independently reviewed)

This is **new, not independently reviewed, and off by default.** When it is on, the sign-in page
has a **Sign in with a passkey** button: no email and no password are typed, the authenticator
offers the passkeys it holds, and the user is signed in. A passkey also stands in for the second
step, so a user with two-step sign-in is not asked for a code after it. To turn it on, start
Chabi with `CHABI_PASSKEYS=true` (it also needs `CHABI_MFA_KEY` for the sealed challenge state
and the application's WebAuthn settings, which `configure.sh` sets) and run `configure.sh` with
`CHABI_PASSKEYS=true` in its environment; it then writes `PASSKEY_SIGN_IN=true` to `web/.env`.
Without it the button, the **Passkeys** list and the five passkey routes are absent (the routes
answer `404`). This example makes no claim of FIDO certification or protocol conformance.

The **Security** page keeps two separate, labelled lists: **Security keys** (a second factor after
the password) and **Passkeys** (sign-in on their own). A passkey is added there with the password
(and one code, which is used up, when two-step sign-in is on) and removed with the password.

How it flows: the button posts to `/auth/passkey/start` on this app's server, which asks Chabi for
a challenge with the client secret and answers the options for `navigator.credentials.get` and the
challenge's id. The browser posts `credential.toJSON()` to `/auth/passkey/finish`; the server adds
the client secret, seals the tokens into the session cookie and answers `{next}` only. Where the
browser supports it, the email field also offers passkeys in its autofill list
(`autocomplete="username webauthn"`, a conditional request started on load). Adding and removing
passkeys go through `/security/passkeys/*`. No route answers a token, and the browser tests check it.

### Sign in without sending the password (experimental)

This is **experimental, off by default and not independently reviewed.** When it is on, the
sign-in and sign-up pages link to `/signin/opaque` and `/signup/opaque`, where the browser proves
it knows the password with OPAQUE and never sends it. To turn it on, start Chabi with
`CHABI_OPAQUE_KEY` set (base64 of at least 32 random bytes, for example `openssl rand -base64 32`)
and run `configure.sh` with the same variable in its environment; it then writes
`OPAQUE_SIGN_IN=true` to `web/.env`. Without it the links, the pages and the four
`/auth/opaque/*` routes are absent (the routes answer `404`).

The client is [`sdk/typescript/opaque`](../../sdk/typescript/opaque), which uses `@serenity-kit/opaque`
(opaque-ke 4.0, an implementation of RFC 9807); Chabi's interop tests show it works with Chabi's Go
server. Build it before the web app (`cd sdk/typescript/opaque && npm ci && npm run build`); the
web app's `.npmrc` makes npm copy its `dist` into `node_modules`.

How it flows: the page loads the client with a dynamic `import()`, and the browser runs Argon2id and
OPAQUE in WebAssembly. It posts only protocol messages to `/auth/opaque/login/*` or
`/auth/opaque/register/*` on this app's server, which adds the client secret and passes them to
Chabi. On the last sign-in message the server seals the tokens into the session cookie (or the
second-step cookie, as the password form does) and answers `{redirect}` only. The browser never
sees the client secret or a token.

Things to know:

- **The app, not Chabi, must refuse weak passwords,** because Chabi never sees the password. This
  example checks only the length (at least 8) and that it is not the email: no breached-password
  list, because the password must not leave the device and the example loads nothing from other sites.
- The policy gains `'wasm-unsafe-eval'` in `script-src`, only while `OPAQUE_SIGN_IN=true`. It allows
  WebAssembly, not `eval`.
- An OPAQUE account has no password hash, so it cannot use the password form, and the Security page,
  which still asks for a password to turn on a second factor, does not work for it yet.
- Password reset and change are not offered here.

### Settings

Each app reads a `.env` file in its own directory. `configure.sh` writes both from
`examples/.env`; to set them up by hand (for example against an application you created
yourself), copy the templates and fill them in:

```sh
cp examples/fullstack/api/.env.example examples/fullstack/api/.env
cp examples/fullstack/web/.env.example examples/fullstack/web/.env
```

| File | Holds |
|---|---|
| [`api/.env.example`](api/.env.example) | `CHABI_URL`, `CHABI_ISSUER`, `CHABI_CLIENT_ID` (the audience to require), `API_ADDR`. No secret. |
| [`web/.env.example`](web/.env.example) | `CHABI_URL`, `CHABI_CLIENT_ID`, `CHABI_CLIENT_SECRET`, `API_URL`, `APP_ORIGIN`, `SESSION_SECRET`, optional `SOCIAL_PROVIDERS`, `OPAQUE_SIGN_IN` and `PASSKEY_SIGN_IN`. Server-side only; nothing is `NEXT_PUBLIC_`. |

Both `.env` files are ignored by git. Variables set in the environment override them.

## Check it

[`verify.py`](verify.py) drives the running app like a browser (form posts, cookies,
redirects) and runs 53 checks: sign-up, sign-in, sign-out, refresh, sessions, every
authorization rule, and the defences below. CI runs it against a production build.
Start the web app with a short refresh window so the refresh checks take seconds:

```sh
(cd sdk/typescript/opaque && npm ci && npm run build)   # the web app imports it, even with OPAQUE off
cd examples/fullstack/web && npm ci && npm run build && SESSION_REFRESH_LEEWAY_SECONDS=58 npm start
python3 examples/fullstack/verify.py http://localhost:3000
```

Run it once per minute at most: every request reaches Chabi from the web server's
address, so repeated runs hit Chabi's per-IP rate limit (see
[Client IP addresses](#client-ip-addresses)).

The browser tests ([`e2e/`](e2e), Playwright with Chromium) cover sign-up, sign-in, the
session cookie, and two-step sign-in with a security key (a virtual authenticator) and
with a wrong code, and, when OPAQUE sign-in is configured, OPAQUE sign-up and sign-in (no request
carries the password or the client secret, no answer carries a token) and, when passkeys are on,
adding, using and removing a passkey (no answer carries a token; a passkey skips the code step; a
passkey without user verification is refused). They need the whole
stack running, Chabi with `CHABI_MFA_KEY` set, and are not part of `verify.py`:

```sh
cd examples/fullstack/e2e && npm ci && npx playwright install chromium
make -C src test-browser
```

The OPAQUE tests follow `E2E_OPAQUE`. Set `E2E_OPAQUE=on` when the web app runs with OPAQUE
switched on, or `E2E_OPAQUE=off` when it runs with `OPAQUE_SIGN_IN=false`: a page that disagrees
fails the test. With it unset, the tests for the other state are skipped. CI sets it in both passes.
`E2E_PASSKEYS` works the same way for passkeys (`on` when `PASSKEY_SIGN_IN=true`, `off` when it is
`false`). The tests whose name has "switched off" are the ones to run against the switched-off app:
`npx playwright test -g "switched off"`.

## How it works

### Sign-in

1. The sign-in page is a plain HTML form that posts to `/auth/signin`, a route handler
   on the Next.js server. No JavaScript is involved.
2. The handler calls Chabi's `POST /api/v1/auth/login` with the application's client
   secret (HTTP Basic). The secret lives only in the server's environment.
3. Chabi returns an access token (a JWT, 60 seconds here) and a refresh token.
4. The handler seals both into one cookie with AES-256-GCM and redirects to the
   dashboard. The browser stores an opaque blob it cannot read.

### Two-step sign-in and security keys

The **Security** page turns on two-step sign-in with an authenticator app (you type the
secret in by hand; there is no QR code) and then lets the user add security keys
(WebAuthn). A key is a **second factor after the password, not a way to sign in without
one**. Chabi's WebAuthn support is new and not independently reviewed, and this example
makes no claim of FIDO certification. It needs `CHABI_MFA_KEY` on the Chabi server, and
`configure.sh` sets `webauthn_rp_id` to `localhost` and `webauthn_origins` to
`http://localhost:3000` on the application. For another host, change both with
`PATCH /api/v1/tenants/{tenant_id}/applications/{id}`.

1. A user with two-step sign-in who types the right password gets `mfa_required` from
   Chabi. `/auth/signin` keeps the `mfa_token` in a sealed, httpOnly cookie that lasts
   5 minutes (`lib/mfa.ts`, sealed like the session, under its own context) and sends the
   browser to `/signin/mfa`.
2. A code is a plain form post to `/auth/mfa/code`. The **Use a security key** button
   (a client component) asks `/auth/mfa/webauthn/start` for the key's options, calls
   `navigator.credentials.get`, and posts `credential.toJSON()` to
   `/auth/mfa/webauthn/finish`. The server adds the `mfa_token` and the client secret and
   sets the session cookie. Page JavaScript sees only the options and the key's answer,
   never a token or the `mfa_token`.
3. Adding a key works the same way under `/security/webauthn/*`, with the user's access
   token from the session cookie: the password and one code (a recovery code is fine)
   start it, `navigator.credentials.create` runs in the browser, and the answer goes back
   through the server. Removing a key needs the password.

The browser test uses Chromium's virtual authenticator (see [Check it](#check-it)).

### Every request

[`proxy.ts`](web/proxy.ts) runs before each page and route handler:

- **CSRF check.** A `POST` must carry `Origin` equal to `APP_ORIGIN`, or it is refused
  with `403`.
- **CSP.** A fresh nonce per response, set in `Content-Security-Policy`; Next.js puts it
  on the scripts it renders.
- **Transparent refresh.** When the access token has under 30 seconds left, the proxy
  calls Chabi's refresh endpoint, re-seals the cookie, and passes the new token to the
  page being rendered.

Pages are React Server Components. They open the cookie on the server and call Chabi
(`/users/me`, `/users/me/sessions`) and the Go API with the access token, server to
server.

### Authorization

The Go API ([`api/main.go`](api/main.go)) is the security boundary. The `guard`
package verifies each token locally against Chabi's JWKS (signature, expiry, issuer,
audience, `token_use`). Then:

| Endpoint | Rule |
|---|---|
| `GET /api/notes` | permission `notes:read` |
| `POST /api/notes` | permission `notes:write` |
| `DELETE /api/notes/{id}` | `notes:write`, and the author or role `editor` |
| `GET /api/reports` | role `editor` |

The web app hides links you cannot use, but that is presentation. The Reports page
asks the API even for non-editors and shows the API's `403`, to make the point.

### Refresh races

Chabi rotates refresh tokens and treats a reused one as stolen: it revokes the
session. Browsers send several requests at once (a page and its prefetches), all with
the same expiring cookie. If each request refreshed separately, the second would look
like theft and sign the user out. [`lib/refresh.ts`](web/lib/refresh.ts) merges
concurrent refreshes of the same token into one call and briefly remembers the result.
`verify.py` fires six concurrent requests at an expiring session and checks it
survives; with the merging removed, that check fails and the user is signed out.

The memory is per process. With several web servers, use sticky sessions or move the
map to a shared store such as Redis.

## Security measures

| Threat | Defence here | Where |
|---|---|---|
| **XSS stealing tokens** | No token is ever in the browser: the cookie is `HttpOnly`, and its contents are sealed. A script injected into the page cannot read or send a token. | `lib/session.ts` |
| **XSS running at all** | React escapes everything it renders (no `dangerouslySetInnerHTML` anywhere). A nonce-based CSP with `'strict-dynamic'` blocks injected scripts, inline handlers and `javascript:` URLs; `object-src 'none'`, `base-uri 'none'`. Error messages come from a fixed list keyed by code, never from the URL. | `proxy.ts`, `lib/messages.ts` |
| **CSRF** | `SameSite=Lax` cookie, plus an exact `Origin` check on every non-GET request. Every state change, sign-out included, is a `POST`. The security page's scripts use `fetch` POSTs, which carry `Origin` too. | `proxy.ts` |
| **Session theft over the network** | In production (`https://` origin): `Secure`, the `__Host-` prefix (no `Domain`, so subdomains cannot set or read it), and HSTS. | `lib/session.ts` |
| **Cookie tampering or forgery** | AES-256-GCM with the cookie name as additional data; a changed byte fails authentication and the cookie is discarded. | `lib/session.ts` |
| **Stolen refresh token** | Rotation on every use and reuse detection in Chabi. Sign-out and "sign out this session" revoke the session in Chabi, so copies of the cookie die too. | Chabi, `app/auth/signout` |
| **Open redirect after sign-in** | `next` must be a path on this site; `//host`, `/\host` and absolute URLs are replaced. Redirects are built on `APP_ORIGIN`, never on the `Host` header. | `lib/http.ts` |
| **Clickjacking** | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. | `proxy.ts`, `next.config.ts` |
| **Account enumeration** | Sign-up shows the same "check your email" answer for every case Chabi hides (with `CHABI_REQUIRE_EMAIL_VERIFICATION=true`). | `app/auth/signup` |
| **Weak passwords** | Chabi refuses breached and common passwords; the page explains why. | Chabi |
| **Password sent to the server** | Only with the experimental OPAQUE pages: the browser sends protocol messages, never the password; the client secret stays on this server, and the routes answer no token and no profile. The browser test records every request to check this. Not independently reviewed. | `app/auth/opaque/*`, `lib/opaque-route.ts` |
| **Secrets in the client bundle** | No `NEXT_PUBLIC_` variables; every module that touches a secret imports `server-only`, so importing it into client code fails the build. | `lib/*.ts` |
| **Token confusion** | The API accepts only access tokens issued to this application (`aud`, `token_use`). | `api/main.go` |
| **Over-trusting the UI** | The API enforces every rule; the UI only mirrors them. | `api/main.go` |

## Client IP addresses

Chabi records the IP address and user agent of each session and rate-limits sign-in
per IP. Behind a backend for frontend, every request comes from the web server, so
the web server forwards the browser's `User-Agent` and its view of the client address
as `X-Forwarded-For` ([`lib/chabi.ts`](web/lib/chabi.ts)). Chabi uses the forwarded
address only with `CHABI_TRUST_PROXY_HEADERS=true`. Turn that on only when clients
cannot reach Chabi directly (it sits on a private network behind the web server),
because anyone who can call Chabi directly could then choose their own IP address
and slip past the rate limit.

## Production checklist

- Serve the app over HTTPS and set `APP_ORIGIN=https://…`. Cookies get `Secure` and
  `__Host-`, and HSTS is sent.
- Generate `SESSION_SECRET` with `openssl rand -base64 32` and keep it in a secrets
  manager. Changing it signs everyone out.
- Keep Chabi and the Go API on a private network; only the web app is public.
- Turn on `CHABI_REQUIRE_EMAIL_VERIFICATION`, `CHABI_KEYS_ENCRYPTION_KEY`, and a real
  mailer ([configuration](../../docs/configuration.md)).
- Give access tokens a few minutes of life (the 60 seconds here is for the demo).
- Replace the in-memory note store, and the per-process refresh memory if you run more
  than one web server.

## Files

```
examples/fullstack/
├── configure.sh        writes api/.env and web/.env from examples/.env
├── grant-role.sh       grants reader / writer / editor by email (uses the admin key)
├── verify.py           end-to-end checks
├── api/                Go notes API: main.go (routes, rules), notes.go (store), tests
│   └── .env.example    API settings template
└── web/
    ├── .env.example    web app settings template
    ├── proxy.ts        CSRF check, CSP nonce, transparent refresh
    ├── .npmrc          install-links=true, so npm copies the OPAQUE client into node_modules
    ├── lib/            config, session sealing, second-step cookie (mfa.ts), shared sign-in end (signin.ts),
    │                   OPAQUE route wrapper (opaque-route.ts), passkey switch (passkeys.ts), Chabi client, refresh, API client
    ├── components/     icons, navigation links, notices, security-key and authenticator-app scripts,
    │                   passkey sign-in and add forms, OPAQUE sign-in and sign-up forms and their transport (opaque-transport.ts)
    └── app/            pages (signin, signin/opaque, signin/mfa, signup, signup/opaque, dashboard, sessions,
                        security, reports), route handlers (auth/*, auth/opaque/*, notes/*, sessions/revoke,
                        auth/passkey/*, security/*) and globals.css
```
