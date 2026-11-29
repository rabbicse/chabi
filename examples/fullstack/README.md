# Full-stack example: Next.js + Go + Keyora

A notes application with a React front end (Next.js), a Go API, and Keyora for
sign-up, sign-in and authorization. It is the reference for building a web app on
Keyora the secure way: **tokens never reach the browser's JavaScript.**

```
 Browser ──── cookie ────▶ Next.js server (BFF) ──── client secret ────▶ Keyora
 (HTML, forms;                │  holds the tokens in a                  (accounts, sessions,
  no tokens)                  │  sealed httpOnly cookie                  tokens, roles)
                              │                                             ▲
                              └── access token ──▶ Go notes API ── JWKS ────┘
                                                   (verifies every token,
                                                    checks permissions/roles)
```

| Part | Directory | Port | Holds |
|---|---|---|---|
| Keyora | repository root | 8080 | Users, password hashes, sessions, signing keys |
| Go notes API | [`api/`](api) | 9020 | No secrets; verifies tokens with Keyora's public keys |
| Next.js web app | [`web/`](web) | 3000 | The client secret, and each user's tokens inside their sealed cookie |

## Run it

You need Go 1.24+, Node.js 20.9+, Python 3 (for the checks), `curl` and `openssl`.
From the repository root:

```sh
# 1. Keyora (in-memory database, fine for trying things out)
export KEYORA_ADMIN_KEY=$(openssl rand -hex 24)
make -C src build && KEYORA_DB_DRIVER=memory ./src/bin/keyora serve &

# 2. A tenant, an application, permissions and roles, then the example's settings
./examples/setup.sh
./examples/fullstack/configure.sh

# 3. The Go API
(cd examples/fullstack/api && go run .) &

# 4. The web app
cd examples/fullstack/web && npm install && npm run dev
```

Open <http://localhost:3000>, create an account, and you land on a dashboard that says
the notes API refused you: a new account has no roles. Grant one:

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
| [`api/.env.example`](api/.env.example) | `KEYORA_URL`, `KEYORA_ISSUER`, `KEYORA_CLIENT_ID` (the audience to require), `API_ADDR`. No secret. |
| [`web/.env.example`](web/.env.example) | `KEYORA_URL`, `KEYORA_CLIENT_ID`, `KEYORA_CLIENT_SECRET`, `API_URL`, `APP_ORIGIN`, `SESSION_SECRET`. Server-side only; nothing is `NEXT_PUBLIC_`. |

Both `.env` files are ignored by git. Variables set in the environment override them.

## Check it

[`verify.py`](verify.py) drives the running app like a browser (form posts, cookies,
redirects) and runs 53 checks: sign-up, sign-in, sign-out, refresh, sessions, every
authorization rule, and the defences below. CI runs it against a production build.
Start the web app with a short refresh window so the refresh checks take seconds:

```sh
cd examples/fullstack/web && npm run build && SESSION_REFRESH_LEEWAY_SECONDS=58 npm start
python3 examples/fullstack/verify.py http://localhost:3000
```

Run it once per minute at most: every request reaches Keyora from the web server's
address, so repeated runs hit Keyora's per-IP rate limit (see
[Client IP addresses](#client-ip-addresses)).

## How it works

### Sign-in

1. The sign-in page is a plain HTML form that posts to `/auth/signin`, a route handler
   on the Next.js server. No JavaScript is involved.
2. The handler calls Keyora's `POST /api/v1/auth/login` with the application's client
   secret (HTTP Basic). The secret lives only in the server's environment.
3. Keyora returns an access token (a JWT, 60 seconds here) and a refresh token.
4. The handler seals both into one cookie with AES-256-GCM and redirects to the
   dashboard. The browser stores an opaque blob it cannot read.

### Every request

[`proxy.ts`](web/proxy.ts) runs before each page and route handler:

- **CSRF check.** A `POST` must carry `Origin` equal to `APP_ORIGIN`, or it is refused
  with `403`.
- **CSP.** A fresh nonce per response, set in `Content-Security-Policy`; Next.js puts it
  on the scripts it renders.
- **Transparent refresh.** When the access token has under 30 seconds left, the proxy
  calls Keyora's refresh endpoint, re-seals the cookie, and passes the new token to the
  page being rendered.

Pages are React Server Components. They open the cookie on the server and call Keyora
(`/users/me`, `/users/me/sessions`) and the Go API with the access token, server to
server.

### Authorization

The Go API ([`api/main.go`](api/main.go)) is the security boundary. The `guard`
package verifies each token locally against Keyora's JWKS (signature, expiry, issuer,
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

Keyora rotates refresh tokens and treats a reused one as stolen: it revokes the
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
| **CSRF** | `SameSite=Lax` cookie, plus an exact `Origin` check on every non-GET request. Every state change, sign-out included, is a `POST`. | `proxy.ts` |
| **Session theft over the network** | In production (`https://` origin): `Secure`, the `__Host-` prefix (no `Domain`, so subdomains cannot set or read it), and HSTS. | `lib/session.ts` |
| **Cookie tampering or forgery** | AES-256-GCM with the cookie name as additional data; a changed byte fails authentication and the cookie is discarded. | `lib/session.ts` |
| **Stolen refresh token** | Rotation on every use and reuse detection in Keyora. Sign-out and "sign out this session" revoke the session in Keyora, so copies of the cookie die too. | Keyora, `app/auth/signout` |
| **Open redirect after sign-in** | `next` must be a path on this site; `//host`, `/\host` and absolute URLs are replaced. Redirects are built on `APP_ORIGIN`, never on the `Host` header. | `lib/http.ts` |
| **Clickjacking** | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. | `proxy.ts`, `next.config.ts` |
| **Account enumeration** | Sign-up shows the same "check your email" answer for every case Keyora hides (with `KEYORA_REQUIRE_EMAIL_VERIFICATION=true`). | `app/auth/signup` |
| **Weak passwords** | Keyora refuses breached and common passwords; the page explains why. | Keyora |
| **Secrets in the client bundle** | No `NEXT_PUBLIC_` variables; every module that touches a secret imports `server-only`, so importing it into client code fails the build. | `lib/*.ts` |
| **Token confusion** | The API accepts only access tokens issued to this application (`aud`, `token_use`). | `api/main.go` |
| **Over-trusting the UI** | The API enforces every rule; the UI only mirrors them. | `api/main.go` |

## Client IP addresses

Keyora records the IP address and user agent of each session and rate-limits sign-in
per IP. Behind a backend for frontend, every request comes from the web server, so
the web server forwards the browser's `User-Agent` and its view of the client address
as `X-Forwarded-For` ([`lib/keyora.ts`](web/lib/keyora.ts)). Keyora uses the forwarded
address only with `KEYORA_TRUST_PROXY_HEADERS=true`. Turn that on only when clients
cannot reach Keyora directly (it sits on a private network behind the web server),
because anyone who can call Keyora directly could then choose their own IP address
and slip past the rate limit.

## Production checklist

- Serve the app over HTTPS and set `APP_ORIGIN=https://…`. Cookies get `Secure` and
  `__Host-`, and HSTS is sent.
- Generate `SESSION_SECRET` with `openssl rand -base64 32` and keep it in a secrets
  manager. Changing it signs everyone out.
- Keep Keyora and the Go API on a private network; only the web app is public.
- Turn on `KEYORA_REQUIRE_EMAIL_VERIFICATION`, `KEYORA_KEYS_ENCRYPTION_KEY`, and a real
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
    ├── lib/            config, session sealing, Keyora client, refresh, API client
    └── app/            pages (signin, signup, dashboard, sessions, reports)
                        and route handlers (auth/*, notes/*, sessions/revoke)
```
