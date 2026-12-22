# Getting started

This guide has two parts. **The quick start** (section 1) takes about five minutes:
start Chabi with Docker and run one small program in your language. **The full way**
(sections 2 to 7) gets a complete web application running on Chabi in about ten more
minutes, then shows how to build your own and what to check before you go live. It does
not assume you know OAuth.

**Quick start**

- [1. Quick start: five minutes](#1-quick-start-five-minutes)

**The full way**

- [2. What you are building](#2-what-you-are-building)
- [3. Pick the shape of your app](#3-pick-the-shape-of-your-app)
- [4. Run the full-stack example](#4-run-the-full-stack-example)
- [5. Follow one request through the system](#5-follow-one-request-through-the-system)
- [6. Build your own app](#6-build-your-own-app)
- [7. Before you go live](#7-before-you-go-live)
- [Troubleshooting](#troubleshooting)

## 1. Quick start: five minutes

**You need:** Docker, and one of Node.js, Go, Java, .NET 10, Python or Ruby.

**Start Chabi.** The admin key is the password for Chabi's management API. The commands
below make a random one, start Chabi with it, and wait up to a minute until it is ready.

If `docker run` says *denied* or *unauthorized*, build the image from the source
first (a minute or two), then run the commands below again:

```sh
docker build -t ghcr.io/rabbicse/chabi:latest "https://github.com/rabbicse/chabi.git#master:src"
```

If it says the name `chabi` is already in use, remove the old container with
`docker rm -f -v chabi` and try again.

On macOS or Linux:

```sh
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -e CHABI_ADMIN_KEY ghcr.io/rabbicse/chabi:latest &&
  for i in $(seq 60); do curl -fs localhost:8080/readyz >/dev/null && break; sleep 1; done &&
  curl -fs localhost:8080/readyz >/dev/null && echo "Chabi is ready" ||
  echo "Chabi did not start: read the message above, or run: docker logs chabi"
```

On Windows, in PowerShell:

```powershell
$key = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key)
$env:CHABI_ADMIN_KEY = -join ($key | ForEach-Object { $_.ToString("x2") })
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -e CHABI_ADMIN_KEY ghcr.io/rabbicse/chabi:latest
$ready = $false
if ($LASTEXITCODE -eq 0) {
  foreach ($i in 1..60) {
    try { Invoke-RestMethod http://localhost:8080/readyz | Out-Null; $ready = $true; break } catch { Start-Sleep 1 }
  }
}
if ($ready) { "Chabi is ready" } else { "Chabi did not start: read the message above, or run: docker logs chabi" }
```

**Run the program for your language**, in the same terminal (it needs `CHABI_ADMIN_KEY`).
Each is one file in [`examples/quickstart`](../examples/quickstart) with no packages to
install. Download it and run it; on Windows, type `curl.exe` instead of `curl`. From a
clone, skip the download and run it in `examples/quickstart`.

**Node.js** (22 or newer): [`quickstart.mjs`](../examples/quickstart/quickstart.mjs)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.mjs
node quickstart.mjs
```

**Go** (1.27 or newer): [`main.go`](../examples/quickstart/main.go)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/main.go
go run main.go
```

**Java** (17 JDK or newer): [`QuickStart.java`](../examples/quickstart/QuickStart.java)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/QuickStart.java
java QuickStart.java
```

**C#** (.NET 10 SDK): [`quickstart.cs`](../examples/quickstart/quickstart.cs)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.cs
dotnet run quickstart.cs
```

**Python** (3.11 or newer; on Windows, `python` or `py` instead of `python3`): [`quickstart.py`](../examples/quickstart/quickstart.py)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.py
python3 quickstart.py
```

**Ruby** (a recent version): [`quickstart.rb`](../examples/quickstart/quickstart.rb)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.rb
ruby quickstart.rb
```

Each one creates a tenant and an application with the admin key, signs a user up, signs
in, and asks Chabi who the access token belongs to:

```
1. Created tenant "quickstart-9b960f" and application app_aa36338d19a242c4befa39114e654a58
2. Signed up ada-9b960f@example.com
3. Signed in and got an access token (eyJhbGci..., 1142 characters)
4. The token belongs to ada-9b960f@example.com (status: active)
5. Chabi works! Next:
   ...
```

Read the file next: every request is explained in plain words. When you are done, remove
Chabi and its data with `docker rm -f -v chabi`.

That is the quick start. **The rest of this guide is the full way:** a real web app with
sign-in pages, sessions, roles and an API that checks tokens, then your own app, then
going live. It runs Chabi from source instead of Docker, so stop the container first
(`docker rm -f -v chabi`) to free port 8080.

## 2. What you are building

Chabi is an identity server with no user interface. Your app keeps its own sign-up
and sign-in screens, and Chabi does the security-critical work behind them:

| Chabi does | Your app does |
|---|---|
| Stores accounts and password hashes, refuses breached passwords | Shows the forms |
| Issues short-lived **access tokens** (signed JWTs) and **refresh tokens** | Keeps the tokens somewhere safe |
| Rotates refresh tokens and detects stolen ones | Refreshes before the access token expires |
| Holds **roles** and **permissions** and puts them in each token | Checks them before doing anything |
| Publishes its public keys (JWKS) | Verifies tokens locally with those keys |

Three words you will see everywhere:

- **Tenant**: an isolated set of users, roles and applications (one per customer
  organisation, or just one for your whole product).
- **Application**: a program that talks to Chabi. It has a `client_id`, and a
  `client_secret` if it runs on a server.
- **Access token**: proof of who the user is and what they may do, valid for minutes.
  Your API checks it on every request.

## 3. Pick the shape of your app

| Your app | Use | Why | Example |
|---|---|---|---|
| **Web app with a server** (Next.js, Remix, Rails, Django, Laravel, ASP.NET…) | **Backend for frontend (BFF)**: the server signs in with the client secret and keeps the tokens in an encrypted httpOnly cookie | Tokens never reach the browser, so a cross-site scripting bug cannot steal them. This is the most secure option for browsers. | [`examples/fullstack`](../examples/fullstack) (six more stacks: [compared here](examples/fullstack.md)) |
| **Single-page app with no server of its own** | Authorization code with PKCE, as a public application; keep the access token in memory | There is nowhere safe to keep a secret. Accept that XSS can use the token while the page is open, and harden the page (see [security.md](security.md#building-a-secure-browser-app)). | [API walkthrough: PKCE](walkthrough.md#apps-without-a-secret-authorization-code-with-pkce) |
| **Mobile or desktop app** | Authorization code with PKCE, public application; refresh token in the OS keychain | Same reason, with better storage than a browser. | [Android](../examples/kotlin/android), [iOS](../examples/swift/ios), [Flutter](../examples/dart/flutter), [command line](../examples/golang/pkce) |
| **API or microservice** | Verify access tokens with Chabi's JWKS; never handle passwords | Stateless, no network call per request. | Any API example under [`examples/`](../examples) |
| **Service calling another service** (no user) | Client credentials grant | The service is the identity. | [authentication.md](authentication.md) |

If in doubt, build a BFF. The rest of this guide does.

## 4. Run the full-stack example

The example is a notes app: a Next.js front end that is also the BFF, a Go API that
enforces permissions, and Chabi.

**You need:** Go 1.27 or newer, Node.js 20.9 or newer, `curl`, `openssl`, and Python 3
if you want to run the checks.

```sh
git clone https://github.com/rabbicse/chabi.git && cd chabi
```

**Start Chabi.** The admin key is the root credential for the management API; the
in-memory database forgets everything on restart, which is what you want for now.

```sh
export CHABI_ADMIN_KEY=$(openssl rand -hex 24)
make -C src build && CHABI_DB_DRIVER=memory ./src/bin/chabi serve &
```

**Create the tenant, application, permissions and roles.** `setup.sh` creates a
tenant, a confidential application, the permissions `notes:read` and `notes:write`,
and the roles `reader` and `editor`, and writes the IDs and the client secret to
`examples/.env`. `configure.sh` adds a `writer` role and writes the settings for the
two apps.

```sh
./examples/setup.sh
./examples/fullstack/configure.sh
```

**Start the Go API and the web app** in two more terminals:

```sh
cd examples/fullstack/api && go run .
```
```sh
cd examples/fullstack/web && npm install && npm run dev
```

**Use it.** Open <http://localhost:3000> and create an account. You are signed in, but
the dashboard says the notes API refused you with `403`: you are **authenticated**
(Chabi knows who you are) but not **authorized** (you have no role). Give yourself
one:

```sh
./examples/fullstack/grant-role.sh you@example.com writer
```

Reload the dashboard within half a minute: the app refreshes your access token in the
background, the new token carries the `writer` role, and the notes appear. Try
`editor` for the Reports page, open the Sessions page in two browsers and sign one
out, or add a note containing `<script>`.

**Check it.** With the web app built for production, `verify.py` runs 53 end-to-end
checks, the same ones CI runs:

```sh
cd examples/fullstack/web && npm run build && SESSION_REFRESH_LEEWAY_SECONDS=58 npm start &
python3 examples/fullstack/verify.py http://localhost:3000
```

## 5. Follow one request through the system

What happens when you press **Add** on the dashboard:

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    autonumber
    participant B as Browser
    participant W as Next.js server (BFF)
    participant K as Chabi
    participant A as Go notes API
    B->>W: POST /notes/create (form) + session cookie
    Note over W: proxy.ts: Origin must be this site (CSRF)
    W->>W: open the sealed cookie
    alt access token about to expire
        W->>K: POST /api/v1/auth/refresh (client secret, refresh token)
        K-->>W: new access + refresh token (old one now invalid)
    end
    W->>A: POST /api/notes  Authorization: Bearer <access token>
    Note over A: guard verifies signature (JWKS), exp, iss, aud, token_use
    Note over A: requires permission notes:write
    A-->>W: 201 Created
    W-->>B: 303 redirect to /dashboard (+ updated cookie)
```

The browser only ever sees HTML and an opaque cookie. Where each piece lives:

| Step | File |
|---|---|
| Form | [`web/app/dashboard/page.tsx`](../examples/fullstack/web/app/dashboard/page.tsx) |
| CSRF check, CSP nonce, refresh | [`web/proxy.ts`](../examples/fullstack/web/proxy.ts) |
| Cookie sealing | [`web/lib/session.ts`](../examples/fullstack/web/lib/session.ts) |
| Calls to Chabi | [`web/lib/chabi.ts`](../examples/fullstack/web/lib/chabi.ts) |
| Route handler | [`web/app/notes/create/route.ts`](../examples/fullstack/web/app/notes/create/route.ts) |
| Token verification and rules | [`api/main.go`](../examples/fullstack/api/main.go) |

Sign-in is the same shape: the form posts the email and password to the Next.js
server, which calls `POST /api/v1/auth/login` with the client secret and puts the
returned tokens in the cookie.

## 6. Build your own app

Steps for any stack, with the example as the reference implementation.

### Set up Chabi

1. **Create a tenant and a confidential application** for your web app (the
   [API walkthrough](walkthrough.md) shows each call, or use
   `examples/setup.sh` as a template). Keep the `client_secret` in your server's
   secret store.
2. **Define permissions for what users can do** (`invoices:read`, `invoices:approve`)
   and **roles that bundle them** (`accountant`). Check permissions in code, not role
   names, so you can reshape roles without a deploy.
3. **Decide who grants roles.** A tenant administrator (a user with Chabi's
   `chabi:admin` permission) can manage roles with their own token; your back office
   can use that.

### Your web server (the BFF)

4. **Sign-in and sign-up endpoints** that forward to Chabi's `/api/v1/auth/login`
   and `/api/v1/auth/register` with HTTP Basic client authentication.
5. **Store the tokens in one cookie** that is `HttpOnly`, `Secure`, `SameSite=Lax`,
   `Path=/`, named with the `__Host-` prefix, and encrypted with an authenticated
   cipher (AES-GCM) under a server secret. Never put a token in `localStorage`, in a
   readable cookie, or in a URL.
6. **Refresh before expiry**, centrally (middleware), and **merge concurrent
   refreshes** of the same token, or Chabi's reuse detection will sign users out.
7. **Protect state changes from CSRF**: use `POST` for every action including
   sign-out, and check that `Origin` equals your site.
8. **Sign out by calling Chabi's `/api/v1/auth/logout`** with the refresh token, then
   clear the cookie. Clearing the cookie alone leaves the session alive.
9. **Treat a `401` from Chabi or your API as "session over"**: clear the cookie and
   send the user to sign in.

### Your API

10. **Verify every token** with Chabi's JWKS: signature, `exp`, `iss`, `aud` (your
    application's `client_id`) and `token_use: access`. In Go, `guard.New` does all of
    it; other languages are in [`examples/`](../examples).
11. **Check a permission on every endpoint**, and ownership where it applies (only the
    author may delete a note).
12. **Never trust the front end's checks.** Hiding a button is user experience; the
    API decides.

### Your pages

13. **Render user data as text.** React, Vue, Angular and server templates escape by
    default; avoid `dangerouslySetInnerHTML`, `v-html`, `|safe` and their relatives,
    or sanitise first.
14. **Send a strict Content-Security-Policy** with a per-request nonce; see
    [security.md](security.md#building-a-secure-browser-app) for the full list of
    browser defences and why each matters.

## 7. Before you go live

For Chabi (details in [deployment.md](deployment.md)):

- [ ] HTTPS everywhere; `CHABI_ISSUER` is the public `https://` URL.
- [ ] PostgreSQL, MySQL or MongoDB (or SQLite for one instance) instead of `memory`.
- [ ] `CHABI_ADMIN_KEY` and `CHABI_KEYS_ENCRYPTION_KEY` from a secret store, each
      generated with `openssl rand`. `CHABI_MFA_KEY` too, if users can turn on
      [two-step sign-in](authentication.md#multi-factor-authentication).
- [ ] `CHABI_REQUIRE_EMAIL_VERIFICATION=true` and `CHABI_MAILER=smtp`.
- [ ] Chabi on a private network if only your BFF calls it; then
      `CHABI_TRUST_PROXY_HEADERS=true` so rate limits see real client addresses.
- [ ] `/metrics` not reachable from the internet; signing keys backed up.

For your app:

- [ ] Cookie flags as in item 5 of [Build your own app](#6-build-your-own-app), and
      `APP_ORIGIN`/your site origin set to the `https://` URL.
- [ ] Session secret from a secret store; different in every environment.
- [ ] Access-token lifetime of a few minutes; the refresh token does the rest.
- [ ] CSP, `X-Frame-Options`/`frame-ancestors`, `nosniff` and HSTS on every response.
- [ ] Dependencies watched (Dependabot or similar), and the API's authorization rules
      covered by tests like [`api/main_test.go`](../examples/fullstack/api/main_test.go).

## Troubleshooting

| Symptom | Cause |
|---|---|
| `CHABI_CLIENT_ID is not set` | Run `examples/setup.sh`, then `examples/fullstack/configure.sh`. |
| Notes say `403` after granting a role | The role reaches the token at the next refresh; reload after up to 30 seconds, or sign out and in. |
| Sign-in says "Too many attempts" | Chabi's per-IP rate limit. Behind a BFF every request comes from the server; see [Client IP addresses](../examples/fullstack/README.md#client-ip-addresses). |
| Signed out right after signing in, in production | `APP_ORIGIN` does not match the address in the browser, or the site is not on HTTPS while `APP_ORIGIN` is `https://` (the `Secure` cookie is then dropped). |
| `Cross-site request refused` | A form was posted from another origin, or a proxy strips the `Origin` header. |
| Everyone signed out after a deploy | `SESSION_SECRET` changed, or several web servers have different secrets. |
| `invalid_client` from Chabi | Wrong client secret, or the application was deleted or its secret rotated. |
