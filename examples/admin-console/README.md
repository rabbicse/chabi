# Admin console (example)

> **This is an example, not a released product.** It shows how an application can administer
> one Chabi tenant with a tenant administrator's own access token. It has not been
> independently reviewed. Read it, copy ideas from it, and do your own review before you
> build on it.

## What it shows

- A small backend for frontend (BFF) in Go (`api/`) and a React page (`web/`). The page
  manages **one tenant**: users, roles and permissions, applications, sessions and the audit
  trail.
- **Who may sign in.** Only a user who holds the `chabi:admin` permission (the built-in
  `chabi-admin` role). The backend asks Chabi, by introspection, on sign-in and again on
  `/bff/me`, so an administrator whose role is removed is signed out on the next request.
- **The tenant comes from the token.** The backend takes the tenant id from introspection
  (`tid`), never from the browser. A tenant id in a path, query or body is ignored.
- **No tokens in the browser.** The access and refresh tokens, and the MFA token, live in a
  sealed (AES-256-GCM) httpOnly cookie that the page cannot read.
- **An explicit allow-list.** The backend forwards only the methods and paths it lists
  (`api/manage.go`). There is no generic proxy to `/api/v1`. Chabi's answer stands: the
  console adds no business rules.
- **Sign-in** is a password plus an authenticator-app code when the user has turned it on;
  the configure script turns it on for the first administrator.

The console never holds the root admin key and does not create, list or suspend tenants.
It uses REST only; **gRPC is not used**.

## Secrets, and why rotation is CLI-only

- The console's own application is confidential. Its client secret and the cookie secret
  live in `api/.env` (mode 600, git-ignored). Nothing secret is in the frontend or in any
  `/bff` answer: the backend strips `secret` and `*_secret` members from what it forwards.
- The root admin key is read from the environment by `configure.sh` and `run.sh`. It is never
  written to a file and never given to the backend.
- The page **cannot create a confidential application or rotate a client secret**: a secret
  shown by an API call would have to travel through the browser, and the secret must never
  reach the browser. The page shows the command to run instead, with the root key, in a
  terminal:

  ```sh
  curl -X POST "$CHABI_URL/api/v1/tenants/$TENANT_ID/applications/$APP_ID/rotate-secret" \
    -H "Authorization: Bearer $CHABI_ADMIN_KEY"
  ```

- The console's own application is shown read-only ("used by this console").

## Run it

Needs bash (3.2 or newer, so the macOS one works), Go, Node.js with npm, curl, openssl, sed, tr and python3 (for the TOTP code). `configure.sh` checks these, and the TOTP code against the RFC 6238 test vector, before it creates anything.

```sh
./examples/admin-console/run.sh
```

It builds Chabi and the backend, builds `web/` if `web/dist` is missing, starts Chabi on
SQLite (data in `examples/admin-console/.data`, git-ignored) and the console on
<http://localhost:3010>, and calls `configure.sh` when `api/.env` or the database is missing. If the database is new but an old `api/.env` exists, the old file is moved aside (`.data/env.old-<time>`). That script creates:

- a tenant `admin-console-example`, and the console's own confidential application;
- the permissions `notes:read` and `notes:write` and the roles `reader` and `editor`;
- an administrator (`admin@example.com`, or `ADMIN_EMAIL`) with the `chabi-admin` role and
  authenticator-app sign-in turned on;
- `api/.env`, mode 600.

**It prints the administrator's password (if it generated one) and the TOTP secret once.**
Add the secret to an authenticator app straight away; the script does not keep it.

To run the steps by hand: start Chabi with `CHABI_MFA_KEY` and `CHABI_ADMIN_KEY` set, run
`CHABI_ADMIN_KEY=... ./examples/admin-console/configure.sh` once per database, then start the
backend in `api/` (it reads `api/.env`; see `api/.env.example`). Set `CHABI_HTTP_ADDR`,
`APP_ORIGIN` and `LISTEN_ADDR` to use other ports.

### Vite dev server

The backend refuses a state-changing request whose `Origin` is not exactly `APP_ORIGIN`
(its CSRF check). Under `npm run dev` the browser's origin is `http://localhost:5173`, so
either set `APP_ORIGIN=http://localhost:5173` in `api/.env` (or in the environment) and
restart the backend, or skip the dev server and use the built `web/dist` that `run.sh`
serves at `http://localhost:3010`.

### Stop it

Ctrl-C stops both. From another shell, `./examples/admin-console/run.sh stop` does the same.

### Browser tests

`e2e/` holds Playwright tests that drive the built page against a real Chabi: TOTP sign-in,
the refusal of an account without `chabi-admin`, roles and effective permissions, HTML in a
role description shown as text, the confirmation before removing your own admin role, an
administrator signed out after their role is removed, the console's own application shown
read-only, the audit log, and no token or secret in cookies, storage, the page or any `/bff`
answer. They need a fresh database, because they sign in with what `configure.sh` printed:

```sh
setup="$(mktemp)"   # mktemp makes it mode 600: it will hold the password and TOTP secret
./examples/admin-console/run.sh > "$setup" 2>&1 &
cd examples/admin-console/e2e && npm ci && npx playwright install chromium
E2E_SETUP_FILE="$setup" npx playwright test
../run.sh stop; rm -f "$setup"
```

Set `E2E_BASE_URL` when the console is not on `http://localhost:3010`. CI runs the same steps.

## Layout

| Path | What |
|---|---|
| `api/` | The Go backend. `admin.go` the admin check, `manage.go` the allow-list, `session.go` the sealed cookie |
| `web/` | The React page. It calls only `/bff/*` on its own origin |
| `configure.sh` | Creates the example tenant, application, roles, administrator and `api/.env` |
| `run.sh` | Builds and starts Chabi and the console |
| `e2e/` | Playwright browser tests of the running console |

Chabi's own documentation for the credentials behind this is in
[docs/authorization.md](../../docs/authorization.md#who-can-administer).
