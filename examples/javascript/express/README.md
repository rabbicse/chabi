# Chabi example: JavaScript (Node.js) + Express

A small notes API that uses [Chabi](../../../README.md) for sign-in and access control,
written in **plain JavaScript**: no TypeScript, no compiler, no build step. `node
src/server.js` is all it takes. It implements the HTTP contract shared by every server
example in this repository (see [`examples/README.md`](../../README.md)) and listens on
port 9010.

It is the same application as the [TypeScript + Express example](../../typescript/express),
file for file, with JSDoc comments where that one has types. Read whichever matches
your project.

The application does two jobs:

- **Backend for a frontend.** `/register`, `/login`, `/refresh` and `/logout` forward to
  Chabi with the application's client secret attached.
- **Resource server.** `/me`, `/notes` and `/reports` verify the access token locally and
  check the roles and permissions inside it.

| File | Contents |
|---|---|
| [`src/app.js`](src/app.js) | Routes and the error handler. |
| [`src/auth.js`](src/auth.js) | Token verification with `jose`, and the `authenticate`, `requirePermission`, `requireRole` middleware. |
| [`src/chabi.js`](src/chabi.js) | The HTTP client for Chabi's REST API (uses the client secret). |
| [`src/config.js`](src/config.js) | Reads the environment variables. |
| [`src/errors.js`](src/errors.js) | The error type behind every `{"error": {...}}` response. |
| [`src/server.js`](src/server.js) | Entry point: loads the configuration and starts listening. |

## Prerequisites

- Node.js 20 or newer (tested with Node 26) and npm.
- A running Chabi. The commands below assume `http://localhost:8080`.
- `examples/.env`, written by `examples/setup.sh`. The script creates a tenant, an
  application, the permissions `notes:read` and `notes:write`, and the roles `reader` and
  `editor`. See [`examples/README.md`](../../README.md#run-an-example).
- `curl` for the requests below, and Python 3 if you want to run `examples/verify.py`.

## Installation

```sh
cd examples/javascript/express
npm install
```

The only dependencies are `express` (5.x) and `jose`. HTTP calls to Chabi use Node's
built-in `fetch`.

## Configuration

All settings come from environment variables. The application reads no file itself, so
load `examples/.env` into your shell before starting it.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `CHABI_URL` | no | `http://localhost:8080` | Where this application reaches Chabi, for API calls and for the JWKS (`$CHABI_URL/.well-known/jwks.json`). |
| `CHABI_ISSUER` | no | value of `CHABI_URL` | The `iss` claim to require in access tokens. Must equal the `CHABI_ISSUER` Chabi runs with. Set it when this application reaches Chabi on a different address than the public one, for example from inside a container. |
| `CHABI_ACCESS_TOKEN_ALG` | no | `RS512` | The only signing algorithm accepted in access tokens: `RS256`, `RS384` or `RS512`. Must equal Chabi's own setting. |
| `CHABI_CLIENT_ID` | yes | | The application's client ID. Also the `aud` claim to require in access tokens. |
| `CHABI_CLIENT_SECRET` | yes | | The application's secret. Server-side only. |
| `PORT` | no | `9010` | Port to listen on. |

## How to run

From the repository root:

```sh
set -a; . examples/.env; set +a
cd examples/javascript/express
npm start
```

```
notes API listening on :9010 (Chabi at http://localhost:8080)
```

| Command | What it does |
|---|---|
| `npm start` | Runs `src/server.js` with `node`. |
| `npm run dev` | The same, restarting when a source file changes (`node --watch`). |
| `npm run check` | Syntax-checks every source file without running it. |

To check the running example against the shared contract (35 checks, about 70 seconds
because it waits for a token to expire; add `--skip-expiry` to skip that wait):

```sh
python3 examples/verify.py http://localhost:9010
```

```
…
Refresh token reuse
  ok    login again
  ok    first use of a refresh token works
  ok    second use of the same refresh token is 401

35 passed, 0 failed
```

## Example API requests

The responses shown are real output from this example, with tokens shortened. Access
tokens created by `setup.sh` live for 60 seconds, so don't pause long between steps, or
run the refresh step again for a new one.

### Public endpoint

```sh
curl -s http://localhost:9010/public
```

```json
{"message":"anyone can read this"}
```

### Register

```sh
curl -s -X POST http://localhost:9010/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"grace@example.com","password":"correct horse battery staple","name":"Grace Hopper"}'
```

`201 Created`:

```json
{"id":"ce14f0a3-0715-4349-8820-99e5ddd29ddd","tenant_id":"b784b117-0251-4036-aab1-c38445bd7c13","email":"grace@example.com","name":"Grace Hopper","status":"active","email_verified":false,"created_at":"2026-11-28T18:17:52.237Z","updated_at":"2026-11-28T18:17:52.237Z"}
```

Registering the same address again gives `409`, with Chabi's own error passed through:

```json
{"error":{"code":"email_taken","message":"an account with this email already exists"}}
```

### Log in

```sh
curl -s -X POST http://localhost:9010/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"grace@example.com","password":"correct horse battery staple"}'
```

`200 OK`, with an `access_token`, `refresh_token`, `expires_in`, `session_id` and the
`user`:

```json
{"access_token":"eyJhbGciOiJSUzUxMiIsInR5cCI6Ik...","token_type":"Bearer","expires_in":60,"refresh_token":"chr_...","refresh_expires_in":2591999,"session_id":"...","user":{"id":"ce14f0a3-...","email":"grace@example.com",...}}
```

Keep the two tokens in shell variables for the next requests:

```sh
ACCESS='eyJhbGciOi...'     # access_token from the response
REFRESH='chr_...'          # refresh_token from the response
```

A wrong password gives `401`:

```json
{"error":{"code":"invalid_credentials","message":"invalid email or password"}}
```

### Who am I (verified locally)

```sh
curl -s http://localhost:9010/me -H "Authorization: Bearer $ACCESS"
```

```json
{"sub":"ce14f0a3-0715-4349-8820-99e5ddd29ddd","email":"grace@example.com","roles":[],"permissions":[]}
```

### Notes without a role

```sh
curl -s http://localhost:9010/notes -H "Authorization: Bearer $ACCESS"
```

`403 Forbidden`, because a new user has no roles:

```json
{"error":{"code":"forbidden","message":"you do not have permission to perform this action"}}
```

### Grant a role, then refresh

Roles are managed in Chabi with the admin API. This uses the admin key and IDs from
`examples/.env`; `USER_ID` is the `id` from `/register` (the `sub` in `/me`). It answers
`204 No Content`.

```sh
USER_ID='ce14f0a3-0715-4349-8820-99e5ddd29ddd'
curl -s -X PUT \
  "$CHABI_URL/api/v1/tenants/$CHABI_TENANT_ID/users/$USER_ID/roles/$CHABI_EDITOR_ROLE_ID" \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY"
```

Roles are copied into a token when it is issued, so refresh to get one with the new role:

```sh
curl -s -X POST http://localhost:9010/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"
```

Store **both** new tokens in `ACCESS` and `REFRESH`. A refresh token works once: sending
the old one again answers `401 refresh_token_reused` and revokes the whole session.

### Notes and reports with the role

```sh
curl -s -X POST http://localhost:9010/notes \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"text":"hello"}'
```

`201 Created`:

```json
{"text":"hello","author":"grace@example.com"}
```

```sh
curl -s http://localhost:9010/reports -H "Authorization: Bearer $ACCESS"
```

```json
{"total_notes":2}
```

### Who am I (asked from Chabi)

```sh
curl -s http://localhost:9010/me/live -H "Authorization: Bearer $ACCESS"
```

```json
{"sub":"ce14f0a3-0715-4349-8820-99e5ddd29ddd","email":"grace@example.com","roles":["editor"],"permissions":["notes:read","notes:write"]}
```

### Log out

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:9010/logout \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"
```

```
204
```

After logout, `/me/live` rejects the access token at once, while `/me` keeps accepting it
until it expires (at most 60 seconds here):

```json
{"error":{"code":"invalid_token","message":"the access token is no longer active"}}
```

## How it works

### Calls that go to Chabi

| This application | Chabi |
|---|---|
| `POST /register` | `POST /api/v1/auth/register` |
| `POST /login` | `POST /api/v1/auth/login` |
| `POST /refresh` | `POST /api/v1/auth/refresh` |
| `POST /logout` | `POST /api/v1/auth/logout` |
| `GET /me/live` | `POST /api/v1/auth/introspect` |
| first protected request | `GET /.well-known/jwks.json` (then cached) |

Each call carries the application's credentials as HTTP Basic authentication
(`client_id` as the username, `client_secret` as the password). The client secret must
stay on the server and never reach a browser or mobile app. That is why these four
endpoints exist: the browser talks to your server, and your server talks to Chabi.

### What is checked locally

`/me`, `/notes` and `/reports` make no request to Chabi. The `authenticate` middleware
in [`src/auth.js`](src/auth.js) calls `jwtVerify` from `jose`, which checks:

1. the algorithm is `CHABI_ACCESS_TOKEN_ALG` (`algorithms: [config.accessTokenAlg]`, never the one the token names);
2. the signature, against the key in Chabi's JWKS whose `kid` matches the token's;
3. `exp` is in the future;
4. `iss` equals `CHABI_ISSUER`;
5. `aud` equals `CHABI_CLIENT_ID`, so tokens issued to another application are refused.

The middleware then checks that `token_use` equals `access`, so an OIDC ID token (same
issuer and audience) is never accepted as an access token.

The JWKS is fetched on the first protected request and cached. If a token names an
unknown `kid`, `jose` fetches the set again, so key rotation in Chabi needs no restart.

Authorization is then a comparison against the verified claims on `req.user`:

```js
app.get("/me", authenticate, handler);                                    // any valid token
app.get("/notes", authenticate, requirePermission("notes:read"), handler); // every listed permission
app.get("/reports", authenticate, requireRole("editor"), handler);         // at least one listed role
```

`/me/live` shows the alternative: it asks Chabi's introspection endpoint, which sees a
logout or role change immediately, at the cost of one request per call. Verify locally
by default, keep access tokens short-lived, and introspect only before operations that
must not run on a revoked session.

### Errors added by this application

| Status | Code | When |
|---|---|---|
| 401 | `missing_token` | No `Authorization: Bearer ...` header. |
| 401 | `invalid_token` | The token failed verification, or introspection reported it inactive. |
| 401 | `token_expired` | The signature is valid but `exp` has passed. Refresh and retry. |
| 403 | `forbidden` | The token is valid but lacks the required permission or role. |
| 400 | `invalid_json` | The request body is not a JSON object. |
| 400 | `validation_failed` | `POST /notes` without `text`. |
| 502 | `identity_unavailable` | Chabi could not be reached. |

## Troubleshooting

**Every protected request answers `401 invalid_token`, although login works.**
The issuer or audience does not match. `iss` in the token must equal `CHABI_ISSUER`
exactly (scheme, port, trailing slash), and `aud` must equal `CHABI_CLIENT_ID`. In a
container with `CHABI_URL=http://host.docker.internal:8080`, set `CHABI_ISSUER` to the
issuer Chabi actually uses, such as `http://localhost:8080`.

**`502 identity_unavailable`.** This application cannot reach Chabi at `CHABI_URL`.
Check `curl $CHABI_URL/readyz`.

**`CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required` at startup.** Run
`examples/setup.sh`, then `set -a; . examples/.env; set +a` in the same shell as
`npm start`.

**`401 invalid_client` from `/register` or `/login`.** The client ID or secret is not
the one Chabi has. Re-run `examples/setup.sh` if Chabi's database was recreated.

**`403 forbidden` on `/notes` or `/reports`.** The user has no role yet. Grant one (see
above), then refresh. `reader` carries `notes:read`; `editor` carries both permissions and
is the role `/reports` requires.

**`could not listen on port 9010`.** Another process uses the port: `PORT=9110 npm start`.
