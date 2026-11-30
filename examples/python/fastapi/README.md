# Chabi example: Python + FastAPI

A small notes API that uses Chabi for sign-in and access control. It implements the
contract shared by all server examples (see [`examples/README.md`](../../README.md)).

| File | What it holds |
|---|---|
| `main.py` | The FastAPI app: routes, request models, error handlers. |
| `auth.py` | Dependencies: `current_claims`, `require_permission(...)`, `require_role(...)`. |
| `chabi.py` | Configuration, the REST calls to Chabi (`httpx`) and local JWT verification (`PyJWT`). |

## Prerequisites

- Python 3.10 or newer (tested with 3.11).
- A running Chabi, by default at `http://localhost:8080`.
- `examples/.env`, written by `examples/setup.sh`. It creates the tenant, the
  application, the `reader` and `editor` roles and the `notes:read` / `notes:write`
  permissions this example expects. See [`examples/README.md`](../../README.md).

## Installation

```sh
cd examples/python/fastapi
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Configuration

The example reads its settings from environment variables. It does not read `.env`
files itself; load `examples/.env` in your shell (see below).

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `CHABI_URL` | no | `http://localhost:8080` | Where this example reaches Chabi (API calls and JWKS). |
| `CHABI_ISSUER` | no | value of `CHABI_URL` | The `iss` value tokens must carry. Set it when Chabi's public issuer differs from the address this example uses to reach it, for example from inside a container. |
| `CHABI_ACCESS_TOKEN_ALG` | no | `RS512` | The only signing algorithm accepted in access tokens: `RS256`, `RS384` or `RS512`. Must equal Chabi's own setting. |
| `CHABI_CLIENT_ID` | yes | – | The application's client ID. Also the `aud` value tokens must carry. |
| `CHABI_CLIENT_SECRET` | yes | – | The application's secret. Server side only. |
| `PORT` | no | `9004` | Port to listen on (used by `python main.py`). |
| `HOST` | no | `127.0.0.1` | Address to bind to (used by `python main.py`). |

## How to run

From the repository root, load the settings, then start the server:

```sh
set -a; . examples/.env; set +a
cd examples/python/fastapi
.venv/bin/python main.py
```

or with the uvicorn command line, which takes the port as a flag:

```sh
.venv/bin/uvicorn main:app --port 9004
```

Check it with the shared verification script, from the repository root:

```sh
python3 examples/verify.py http://localhost:9004
```

It should end with `35 passed, 0 failed`.

## Example API requests

The responses below are real output, shortened where marked with `...`.

Register a user and sign in:

```sh
curl -s -X POST http://localhost:9004/register -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery staple","name":"Ada Lovelace"}'
```

```json
{"id":"db687961-3799-4159-9e30-86cff8746437","tenant_id":"9276cb35-...","email":"ada@example.com","name":"Ada Lovelace","status":"active","email_verified":false,"created_at":"2026-11-23T15:13:52.858Z","updated_at":"2026-11-23T15:13:52.858Z"}
```

```sh
curl -s -X POST http://localhost:9004/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery staple"}'
```

```json
{"access_token":"eyJhbGciOiJSU...","token_type":"Bearer","expires_in":60,"refresh_token":"chr_Bj2P64mE...","refresh_expires_in":2591999,"session_id":"aae57efd-...","user":{"id":"db687961-...","email":"ada@example.com", ...}}
```

Keep the two tokens in shell variables for the next requests:

```sh
ACCESS='eyJhbGciOiJSU...'     # access_token from the login response
REFRESH='chr_Bj2P64mE...'     # refresh_token from the login response
```

Call a protected endpoint. The token is verified inside this application:

```sh
curl -s http://localhost:9004/me -H "Authorization: Bearer $ACCESS"
```

```json
{"sub":"db687961-3799-4159-9e30-86cff8746437","email":"ada@example.com","roles":[],"permissions":[]}
```

Without a token, or with a broken one (both `401`):

```sh
curl -s http://localhost:9004/me
curl -s http://localhost:9004/me -H 'Authorization: Bearer nope'
```

```json
{"error":{"code":"missing_token","message":"a bearer access token is required"}}
{"error":{"code":"invalid_token","message":"the access token is invalid"}}
```

A new user has no roles, so the notes are off limits (`403`):

```sh
curl -s http://localhost:9004/notes -H "Authorization: Bearer $ACCESS"
```

```json
{"error":{"code":"forbidden","message":"you do not have permission to perform this action"}}
```

Grant the `editor` role with Chabi's admin API (see [Troubleshooting](#troubleshooting)
for the command), then exchange the refresh token so the new access token carries the
role. Access tokens last 60 seconds in the example setup, so you will use this often:

```sh
curl -s -X POST http://localhost:9004/refresh -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"
```

```json
{"access_token":"eyJhbGciOiJSU...","token_type":"Bearer","expires_in":60,"refresh_token":"chr_...","refresh_expires_in":2591999,"session_id":"aae57efd-..."}
```

A refresh token works once. Store the new `access_token` and `refresh_token` from
every refresh response; sending an old refresh token again revokes the session
(`401 refresh_token_reused`).

With the role in the token:

```sh
curl -s http://localhost:9004/notes -H "Authorization: Bearer $ACCESS"
curl -s -X POST http://localhost:9004/notes -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' -d '{"text":"buy milk"}'
curl -s http://localhost:9004/reports -H "Authorization: Bearer $ACCESS"
```

```json
{"notes":[{"text":"Welcome to Chabi","author":"system"}]}
{"text":"buy milk","author":"ada@example.com"}
{"total_notes":2}
```

`/me/live` asks Chabi instead of trusting the token, so it shows roles as they are now:

```sh
curl -s http://localhost:9004/me/live -H "Authorization: Bearer $ACCESS"
```

```json
{"sub":"db687961-3799-4159-9e30-86cff8746437","email":"ada@example.com","roles":["editor"],"permissions":["notes:read","notes:write"]}
```

Sign out (`204`, empty body). After that `/me/live` refuses the access token at once,
while `/me` keeps accepting it until it expires:

```sh
curl -s -i -X POST http://localhost:9004/logout -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH\"}"
curl -s http://localhost:9004/me/live -H "Authorization: Bearer $ACCESS"
```

```
HTTP/1.1 204 No Content

{"error":{"code":"invalid_token","message":"the access token is no longer active"}}
```

Errors from Chabi keep their status and code:

```sh
curl -s -X POST http://localhost:9004/login -H 'Content-Type: application/json' \
  -d '{"email":"ada@example.com","password":"wrong"}'
curl -s -X POST http://localhost:9004/register -H 'Content-Type: application/json' \
  -d '{"email":"zz@example.com","password":"x"}'
```

```json
{"error":{"code":"invalid_credentials","message":"invalid email or password"}}
{"error":{"code":"validation_failed","message":"request validation failed","details":{"password":"must be at least 8 characters"}}}
```

## How it works

**Calls that go to Chabi.** `/register`, `/login`, `/refresh` and `/logout` are
forwarded to `POST /api/v1/auth/...` on Chabi with HTTP Basic authentication
(`client_id:client_secret`). Chabi answers with an envelope, `{"data": ..., "meta": ...}`
or `{"error": ..., "meta": ...}`; the example returns the `data` object on success and
`{"error": ...}` with Chabi's status on failure. `/me/live` calls
`POST /api/v1/auth/introspect` and answers `401 invalid_token` when Chabi reports
`"active": false`.

**Checks done locally.** `/me`, `/notes` and `/reports` never call Chabi per request.
`chabi.verify_token` fetches Chabi's public keys once from
`/.well-known/jwks.json` (cached by `jwt.PyJWKClient`) and then checks, for every
request: the algorithm is `CHABI_ACCESS_TOKEN_ALG`, the signature is valid, `exp` is in the future, `iss`
equals `CHABI_ISSUER`, `aud` equals `CHABI_CLIENT_ID` and `token_use` equals `access`
(an OIDC ID token has the same issuer and audience, and is not an API credential). A token that fails only
the expiry check gets `401 token_expired`, which tells the client to refresh; anything
else gets `401 invalid_token`. The roles and permissions inside the verified token then
decide the `403`: `require_permission` needs every permission it lists, `require_role`
needs any one of the roles it lists.

**In FastAPI terms.** Authentication and authorization are dependencies:

```python
@app.get("/me")
def me(claims: CurrentClaims): ...

@app.get("/notes", dependencies=[Depends(require_permission("notes:read"))])
def list_notes(): ...

@app.get("/reports", dependencies=[Depends(require_role("editor"))])
def reports(): ...
```

FastAPI's defaults for errors are `422` and `{"detail": ...}`. The exception handlers
in `main.py` replace them so every error is `{"error": {"code", "message"}}`, and a
request body that does not match its model is `400 validation_failed`.

**The client secret stays on the server.** It lets its holder act as your application
towards Chabi. Never put it in browser JavaScript, a mobile app or a public repository.
The browser talks to this API; only this API talks to Chabi with the secret.

## Troubleshooting

When a token is rejected, the server log states the reason
(`access token rejected: ...`). The HTTP response deliberately does not.

| Symptom | Likely cause and fix |
|---|---|
| The server exits with `CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required` | `examples/.env` is missing or was not loaded into this shell. Run `examples/setup.sh` once, then `set -a; . examples/.env; set +a` in the shell that starts the server. |
| Every token gets `401 invalid_token`; the log says `Invalid issuer` | `CHABI_ISSUER` does not equal the `iss` claim. It must be exactly the issuer Chabi is configured with (scheme, host, port, no trailing slash). This is common when the example reaches Chabi on an internal address: keep `CHABI_URL` internal and set `CHABI_ISSUER` to the public one. |
| `401 invalid_token`; the log says `Audience doesn't match` | The token was issued to a different application. `CHABI_CLIENT_ID` must be the client ID of the application the user signed in through. |
| `401 invalid_token` on `/me` and `502 identity_unavailable` on `/login` or `/me/live` | Chabi is not reachable at `CHABI_URL`. Check with `curl $CHABI_URL/.well-known/jwks.json`. Without the keys no token can be verified, so local verification fails as well until they have been fetched once. |
| `401 token_expired` on a token you just received, or expired tokens accepted for a while | The clocks of this machine and the Chabi host disagree. Synchronise both (NTP). If a small skew cannot be avoided, pass `leeway=<seconds>` to `jwt.decode` in `chabi.py`. |
| `401 token_expired` after a minute | Expected: the example setup issues 60-second access tokens. Call `/refresh`. |
| `403 forbidden` on `/notes` or `/reports` | The user has no role yet. Grant one (below), then call `/refresh`: roles are copied into the access token when it is issued, so the old token still lacks them. |
| `401 invalid_client` from `/login` | `CHABI_CLIENT_SECRET` is wrong, for example after rotating the secret or re-running `setup.sh` without reloading `.env`. |

### Granting a role

Roles are assigned in Chabi, with the admin key, not through this example. With
`examples/.env` loaded and the user's `id` from the `/register` response:

```sh
USER_ID=db687961-3799-4159-9e30-86cff8746437
curl -s -i -X PUT \
  "$CHABI_URL/api/v1/tenants/$CHABI_TENANT_ID/users/$USER_ID/roles/$CHABI_EDITOR_ROLE_ID" \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY"
```

```
HTTP/1.1 204 No Content
```

`CHABI_READER_ROLE_ID` grants `notes:read` only; `CHABI_EDITOR_ROLE_ID` grants the
`editor` role with `notes:read` and `notes:write`. Then call `/refresh` (or sign in
again) to get an access token that contains the new role.
