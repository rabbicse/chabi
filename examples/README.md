# Chabi integration examples

Each directory here is a small, runnable application that uses Chabi for sign-in and
access control. Most are the same application — a notes API — written idiomatically in
different languages, so you can read the one closest to your stack. There are also
[mobile apps](#mobile-apps) for Android, iOS and Flutter.

None of them needs Go. Chabi is reached over HTTP; the only thing an application has
to do in its own language is call a few REST endpoints and verify a signed JWT.

**New to Chabi? Start with [`quickstart`](quickstart).** One small file per language
(Node.js, Go, Java, C#, Python and Ruby) with no packages to install: it signs a user up
and in and calls Chabi with the token, in about a minute. The
[README quick start](../README.md#quick-start) shows how to start Chabi for it.

**Building a web app?** Start with [`fullstack`](fullstack): seven stacks (Next.js with Go, Java, .NET
or Python; Vite, Angular and htmx with Go), each a backend for frontend that keeps tokens
out of the browser entirely, compared in [docs/examples/fullstack.md](../docs/examples/fullstack.md). It has its own setup (`fullstack/configure.sh`) and its own end-to-end checks
(`fullstack/verify.py`); the walkthrough is in
[docs/getting-started.md](../docs/getting-started.md).

| Example | Stack | Port |
|---|---|---|
| [`quickstart`](quickstart) | One dependency-free file each in Node.js, Go, Java, C#, Python and Ruby: sign up, sign in, call the API | – |
| [`fullstack`](fullstack) | Next.js (React) BFF + Go API, httpOnly sessions, roles | 3000 (web), 9020 (API) |
| [`fullstack/nextjs-java`](fullstack/nextjs-java) | Next.js + Java (Spring Boot) BFF, REST, GraphQL or gRPC to Chabi | 3001 (web), 9021 (API) |
| [`fullstack/nextjs-dotnet`](fullstack/nextjs-dotnet) | Next.js + .NET 10 BFF, REST, GraphQL or gRPC to Chabi | 3002 (web), 9022 (API) |
| [`fullstack/nextjs-python`](fullstack/nextjs-python) | Next.js + Python (FastAPI) BFF, REST, GraphQL or gRPC to Chabi | 3003 (web), 9023 (API) |
| [`fullstack/vite-go`](fullstack/vite-go) | React + Vite served by a Go BFF, REST, GraphQL or gRPC to Chabi | 3004 |
| [`fullstack/angular-go`](fullstack/angular-go) | Angular served by a Go BFF, REST, GraphQL or gRPC to Chabi | 3005 |
| [`fullstack/go-htmx`](fullstack/go-htmx) | Go templates + htmx, one Go program, REST, GraphQL or gRPC to Chabi | 3006 |
| [`admin-console`](admin-console) | Tenant admin console (an example, not a released product): React + Go BFF, signed in as a tenant administrator | 3010 |
| [`sso`](sso) | Single sign-on (not ready): a sign-in app and two web apps, Go; and an [API walk-through](sso/api) with no browser, Python | 4000, 4001, 4002 |
| [`golang/standard-library`](golang/standard-library) | Go `net/http` + `guard` package | 9001 |
| [`golang/gin`](golang/gin) | Go + Gin + `chabigin` adapter | 9002 |
| [`golang/pkce`](golang/pkce) | Go client: authorization code flow with PKCE, as a public app | – |
| [`javascript/express`](javascript/express) | JavaScript (Node.js) + Express, no build step | 9010 |
| [`typescript/express`](typescript/express) | TypeScript + Express | 9003 |
| [`typescript/node-fetch`](typescript/node-fetch) | TypeScript script, no framework | – |
| [`python/fastapi`](python/fastapi) | Python + FastAPI | 9004 |
| [`python/flask`](python/flask) | Python + Flask | 9005 |
| [`java/spring-boot`](java/spring-boot) | Java + Spring Boot | 9006 |
| [`java/plain-java`](java/plain-java) | Java 17 standard library only | – |
| [`dotnet/aspnet-core`](dotnet/aspnet-core) | C# + ASP.NET Core on .NET 10 | 9007 |
| [`php/laravel`](php/laravel) | PHP + Laravel | 9009 |
| [`ruby/sinatra`](ruby/sinatra) | Ruby + Sinatra | 9012 |
| [`kotlin/android`](kotlin/android) | Android app: Kotlin + Jetpack Compose | – |
| [`swift/ios`](swift/ios) | iOS app: Swift + SwiftUI | – |
| [`dart/flutter`](dart/flutter) | Android and iOS app: Flutter | – |

The examples with a port in the 9000s, apart from `fullstack`, are APIs that follow the
contract below and forward a login form to Chabi. `golang/pkce` and the mobile apps show
the other way to sign in, for clients without a secret: the authorization code flow with
PKCE.

## Mobile apps

The three apps do the same things: create an account, sign in, show the profile, refresh
tokens and sign out. They use their own screens and the **public** application that
`setup.sh` creates (`CHABI_PKCE_CLIENT_ID` in `examples/.env`). **Never put
`CHABI_CLIENT_SECRET` or `CHABI_ADMIN_KEY` in a mobile app.**

All three keep the refresh token in the platform's secure storage and the access token
in memory. They never run two refreshes at once, because Chabi revokes a session if its
refresh token is used twice. Their tests can run against a live Chabi without an
emulator; see each README.

## What happens where

```mermaid
sequenceDiagram
    participant B as Browser / mobile app
    participant A as Your application (example)
    participant K as Chabi

    B->>A: POST /login {email, password}
    A->>K: POST /api/v1/auth/login + client_id:client_secret
    K-->>A: access_token (JWT), refresh_token
    A-->>B: tokens
    Note over A,K: once, then cached
    A->>K: GET /.well-known/jwks.json
    B->>A: GET /notes + Bearer access_token
    A->>A: verify signature, exp, iss, aud; check permission
    A-->>B: 200 notes
```

**Against Chabi** (your server calls it, with the client secret): register, login,
refresh, logout, introspection. Roles and permissions are managed there too.

**Inside your application** (no call to Chabi per request): verifying the access token
and deciding whether its roles and permissions allow the request.

The client secret stays on your server. A browser or mobile app never sees it; if you
have no server at all, register a `public` application instead and call Chabi from the
browser with the `client_id` only (see [docs/integration.md](../docs/integration.md)).

## Run an example

1. **Start Chabi** (any of the ways in the main [README](../README.md)), for example:

   ```sh
   export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
   docker compose up -d        # or run the chabi binary
   ```

2. **Create the tenant, application, roles and permissions** the examples use:

   ```sh
   CHABI_URL=http://localhost:8080 ./examples/setup.sh
   ```

   This writes `examples/.env` with the application's `client_id` and `client_secret`.
   To use an application you created yourself instead, copy
   [`examples/.env.example`](.env.example) to `examples/.env` and fill it in.
   Every example reads its settings from the environment, so load that file first:

   ```sh
   set -a; . examples/.env; set +a
   ```

3. **Start an example** by following the README in its directory.

4. **Check it** with the shared verification script (Python 3, no packages needed):

   ```sh
   python3 examples/verify.py http://localhost:9001
   ```

   It registers a user, signs in, calls protected endpoints, grants roles, refreshes,
   waits for a token to expire, logs out and replays a refresh token — 37 checks while passkeys
   are off, the default. It applies
   to the API examples; `golang/pkce` checks itself, and the mobile apps have their own
   tests. Add
   `--skip-expiry` to skip the 60-second wait.

## Configuration

| Variable | Meaning |
|---|---|
| `CHABI_URL` | Where the example reaches Chabi (API calls and JWKS). |
| `CHABI_ISSUER` | The `iss` value to require in tokens. Equals Chabi's `CHABI_ISSUER`; defaults to `CHABI_URL`. They differ when the example reaches Chabi on an internal address, such as from inside a container. |
| `CHABI_ACCESS_TOKEN_ALG` | The only signing algorithm to accept: `RS256`, `RS384` or `RS512` (the default). Must equal Chabi's own setting. Examples that verify tokens refuse any other value. The Go examples do not read it: `guard` accepts all three, each only with a key published for it. |
| `CHABI_CLIENT_ID` | The application's client ID. Also the `aud` value to require in tokens. |
| `CHABI_CLIENT_SECRET` | The application's secret. Server-side only. |
| `PORT` | Port the example listens on. |

## The contract every server example implements

| Endpoint | Auth | Behaviour |
|---|---|---|
| `GET /public` | none | `200` |
| `POST /register` `{email, password, name}` | none | Forwards to Chabi. `201` with the user. |
| `POST /login` `{email, password}` | none | Forwards to Chabi. `200` with `access_token`, `refresh_token`, `expires_in`. |
| `POST /refresh` `{refresh_token}` | none | Forwards to Chabi. `200` with new tokens. |
| `POST /logout` `{refresh_token}` | none | Forwards to Chabi. `204`. |
| `GET /me` | access token, verified **locally** | `200` `{sub, email, roles, permissions}` from the token. |
| `GET /me/live` | access token, verified by **introspection** | Same shape, from Chabi's live state. |
| `GET /notes` | permission `notes:read` | `200` |
| `POST /notes` `{text}` | permission `notes:write` | `201` |
| `GET /reports` | role `editor` | `200` |

Errors are `{"error": {"code": "...", "message": "..."}}`. Chabi's own error codes are
passed through unchanged; the examples add `missing_token`, `invalid_token`,
`token_expired` (all `401`) and `forbidden` (`403`).

[`sdk/go/internal/contract/main.go`](../sdk/go/internal/contract/main.go) is the same contract
written with the Go SDK (new, not independently reviewed, not published yet).

[`sdk/typescript/sdk/contract/server.mjs`](../sdk/typescript/sdk/contract/server.mjs) is the
same contract written with the TypeScript SDK (new, not independently reviewed, not published).

[`sdk/python/sdk/contract/server.py`](../sdk/python/sdk/contract/server.py) is the same
contract written with the Python SDK (new, not independently reviewed, not published).

## Verifying a token correctly

Whatever library you use, all six checks are required:

1. The algorithm is the one your Chabi signs access tokens with (**RS512** by default,
   see `CHABI_ACCESS_TOKEN_ALG`) — pin it; never accept the algorithm named by the token.
2. The **signature** verifies against the key from the JWKS whose `kid` matches.
3. **`exp`** is in the future.
4. **`iss`** equals your Chabi issuer.
5. **`aud`** equals your application's `client_id`.
6. **`token_use`** equals `"access"`.

Skipping the audience check is the most common mistake: without it, a token issued to
any other application on the same Chabi is accepted by yours.

The `token_use` check is the one a JWT library will not do for you. An OIDC ID token
(`token_use: "id"`) has the same issuer and audience as an access token, and Chabi can
sign both with the same algorithm and key. The first five checks then all pass. It says who signed in; it is not a
credential for your API. Refuse any token whose `token_use` is missing or not `"access"`.

## Local verification or introspection?

| | Local JWT verification | Introspection |
|---|---|---|
| Network call per request | No | Yes |
| Works while Chabi is down | Yes (with cached keys) | No |
| Sees logout / disabled user | Only when the token expires | Immediately |
| Sees role changes | On the next refresh | Immediately |

Verify locally by default and keep access tokens short-lived. Use introspection for
the few operations where acting on a just-revoked session would be unacceptable —
payments, changing credentials, administrative actions. `/me` and `/me/live` in each
example show the two side by side, and `verify.py` demonstrates the difference after
logout.
