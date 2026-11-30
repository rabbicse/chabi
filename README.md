<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo-light.svg" alt="CHABI (চাবি) — One Key. Every Identity." width="440">
  </picture>
</p>

<h1 align="center">CHABI (চাবি)</h1>

<h3 align="center">One Key. Every Identity.</h3>

<p align="center">
  A developer-first, Go-native identity and authentication platform<br>
  for applications in every language and framework.
</p>

<p align="center">
  Self-hosted · API only · REST, GraphQL and gRPC from one Go binary · OAuth 2.0, JWT and OpenID Connect
</p>

<p align="center">
  <a href="https://github.com/rabbicse/chabi/releases"><img src="https://img.shields.io/github/v/release/rabbicse/chabi?include_prereleases&sort=semver&label=release" alt="Latest release"></a>
  <a href="https://github.com/rabbicse/chabi/actions/workflows/ci.yml"><img src="https://github.com/rabbicse/chabi/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/rabbicse/chabi" alt="License: GPL-3.0"></a>
  <a href="src/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/rabbicse/chabi?filename=src%2Fgo.mod&logo=go&logoColor=white" alt="Go version"></a>
  <a href="https://github.com/rabbicse/chabi/pkgs/container/chabi"><img src="https://img.shields.io/badge/container-ghcr.io-2496ED?logo=docker&logoColor=white" alt="Container image"></a>
  <a href="https://github.com/rabbicse/chabi/stargazers"><img src="https://img.shields.io/github/stars/rabbicse/chabi?style=flat&logo=github" alt="GitHub stars"></a>
</p>

<p align="center">
  <a href="#try-it-in-one-minute">Try it</a>
  &nbsp;·&nbsp; <a href="docs/getting-started.md">Getting started</a>
  &nbsp;·&nbsp; <a href="examples/fullstack">Full-stack example</a>
  &nbsp;·&nbsp; <a href="docs/integration.md">Integration guide</a>
  &nbsp;·&nbsp; <a href="src/api/openapi.yaml">REST reference</a>
  &nbsp;·&nbsp; <a href="docs/graphql.md">GraphQL</a>
  &nbsp;·&nbsp; <a href="docs/grpc.md">gRPC</a>
  &nbsp;·&nbsp; <a href="examples/">Examples</a>
</p>

---

*চাবি (chabi) is Bangla for "key". Upgrading from a version before 0.3.0?
See the [upgrade guide](docs/migrating-from-keyora.md).*

Most identity servers want to own your sign-in. They send your users to a hosted login
page and hand them back to your app afterwards. **Chabi does the opposite.** It serves
no pages, sets no cookies and never redirects a browser. Your web, mobile or desktop
app keeps its own sign-in screens, and Chabi is the engine behind them: it checks
passwords, issues and rotates tokens, and tells every one of your services who is
calling and what they may do.

Your applications call Chabi over **REST, GraphQL or gRPC**, whichever suits them.
Your services verify its tokens **locally**, without a network round trip per request.

It implements three open standards and nothing proprietary:

| Standard | What Chabi uses it for |
|---|---|
| [OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749) | Authorization code flow with PKCE, refresh tokens, client credentials |
| [JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519) | Signed access tokens (RS512 by default) any service can verify offline |
| [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) | ID tokens, userinfo and discovery on top of the OAuth flow |

> **Status: early (pre-release).** Everything described here is implemented and
> tested, but Chabi has not had an independent security audit and its API may change
> before 1.0. Single sign-on across applications, social login and multi-factor
> authentication are not built yet — see the [roadmap](docs/roadmap.md).

<p align="center"><strong>If Chabi is useful to you, a ⭐ on GitHub helps other developers find it.</strong></p>

## Contents

- [Try it in one minute](#try-it-in-one-minute)
- [Why CHABI](#why-chabi) · [Who it is for](#who-it-is-for) · [How it compares](#how-it-compares)
- [Features](#features) · [How it fits together](#how-it-fits-together) · [Technology](#technology)
- [**Getting started guide**](docs/getting-started.md): pick your architecture, run a
  complete Next.js + Go app on Chabi, then build your own
- [API walkthrough](#getting-started): eleven `curl` steps from nothing to a protected API
- [Apps without a secret: authorization code with PKCE](#apps-without-a-secret-authorization-code-with-pkce)
- [One core, three APIs: REST, GraphQL, gRPC](#one-core-three-apis-rest-graphql-grpc)
- [Examples in your language](#examples-in-your-language)
- [Security principles](#security-principles) · [Going to production](#going-to-production)
- [Configuration](#configuration) · [Documentation](#documentation) · [Roadmap](#roadmap) · [Development](#development)
- [Background](#background) · [Community and support](#community-and-support) · [Security](#security) · [License](#license)

## Try it in one minute

You need Docker, `curl`, `jq` and `openssl`. Paste this into a terminal. It starts
Chabi, creates a tenant and an application, signs a user up and in, and then uses
that one token over REST and GraphQL:

```sh
# 1. Start Chabi
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -e CHABI_ADMIN_KEY ghcr.io/rabbicse/chabi:latest
until curl -fs localhost:8080/readyz >/dev/null; do sleep 1; done
K=http://localhost:8080; JSON="Content-Type: application/json"; ADMIN="Authorization: Bearer $CHABI_ADMIN_KEY"

# 2. A tenant and an application
TENANT=$(curl -s $K/api/v1/tenants -H "$ADMIN" -H "$JSON" -d '{"slug":"acme","name":"Acme"}' | jq -r .data.id)
APP=$(curl -s $K/api/v1/tenants/$TENANT/applications -H "$ADMIN" -H "$JSON" -d '{"name":"web","type":"confidential"}')
CLIENT="$(jq -r .data.client_id <<<"$APP"):$(jq -r .data.client_secret <<<"$APP")"

# 3. Sign a user up and in: the requests your own forms would send
CREDS='{"email":"ada@example.com","password":"correct horse battery"}'
curl -s $K/api/v1/auth/register -u "$CLIENT" -H "$JSON" -d "$CREDS" >/dev/null
TOKEN=$(curl -s $K/api/v1/auth/login -u "$CLIENT" -H "$JSON" -d "$CREDS" | jq -r .data.access_token)

# 4. One token, every API
curl -s $K/api/v1/users/me -H "Authorization: Bearer $TOKEN" | jq -c '.data | {email, status}'
curl -s $K/graphql -H "Authorization: Bearer $TOKEN" -H "$JSON" -d '{"query":"{ me { user { email status } } }"}'
```

Output:

```
{"email":"ada@example.com","status":"active"}
{"data":{"me":{"user":{"email":"ada@example.com","status":"active"}}}}
```

The same token works over gRPC too (here with [grpcurl](https://github.com/fullstorydev/grpcurl)):

```sh
grpcurl -plaintext -H "authorization: Bearer $TOKEN" localhost:9090 chabi.v1.AccountService/GetMe
```
```json
{ "user": { "id": "dfb4f587-…", "tenantId": "000598dc-…", "email": "ada@example.com", "status": "active", … } }
```

Clean up with `docker rm -f chabi`. The [step-by-step guide](#getting-started)
explains every call, and adds roles, permissions, refresh and sign-out.

## Why CHABI

- **Your UI, not ours.** Chabi is API only. There is no login page to theme and no
  browser redirect to debug. A native mobile sign-in, a single-page app and a
  command-line tool all use the same two or three JSON calls.
- **One core, three APIs.** REST, GraphQL and gRPC are thin layers over one identity
  core. They accept the same credentials and return the same error codes, and a token
  issued through one works on all three.
- **No call to Chabi per request.** Access tokens are RSA-signed JWTs that carry the
  user's roles and permissions. Your services fetch the public keys once and decide
  locally.
- **Small enough to read.** The core uses only the Go standard library, and a build
  check keeps it that way. It ships as one static binary or a small distroless image,
  with SQLite built in and PostgreSQL when you need it.
- **Secure by design.** No login page, cookies or redirects to attack; RSA signatures only;
  PKCE mandatory; refresh tokens rotate and detect theft; breached passwords refused;
  secrets stored only as hashes and signing keys encrypted at rest on request; tenants
  cannot see each other; the same checks guard all three APIs. Releases from
  0.3.0 on are signed and ship an SBOM. [What that protects against, and what it does not](docs/security.md#security-by-design).
- **Multi-tenant from day one.** Isolated tenants, each with its own users, roles and
  applications. One Chabi can serve every customer of a SaaS product.
- **Works with your stack.** A [full-stack Next.js + Go app](examples/fullstack) and
  examples in Go, JavaScript, TypeScript, Python, Java, .NET, PHP and Ruby, plus mobile
  apps for Android, iOS and Flutter. Nobody needs Go.

## Who it is for

- **Teams building their own apps** who want sign-in screens that look and behave like
  the rest of the product, including native mobile and desktop.
- **Microservice back ends** that need to authorise every request without a round
  trip to an auth server.
- **Multi-tenant SaaS products** that need one isolated space per customer.
- **gRPC and GraphQL shops** that want authentication in the protocol they already
  use, not a REST-only side channel.
- **Self-hosters** who want their users' data on their own infrastructure, with no
  per-user pricing.

**When to choose something else.** Chabi signs in the users of *your own*
applications. If you need third-party apps to offer "Sign in with *your company*",
you need a hosted consent screen, which Chabi deliberately does not have. Single
sign-on across applications, social login, multi-factor authentication and passkeys
are on the [roadmap](docs/roadmap.md) but not built yet.

## How it compares

|  | Typical identity server | Typical identity SaaS | **Chabi** |
|---|---|---|---|
| Sign-in screens | Its own hosted pages, themed | The vendor's pages or widgets | **Your app's own UI** |
| Browser redirects | Usually required | Usually required | **None** |
| Where user data lives | Your servers | The vendor's cloud | **Your servers** |
| APIs for your apps | Mostly REST | REST and vendor SDKs | **REST, GraphQL and gRPC** |
| What you run | A server with its own admin console | Nothing | **One ~23 MB binary or container** |
| Cost | Free or licensed | Usually per active user | **Free and open source (GPL-3.0)** |

## Features

<table>
<tr>
<td width="50%" valign="top">

**Identity**
- Registration, login, profile, password change
- Email verification and password reset
- Brute-force lockout, account disable, admin unlock

**Tokens and sessions**
- RS512 access tokens (RS256 or RS384 if you choose) with a JWKS endpoint
- Rotating refresh tokens with reuse detection
- Per-device sessions you can list and revoke
- Live token introspection

</td>
<td width="50%" valign="top">

**OAuth 2.0 and OpenID Connect**
- Authorization code flow with mandatory PKCE, API only
- Refresh-token and client-credentials grants
- ID tokens, userinfo, discovery

**Authorization and tenancy**
- Roles and permissions carried in the token
- Isolated tenants, many applications per tenant
- Confidential (server) and public (browser, mobile) applications

</td>
</tr>
<tr>
<td valign="top">

**APIs and storage**
- REST with an OpenAPI description
- GraphQL (`POST /graphql`) and gRPC with published `.proto` files
- In-memory, SQLite, or PostgreSQL (also through PgBouncer)
- Built-in migrations

</td>
<td valign="top">

**Operations**
- JSON logs, request IDs, Prometheus metrics, health probes
- Rate limiting, CORS, security headers
- Audit trail of every security event
- Graceful shutdown, non-root container

</td>
</tr>
</table>

## How it fits together

```mermaid
flowchart LR
    U[Users] --> A1
    U --> A2
    subgraph yours[Your applications — any language, your own UI]
        A1[Web or mobile app]
        A2[Backend service]
    end
    subgraph chabi[Chabi]
        REST[REST<br/>/api/v1]
        GQL[GraphQL<br/>/graphql]
        GRPC[gRPC<br/>:9090]
        SVC[Identity core<br/>auth · tokens · RBAC · tenants]
        ST[(In-memory · SQLite ·<br/>PostgreSQL)]
        REST --> SVC
        GQL --> SVC
        GRPC --> SVC
        SVC --> ST
    end
    A1 -- "sign in · refresh · sign out" --> REST
    A2 -- "or the same over GraphQL / gRPC" --> GQL
    A2 -. "fetch public keys once,<br/>verify tokens locally" .-> REST
    Admin[Administrator] -- "tenants · apps · users · roles" --> REST
```

1. Your application collects the user's email and password in its own interface and
   sends them to Chabi.
2. Chabi answers with a short-lived **access token** (a signed JWT) and a
   **refresh token**.
3. Your services verify the access token **locally** with Chabi's public keys, and
   read the user's roles and permissions from it. No call to Chabi per request.
4. When the access token expires, the application exchanges the refresh token for a
   new pair.

## Technology

| Layer | What it is |
|---|---|
| Language | Go. The core module builds with Go 1.24+ and uses only the standard library; a build check fails if it gains a dependency |
| HTTP | `net/http` and the standard `ServeMux`. No web framework; an optional [Gin adapter](src/adapters/gin) for Gin users |
| Tokens | RS256, RS384 and RS512 JWTs and a JWKS endpoint, implemented in [`src/jwt`](src/jwt) on the standard crypto packages |
| Passwords | PBKDF2-SHA256 (600,000 iterations by default), a built-in breached-password list |
| Storage | In-memory, SQLite (pure Go, no cgo) or PostgreSQL, directly or through PgBouncer; built-in migrations |
| Other APIs | GraphQL and gRPC, each in its own Go module so their dependencies never reach the core |
| Delivery | One static binary, or a distroless container image that runs as a non-root user |

The core keeps identity logic, storage and delivery apart: one service layer that
knows nothing about HTTP, one storage interface with a conformance suite every
backend must pass, and thin REST, GraphQL and gRPC layers on top. See
[architecture](docs/architecture.md).

## Getting started

> **New to Chabi?** The [getting started guide](docs/getting-started.md) runs a
> complete web app (Next.js front end, Go API, Chabi) in about ten minutes and
> explains how to build your own. The walkthrough below shows the raw API calls.

This walk-through takes you from nothing to an API that only signed-in users with the
right permission can call. Every command was run against a real Chabi; the responses
shown are what it returned, shortened where marked with `…`.

### Step 0 — Prerequisites

| You need | For |
|---|---|
| Docker, **or** Go 1.26+ | Running Chabi |
| `curl` | Calling the API |
| `jq` | Capturing IDs from responses in the commands below (optional, but the steps assume it) |
| `openssl` | Generating secrets |

### Step 1 — Start Chabi

Pick one way to run it. All three listen on port `8080` (REST and GraphQL).

**Option A — Docker Compose, from this repository** (SQLite inside the container):

```sh
git clone https://github.com/rabbicse/chabi.git && cd chabi
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"      # root management credential; keep it secret
docker compose -f deploy/docker-compose.sqlite.yml up -d --build
```

This also publishes gRPC on port `9090`. For PostgreSQL use the root
`docker-compose.yml` instead.

**Option B — the published container image:**

```sh
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
docker run -d --name chabi -p 8080:8080 -p 9090:9090 \
  -e CHABI_ADMIN_KEY -v chabi-data:/data ghcr.io/rabbicse/chabi:latest
```

Images are published for each release. Check the
[release notes](https://github.com/rabbicse/chabi/releases) for what a tag contains:
features in this README that are newer than the latest release need option A or C.

**Option C — build the binary from source:**

```sh
git clone https://github.com/rabbicse/chabi.git && cd chabi
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
make -C src build                                # writes src/bin/chabi
CHABI_GRPC_ADDR=:9090 ./src/bin/chabi serve    # SQLite in ./data; omit CHABI_GRPC_ADDR to leave gRPC off
```

On first start Chabi creates its database schema and its first signing key. Check
that it is ready:

```sh
curl http://localhost:8080/readyz
```
```json
{"database":"up","status":"ok","version":"v0.2.0"}
```

The rest of the guide uses this variable:

```sh
export CHABI=http://localhost:8080
```

### Step 2 — Create a tenant

A **tenant** is an isolated space with its own users, roles and applications —
typically one per customer organisation or per product. Tenants are created with the
root admin key.

```sh
curl -s -X POST $CHABI/api/v1/tenants \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"slug": "acme", "name": "Acme Inc."}' | tee tenant.json
export TENANT_ID=$(jq -r .data.id tenant.json)
```
```json
{"data":{"id":"1510aeaa-6e73-4c6b-8f81-5dbec3347d03","slug":"acme","name":"Acme Inc.","status":"active",
 "created_at":"2026-11-28T02:13:32.542Z","updated_at":"2026-11-28T02:13:32.542Z"},
 "meta":{"request_id":"bd339a29-0ac4-49ea-ad55-bcffa51bc100"}}
```

Every response has this shape: `data` on success or `error` on failure, and `meta`
with a request ID that also appears in Chabi's logs.

### Step 3 — Register your application

An **application** is anything that signs users in through Chabi. A server-side
application is **confidential**: it gets a client secret.

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/applications \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders-api", "type": "confidential"}' | tee app.json
export CLIENT_ID=$(jq -r .data.client_id app.json)
export CLIENT_SECRET=$(jq -r .data.client_secret app.json)
```
```json
{"data":{"id":"1bc24f5a-…","tenant_id":"1510aeaa-…","name":"orders-api","type":"confidential",
 "client_id":"app_bf32c006cf404d24964fcd21334e18a7","redirect_uris":[],"allowed_origins":[],
 "access_token_ttl_seconds":900,"refresh_token_ttl_seconds":2592000,"status":"active",…,
 "client_secret":"chs_dHt7YivsxWDrn6ZTHdxFBIexIsRyX_29lcSk8_lRuHE"},"meta":{…}}
```

> The client secret is shown **once**. Chabi stores only its hash. Keep it on your
> server; never put it in browser or mobile code. If it leaks, rotate it with
> `POST /api/v1/tenants/{tenant_id}/applications/{id}/rotate-secret`.

### Step 4 — Define permissions and roles

A **permission** is a capability your API checks, such as `orders:read`. A **role**
bundles permissions and is what you assign to users.

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/permissions \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders:read", "description": "View orders"}'
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/permissions \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders:write", "description": "Create and change orders"}'

curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/roles \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "clerk", "description": "Handles orders", "permissions": ["orders:read", "orders:write"]}' | tee role.json
export ROLE_ID=$(jq -r .data.id role.json)
```
```json
{"data":{"id":"d29a438e-1605-4b03-b05c-28b077f40acc","tenant_id":"1510aeaa-…","name":"clerk",
 "description":"Handles orders","permissions":["orders:read","orders:write"],…},"meta":{…}}
```

Every new tenant also has an `admin` role. A user holding it can manage that tenant
through the same API with their own access token, without the root admin key.

### Step 5 — Register a user

Your application's sign-up form sends the details to Chabi, authenticating with the
application's credentials (HTTP Basic here):

```sh
curl -s -X POST $CHABI/api/v1/auth/register -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"email": "ada@example.com", "password": "correct horse battery", "name": "Ada Lovelace"}' | tee user.json
export USER_ID=$(jq -r .data.id user.json)
```
```json
{"data":{"id":"96672c3e-a329-43fd-9066-1a8d807714da","tenant_id":"1510aeaa-…","email":"ada@example.com",
 "name":"Ada Lovelace","status":"active","email_verified":false,…},"meta":{…}}
```

The password is hashed with PBKDF2-SHA256 (600,000 iterations by default) and never
stored or logged in plain text.

### Step 6 — Give the user a role

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X PUT \
  $CHABI/api/v1/tenants/$TENANT_ID/users/$USER_ID/roles/$ROLE_ID \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY"
```
```
204
```

### Step 7 — Sign the user in

Your application's sign-in form sends the email and password to Chabi:

```sh
curl -s -X POST $CHABI/api/v1/auth/login -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"email": "ada@example.com", "password": "correct horse battery"}' | tee login.json
export ACCESS_TOKEN=$(jq -r .data.access_token login.json)
export REFRESH_TOKEN=$(jq -r .data.refresh_token login.json)
```
```json
{"data":{"access_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjIwMjYxMTI4VDAyMTMxNVoifQ.eyJpc3Mi…",
 "token_type":"Bearer","expires_in":900,"refresh_token":"chr_nXTtz5q00SVd6BEQz8qgNVPxsws0kpHkqUqC9lqQeA8",
 "refresh_expires_in":2592000,"session_id":"111640b1-80fb-40f9-a5e5-88aec588773b",
 "user":{"id":"96672c3e-…","email":"ada@example.com","name":"Ada Lovelace",…}},"meta":{…}}
```

The access token is a JWT. Its payload carries everything your API needs to decide:

```json
{"iss":"http://localhost:8080","sub":"96672c3e-a329-43fd-9066-1a8d807714da",
 "aud":"app_bf32c006cf404d24964fcd21334e18a7","exp":1795832912,"nbf":1795832012,"iat":1795832012,
 "jti":"5c73af2a-…","sid":"111640b1-…","tid":"1510aeaa-…","client_id":"app_bf32c006cf404d24964fcd21334e18a7",
 "email":"ada@example.com","roles":["clerk"],"permissions":["orders:read","orders:write"],"token_use":"access"}
```

A wrong password answers `401` with `"code":"invalid_credentials"` — the same answer
as an unknown email, so the response does not reveal which accounts exist. After five
consecutive failures the account is locked for 15 minutes.

### Step 8 — Protect your own API

Your service verifies the access token **itself** — signature, expiry, issuer,
audience — using Chabi's public keys from `/.well-known/jwks.json`, then checks the
permission. In Go, with the dependency-free [`guard`](src/guard) package:

```go
g, err := guard.New(guard.Config{
    Issuer:   "http://localhost:8080",        // Chabi's CHABI_ISSUER
    Audience: os.Getenv("CHABI_CLIENT_ID"),  // accept only tokens issued to this application
})
if err != nil {
    log.Fatal(err)
}

mux.Handle("GET /orders",
    g.Middleware(guard.RequirePermission("orders:read")(http.HandlerFunc(listOrders))))
```

In any other language, use a standard JWT library and check five things: the
signature against the JWKS (RS512, or your `CHABI_ACCESS_TOKEN_ALG`), `exp`, `iss`, `aud` (your client ID) and
`token_use == "access"`. The [examples](#examples-in-your-language) show exactly that
for each language. To read the signed-in user's own profile from Chabi:

```sh
curl -s $CHABI/api/v1/users/me -H "Authorization: Bearer $ACCESS_TOKEN"
```
```json
{"data":{"id":"96672c3e-…","email":"ada@example.com","name":"Ada Lovelace","status":"active",…,
 "roles":["clerk"],"permissions":["orders:read","orders:write"]},"meta":{…}}
```

### Step 9 — Refresh the session

Access tokens are short-lived (15 minutes by default). Before one expires, exchange the
refresh token for a new pair:

```sh
curl -s -X POST $CHABI/api/v1/auth/refresh -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "Content-Type: application/json" -d "{\"refresh_token\": \"$REFRESH_TOKEN\"}" | tee refresh.json
```
```json
{"data":{"access_token":"eyJhbGciOiJSUzI1NiIs…","token_type":"Bearer","expires_in":900,
 "refresh_token":"chr_ySzMFJMNlxz_x8V2JwxKiDJFkeBOcfL-xf2r-MUI7_Q","refresh_expires_in":2591999,
 "session_id":"111640b1-80fb-40f9-a5e5-88aec588773b"},"meta":{…}}
```

**Store the new refresh token and discard the old one.** Each refresh token works
exactly once. Presenting a used one is treated as theft: Chabi revokes the whole
session.

```json
{"error":{"code":"refresh_token_reused","message":"refresh token was already used; the session has been revoked"},"meta":{…}}
```

Roles changed in step 6 appear in the next token, after the next refresh or sign-in.

### Step 10 — Sign out

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $CHABI/api/v1/auth/logout \
  -u "$CLIENT_ID:$CLIENT_SECRET" -H "Content-Type: application/json" \
  -d "{\"refresh_token\": \"$(jq -r .data.refresh_token refresh.json)\"}"
```
```
204
```

The session is revoked and its refresh token stops working. Access tokens already
issued stay valid until they expire, because services verify them offline; where
instant revocation matters, check them with `POST /api/v1/auth/introspect`.

### Step 11 — Where to go next

- A browser, mobile or desktop app that cannot keep a secret →
  [authorization code with PKCE](#apps-without-a-secret-authorization-code-with-pkce).
- The same steps over GraphQL or gRPC → [one core, three APIs](#one-core-three-apis-rest-graphql-grpc).
- Email verification, password reset, sessions, tenant administrators →
  [docs/authentication.md](docs/authentication.md) and [docs/authorization.md](docs/authorization.md).
- A runnable application in your language → [examples](#examples-in-your-language).

## Apps without a secret: authorization code with PKCE

Single-page, mobile and desktop apps cannot keep a client secret, because anyone can
read their code. They register as **public** applications and use the OAuth 2.0
authorization code flow with PKCE. With Chabi it is two API calls; nothing is
rendered and no browser is redirected.

**1. Register a public application** with the redirect URI the code will be bound to
(it is never visited; a private-use scheme makes that clear):

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/applications \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders-mobile", "type": "public", "redirect_uris": ["com.acme.orders:/callback"]}' | tee mobile.json
export MOBILE_CLIENT_ID=$(jq -r .data.client_id mobile.json)
```

A single-page app also lists its origin in `allowed_origins`, for example
`["https://app.acme.com"]`; Chabi refuses browser calls from any other origin.

**2. Create a code verifier and its challenge** in the app, fresh for every sign-in.
The verifier never leaves the app; only its SHA-256 is sent.

```sh
CODE_VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')
```

**3. Request an authorization code** with the user's credentials:

```sh
curl -s -X POST $CHABI/api/v1/oauth/authorize -H "Content-Type: application/json" -d "{
  \"client_id\": \"$MOBILE_CLIENT_ID\", \"redirect_uri\": \"com.acme.orders:/callback\",
  \"state\": \"xyzABC123\", \"scope\": \"openid email profile\",
  \"code_challenge\": \"$CODE_CHALLENGE\", \"code_challenge_method\": \"S256\",
  \"email\": \"ada@example.com\", \"password\": \"correct horse battery\"}" | jq
```
```json
{
  "data": {
    "code": "chc_HUPCsrvSatuWlnqcXy7kcX5Y1gkA-stSAkIp_FtlVyU",
    "state": "xyzABC123",
    "redirect_uri": "com.acme.orders:/callback",
    "redirect_to": "com.acme.orders:/callback?code=chc_HUPCsrvSatuWlnqcXy7kcX5Y1gkA-stSAkIp_FtlVyU&iss=http%3A%2F%2Flocalhost%3A8080&state=xyzABC123",
    "expires_in": 60,
    "iss": "http://localhost:8080"
  },
  "meta": { "request_id": "0588e4c2-54fc-437f-9ec4-ede933f29202" }
}
```

Check that `state` is the value you sent and `iss` is your Chabi.

**4. Exchange the code within 60 seconds**, proving with the verifier that this app
started the flow:

```sh
curl -s $CHABI/api/v1/oauth/token \
  -d grant_type=authorization_code -d client_id=$MOBILE_CLIENT_ID \
  -d code=chc_HUPCsrvSatuWlnqcXy7kcX5Y1gkA-stSAkIp_FtlVyU \
  -d redirect_uri=com.acme.orders:/callback -d code_verifier=$CODE_VERIFIER
```
```json
{"access_token":"eyJhbGciOiJSUzI1NiIs…","token_type":"Bearer","expires_in":900,"refresh_token":"chr_BJF_bp8R…",
 "id_token":"eyJhbGciOiJSUzI1NiIs…","scope":"openid email profile","session_id":"44210bdf-4c5d-4a51-8b10-6d81d0d55fe6"}
```

The token endpoint uses the standard OAuth 2.0 format, so OAuth libraries can redeem
codes and refresh tokens. A code works once; presenting it again is refused and revokes
the session it opened. The `id_token` (from the `openid` scope) states who signed in;
it is **not** an API credential, and Chabi refuses it wherever an access token is
expected.

Complete clients are in [`examples/golang/pkce`](examples/golang/pkce) and the
[mobile examples](examples/README.md#mobile-apps); the details
are in [docs/authentication.md](docs/authentication.md#authorization-code-flow-with-pkce).

## One core, three APIs: REST, GraphQL, gRPC

Every operation of the REST API is also available over GraphQL and gRPC. All three run
on the same core, identify callers the same way, apply the same rate limits and return
the same error codes, so you can pick per client.

| | REST | GraphQL | gRPC |
|---|---|---|---|
| Endpoint | `http://host:8080/api/v1/…` | `POST http://host:8080/graphql` | `host:9090` (when `CHABI_GRPC_ADDR` is set) |
| Contract | [`api/openapi.yaml`](src/api/openapi.yaml) | [`schema.graphql`](src/transport/graphql/schema.graphql) | [`proto/chabi/v1`](src/transport/grpc/proto/chabi/v1) |
| Credentials | `Authorization` header | `Authorization` header | `authorization` metadata |
| Error code | `error.code` | `errors[].extensions.code` | `ErrorInfo.reason` |
| Guide | [docs/api.md](docs/api.md) | [docs/graphql.md](docs/graphql.md) | [docs/grpc.md](docs/grpc.md) |

**GraphQL** — the sign-in from step 7, then the user's profile:

```sh
curl -s $CHABI/graphql -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d '{"query":"mutation { login(email: \"ada@example.com\", password: \"correct horse battery\") { tokens { accessToken expiresIn refreshToken } user { id email } } }"}'
```
```json
{"data":{"login":{"tokens":{"accessToken":"eyJhbGciOiJSUzI1NiIs…","expiresIn":900,"refreshToken":"chr_…"},
 "user":{"id":"96672c3e-…","email":"ada@example.com"}}}}
```
```sh
curl -s $CHABI/graphql -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"query":"{ me { user { email name } roles permissions } }"}'
```
```json
{"data":{"me":{"user":{"email":"ada@example.com","name":"Ada Lovelace"},"roles":["clerk"],"permissions":["orders:read","orders:write"]}}}
```

Errors carry the REST code:

```json
{"errors":[{"message":"invalid email or password","path":["login"],
  "extensions":{"code":"invalid_credentials","request_id":"7466207c-3777-4286-a88a-1a08455b1e4f"}}],"data":{"login":null}}
```

**gRPC** — the same with the generated Go client. Clients in other languages are
generated from the same `.proto` files ([docs/grpc.md](docs/grpc.md)).

```go
import (
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chabipb "github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

conn, err := grpc.NewClient("localhost:9090", grpc.WithTransportCredentials(insecure.NewCredentials()))
// handle err; defer conn.Close()

auth := chabipb.NewAuthServiceClient(conn)
login, err := auth.Login(ctx, &chabipb.LoginRequest{
	ClientId: clientID, ClientSecret: clientSecret,
	Email: "ada@example.com", Password: "correct horse battery",
})
fmt.Println("expires_in:", login.GetTokens().GetExpiresIn(), "user:", login.GetUser().GetEmail())

authed := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+login.GetTokens().GetAccessToken())
me, err := chabipb.NewAccountServiceClient(conn).GetMe(authed, &chabipb.GetMeRequest{})
fmt.Println("roles:", me.GetRoles(), "permissions:", me.GetPermissions())

_, err = auth.Login(ctx, &chabipb.LoginRequest{ClientId: clientID, ClientSecret: clientSecret,
	Email: "ada@example.com", Password: "wrong"})
st := status.Convert(err)
for _, d := range st.Details() {
	if info, ok := d.(*errdetails.ErrorInfo); ok {
		fmt.Println(st.Code(), info.GetReason())
	}
}
```
```
expires_in: 900 user: ada@example.com
roles: [clerk] permissions: [orders:read orders:write]
Unauthenticated invalid_credentials
```

The gRPC listener is plaintext, like the HTTP one: in production, put both behind a
TLS-terminating proxy ([`deploy/`](deploy) has nginx and Caddy examples for each).

## Examples in your language

**Full stack: [Next.js + Go](examples/fullstack).** A React front end whose Next.js
server is a backend for frontend: it signs users in with the client secret and keeps
their tokens in an encrypted, httpOnly cookie, so the browser's JavaScript never sees
one. A Go API enforces permissions and roles. It shows sign-up, sign-in, transparent
refresh, sign-out, session management and role-based pages, with a nonce-based CSP,
CSRF protection and no open redirects, and 53 end-to-end checks run it in CI.

Every API example is the same small notes service, and all of them are checked by one
script, [`examples/verify.py`](examples/verify.py), which runs 35 checks against a
live Chabi: sign-up, sign-in, tampered and wrong-audience tokens, ID tokens, roles and
permissions, refresh, real token expiry, logout and refresh-token replay. CI runs it
against the JavaScript, TypeScript, FastAPI and ASP.NET Core examples. The mobile apps
sign in directly with PKCE and have their own tests, which CI runs against a live Chabi.

| Language | Examples |
|---|---|
| Go | [net/http](examples/golang/standard-library) · [Gin](examples/golang/gin) · [PKCE client](examples/golang/pkce) |
| JavaScript (Node.js) | [Express](examples/javascript/express) |
| TypeScript | [Express](examples/typescript/express) · [plain script](examples/typescript/node-fetch) |
| Python | [FastAPI](examples/python/fastapi) · [Flask](examples/python/flask) |
| Java | [Spring Boot](examples/java/spring-boot) · [plain Java](examples/java/plain-java) |
| .NET 10 | [ASP.NET Core](examples/dotnet/aspnet-core) |
| PHP | [Laravel](examples/php/laravel) |
| Ruby | [Sinatra](examples/ruby/sinatra) |
| Mobile | [Android (Kotlin)](examples/kotlin/android) · [iOS (Swift)](examples/swift/ios) · [Flutter](examples/dart/flutter) |

To run one:

```sh
CHABI_ADMIN_KEY=$CHABI_ADMIN_KEY ./examples/setup.sh   # creates a tenant, apps and roles; writes examples/.env
# start the example as its README describes, then:
python3 examples/verify.py http://localhost:9001         # the example's port
```

Start with [examples/README.md](examples/README.md).

## Security principles

- **Nothing to phish in Chabi itself.** No login pages, cookies or redirects; your
  apps own the UI, Chabi owns the checks.
- **Secrets are stored only as hashes.** Passwords (PBKDF2), client secrets and refresh
  tokens (SHA-256) are never stored or logged in plain text. Signing keys can be
  encrypted at rest.
- **Tokens that are hard to misuse.** RS256, RS384 and RS512 only, no `alg: none` or HMAC; short-lived
  access tokens; refresh tokens that rotate on every use and revoke the session when a
  stolen one is replayed; PKCE with `S256` only.
- **Fail closed, everywhere.** The same authorization checks run behind REST, GraphQL
  and gRPC, and tenants cannot read each other's data.
- **Small attack surface.** A standard-library core, rate limits, account lockout,
  breached-password checks, and a non-root distroless image.
- **Verifiable releases.** From the first release after v0.2.0, archives and the
  container image carry Sigstore-signed build provenance and an SBOM.

Chabi has not had an independent security audit yet. The full threat model, and what
Chabi does *not* protect against, are in [docs/security.md](docs/security.md).

## Going to production

1. **Serve it over HTTPS.** Put Chabi behind a reverse proxy that terminates TLS and
   set `CHABI_ISSUER` to the public `https://` URL; this also turns on HSTS. Bind
   Chabi to a private address and set `CHABI_TRUST_PROXY_HEADERS=true`. See
   [deploy/nginx.conf](deploy/nginx.conf) and [deploy/Caddyfile](deploy/Caddyfile).
2. **Use PostgreSQL** (`CHABI_DB_DRIVER=postgres`), directly or through PgBouncer
   with `CHABI_DB_PGBOUNCER=true`. SQLite suits a single instance.
3. **Keep secrets out of the image.** Generate `CHABI_ADMIN_KEY` with
   `openssl rand -hex 32` and inject it from your secret store.
4. **Protect the signing keys** in `CHABI_KEYS_DIR`. Back them up, and set
   `CHABI_KEYS_ENCRYPTION_KEY` so the files and their backups are encrypted. Losing
   them invalidates every issued token; leaking them lets anyone mint tokens. Rotate
   with `chabi keygen`.
5. **Send real email** with `CHABI_MAILER=smtp`, and require verified addresses
   with `CHABI_REQUIRE_EMAIL_VERIFICATION=true` (this also stops registration from
   revealing who has an account). The default `log` mailer writes verification and
   reset tokens to the log, which is only for development.
6. **Keep `/metrics` private** and scrape it from inside your network.
7. **Decide on gRPC.** Leave `CHABI_GRPC_ADDR` empty if you do not use it; otherwise
   proxy it like the HTTP listener.

[docs/deployment.md](docs/deployment.md) covers several instances, upgrades, backups
and monitoring; [docs/security.md](docs/security.md) explains the threat model.

## Configuration

Chabi is configured with environment variables. [`.env.example`](.env.example) lists
every one with its default; these matter first:

| Variable | Default | Purpose |
|---|---|---|
| `CHABI_ADMIN_KEY` | *(unset)* | Root management credential, at least 32 characters |
| `CHABI_ISSUER` | `http://localhost:8080` | Public URL of Chabi; the issuer of every token |
| `CHABI_DB_DRIVER` | `sqlite` | `sqlite`, `postgres`, or `memory` (development only) |
| `CHABI_DB_DSN` | `file:./data/chabi.db` | Database location |
| `CHABI_DB_PGBOUNCER` | `false` | `true` when PostgreSQL is reached through PgBouncer |
| `CHABI_KEYS_DIR` | `./data/keys` | Signing keys. Back it up; keep it private |
| `CHABI_KEYS_ENCRYPTION_KEY` | *(unset)* | Encrypts the signing keys at rest; at least 32 characters |
| `CHABI_ACCESS_TOKEN_ALG` | `RS512` | Signs access tokens: `RS256`, `RS384` or `RS512` |
| `CHABI_ID_TOKEN_ALG` | `RS256` | Signs OpenID Connect ID tokens: `RS256`, `RS384` or `RS512` |
| `CHABI_REQUIRE_EMAIL_VERIFICATION` | `false` | Require a verified email to sign in; also hides which addresses are registered |
| `CHABI_MAILER` | `log` | `smtp` to send real email; `log` prints tokens to the log |
| `CHABI_GRAPHQL_ENABLED` | `true` | Serve GraphQL at `POST /graphql` |
| `CHABI_GRPC_ADDR` | *(empty)*; `:9090` in the image | gRPC listen address; empty disables it |

All settings: [docs/configuration.md](docs/configuration.md).

## Documentation

| Guide | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Choosing an architecture, running the full-stack example, building your own app, a go-live checklist |
| [Integration](docs/integration.md) | Adding Chabi to an application, step by step |
| [Authentication](docs/authentication.md) | Sign-in flows, tokens, sessions, refresh rotation, PKCE, OpenID Connect |
| [Authorization](docs/authorization.md) | Roles, permissions, applications, tenant administration |
| [REST conventions](docs/api.md) | Envelope, errors, pagination — and the [OpenAPI description](src/api/openapi.yaml) |
| [GraphQL](docs/graphql.md) | Endpoint, authentication, errors, limits, examples |
| [gRPC](docs/grpc.md) | Services, metadata, error model, generating clients |
| [Architecture](docs/architecture.md) | Code layout, the three transports, data model, storage adapters |
| [Security model](docs/security.md) | What Chabi defends against, the trade-offs it makes, securing browser apps (XSS, CSRF, CSP), verifying releases |
| [Configuration](docs/configuration.md) | Every setting |
| [Deployment](docs/deployment.md) | Production setup, reverse proxy, PgBouncer, backups, key rotation |
| [Testing](docs/testing.md) | How the project is tested and how to run it |
| [Legacy compatibility and migration](docs/legacy-tutorial-api.md) | Keeping older clients working, then moving them over |
| [Roadmap](docs/roadmap.md) | What is not built yet |
| [Upgrade guide](docs/migrating-from-keyora.md) | Upgrading an installation from a version before 0.3.0 |
| [Brand guide](docs/brand.md) | Name, logo, colours, typography and voice |

A running server also serves its REST description at `/api/v1/openapi.yaml`.

## Roadmap

| Status | What |
|---|---|
| **Implemented** | Registration, sign-in, sign-out, profile and password management, email verification, password reset, access and rotating refresh tokens, sessions and revocation, roles and permissions, multiple applications and tenants, audit log, OAuth 2.0 authorization code with PKCE, refresh and client-credentials grants, OpenID Connect ID tokens, userinfo and discovery |
| **Partial** | OpenID Connect: no `prompt`, `max_age`, `at_hash` or RP-initiated logout, and no certification |
| **Planned** | Single sign-on across applications, multi-factor authentication (TOTP), passkeys / WebAuthn, social and external identity providers, an admin console, SDKs |

Details and order: [docs/roadmap.md](docs/roadmap.md).

## Development

The Go code lives in [`src/`](src). Run the tasks there, or from the root with `make -C src`:

```sh
cd src
make check        # format check, vet, zero-dependency check, all tests with the race detector
make test         # tests only
make fuzz         # fuzz the token parser and password verifier
make proto        # regenerate the gRPC code after changing a .proto file
make help         # everything else
```

The repository is split into Go modules so that optional code never becomes a
dependency of the core:

| Module | Path | Third-party dependencies |
|---|---|---|
| Core: identity logic, REST, `jwt`, `guard` | `/src` | **none** |
| GraphQL transport | `/src/transport/graphql` | a GraphQL engine |
| gRPC transport and Go client (`chabipb`) | `/src/transport/grpc` | gRPC, Protocol Buffers |
| Server binary | `/src/cmd/chabi` | PostgreSQL and SQLite drivers, the two transports |
| Gin adapter | `/src/adapters/gin` | Gin |
| Smoke command and end-to-end tests (not published) | `/src/tests` | gRPC, a PostgreSQL driver |

The core builds with Go 1.24+; the other modules need Go 1.26+.
See [CONTRIBUTING.md](CONTRIBUTING.md).

### Repository layout

All of Chabi's Go code is in `src/`, and the rest of the repository is
documentation, examples and deployment files. In Go the directory is part of the
import path, so the module is `github.com/rabbicse/chabi/src` and services import
`github.com/rabbicse/chabi/src/guard` and `github.com/rabbicse/chabi/src/jwt`.
`internal/` is a compiler-enforced boundary that keeps the server's own packages
private.

```
.
├── src/               all Go code; core module github.com/rabbicse/chabi/src
│   ├── jwt/ guard/    public Go packages (token verification for your services)
│   ├── internal/      the identity server itself (service, storage, REST, config, security)
│   ├── api/           OpenAPI description
│   ├── transport/     GraphQL and gRPC, each its own module
│   ├── cmd/chabi/     the server binary (its own module, with the database drivers)
│   ├── adapters/gin/  Gin middleware (its own module)
│   ├── tests/         the smoke command and end-to-end tests (its own module)
│   └── Makefile, Dockerfile
├── examples/          the full-stack app and the per-language integrations
├── deploy/            Compose files, nginx and Caddy configuration
├── docs/              guides
└── README.md, CHANGELOG.md, .env.example, docker-compose.yml
```

[docs/architecture.md](docs/architecture.md#repository-layout) describes every
package.

## Background

Before Chabi, its author built login, OAuth 2.0 and OpenID Connect in Go and wrote
about it on Medium:

1. [Building a Zero-Knowledge Authentication System in Go Without Ever Sending Passwords](https://medium.com/@rabbi.cse.sust.bd/building-a-zero-knowledge-authentication-system-in-go-without-ever-sending-passwords-358c21279cee)
2. [Building a Zero-Knowledge Login Flow in Go: No Password Ever Sent to the Server](https://medium.com/@rabbi.cse.sust.bd/building-a-zero-knowledge-login-flow-in-go-no-password-ever-sent-to-the-server-956e8cb6c8a8)
3. [Building OAuth 2.0 Authorization Code Flow in Go (RFC 6749)](https://medium.com/@rabbi.cse.sust.bd/building-oauth-2-0-authorization-code-flow-in-go-rfc-6749-12a1f92c1034)
4. [Building a Production-Grade JWT, JWKS and OpenID Connect Provider in Go](https://medium.com/@rabbi.cse.sust.bd/building-a-production-grade-jwt-jwks-and-openid-connect-provider-in-go-b8c964cc7cdd)

The articles are about that earlier work, not how Chabi works today. In particular,
**Chabi does not use zero-knowledge login**: its standard sign-in sends the password
to the server, which stores only a salted hash, so use HTTPS in production. Chabi
grew out of an earlier Go tutorial, and [docs/assessment.md](docs/assessment.md)
explains what was kept from it, what was replaced and why.

## Community and support

- **Star the repository** if Chabi is useful to you. It is the simplest way to help
  other developers find it.
- **Watch releases** (Watch → Custom → Releases) to hear about new versions.
- **Report bugs and request features** in [GitHub issues](https://github.com/rabbicse/chabi/issues).
  Tell us what you are building; it shapes the [roadmap](docs/roadmap.md).
- **Contribute** code, documentation or another language example. Start with
  [CONTRIBUTING.md](CONTRIBUTING.md).

<a href="https://star-history.com/#rabbicse/chabi&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=rabbicse/chabi&type=Date&theme=dark">
    <img alt="Star history of rabbicse/chabi" src="https://api.star-history.com/svg?repos=rabbicse/chabi&type=Date" width="600">
  </picture>
</a>

## Security

Please report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md),
not in public issues. [docs/security.md](docs/security.md) describes the threat model,
the defences and their limits, and how to verify that a release was built by this
repository's workflow.

## License

Chabi is released under the [GNU General Public License v3.0](LICENSE).

<p align="center"><sub><strong>CHABI (চাবি)</strong> — One Key. Every Identity.<br>Build secure identity infrastructure. Keep integration simple.</sub></p>
