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
  <a href="#quick-start">Quick start</a>
  &nbsp;·&nbsp; <a href="#architecture">Architecture</a>
  &nbsp;·&nbsp; <a href="docs/why-chabi.md">Why Chabi?</a>
  &nbsp;·&nbsp; <a href="docs/getting-started.md">Getting started</a>
  &nbsp;·&nbsp; <a href="docs/walkthrough.md">API walkthrough</a>
  &nbsp;·&nbsp; <a href="#examples">Examples</a>
  &nbsp;·&nbsp; <a href="docs/security.md">Security</a>
  &nbsp;·&nbsp; <a href="#documentation">Documentation</a>
</p>

---

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/rabbicse/chabi@ca5951f7653ccab3a207e5985ceada0ffffe4966/assets/video/chabi-explainer.mp4"><img src="assets/video/chabi-explainer-preview.gif" alt="Animated preview: how CHABI works. Your app's own sign-in screen, the password check, MFA, tokens, permissions in the token, and what Chabi stores." width="720"></a>
  <br>
  <sub><b><a href="https://cdn.jsdelivr.net/gh/rabbicse/chabi@ca5951f7653ccab3a207e5985ceada0ffffe4966/assets/video/chabi-explainer.mp4">▶ Watch the full video with narration</a></b> (92 seconds, MP4, 4 MB): sign-in, MFA, tokens, roles and permissions, and what is stored.</sub>
</p>

Chabi is a self-hosted identity server for your own applications. It handles accounts,
sign-in, sessions, tokens, roles and tenants. **Your app keeps its own sign-in screens.**
Chabi serves no pages, sets no cookies and never redirects a browser.

Apps use Chabi through **REST, GraphQL or gRPC**. Your services check its signed tokens
**locally**, so they do not need to call Chabi for every request.

> **Status: pre-release.** Everything described here as a feature is implemented and
> tested, but Chabi has not had an independent security audit, and its API may change
> before 1.0. See [what is not built yet](#project-status).

## Contents

- [Our goal: your password stays on your device](#our-goal-your-password-stays-on-your-device)
- [Why Chabi](#why-chabi)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Protecting your API](#protecting-your-api)
- [APIs](#apis)
- [Examples](#examples)
- [Security](#security)
- [Deployment](#deployment)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Project status](#project-status)
- [Development](#development)
- [Background](#background)
- [Community and support](#community-and-support)
- [License](#license)

## Our goal: your password stays on your device

> **The first stage is built, and it is experimental, off by default and not independently
> reviewed.** Chabi's main sign-in still sends the password over HTTPS and stores only a
> salted hash. OPAQUE sign-in, which keeps the password on the device, is served over REST,
> GraphQL and gRPC, when `CHABI_OPAQUE_KEY` is set. See
> [how sign-in works today](#how-sign-in-works-today).

Most sign-in systems ask you to trust the server with your password, even if only for a
moment. **With OPAQUE sign-in turned on, Chabi removes that trust and still requires a second step:**

1. **Prove it, don't send it.** Your device uses the password to make a proof that works
   only once. The password is never sent to Chabi or stored by it, even at sign-up.
2. **Then check a second factor.** Chabi opens a session only after the proof **and**
   an MFA code are both right.

[![Experimental, off by default and not independently reviewed: the password stays on the user's device. The app sends Chabi a one-time proof, and Chabi checks it with a protected record that is not the password. Chabi then checks an MFA code, and signs the user in only after both steps.](docs/design/diagrams/password-goal.drawio.svg)](docs/design/diagrams/password-goal.drawio.svg)

This is one part of security, not a complete security architecture. The idea grew out
of the author's [articles on signing in without sending the password](#background).

**How it is built:** with **OPAQUE** ([RFC 9807](https://www.rfc-editor.org/info/rfc9807/)),
a published protocol that hides the password from the server, even at sign-up. Chabi uses
an implementation of RFC 9807 that runs the RFC's test vectors, in its own module
(`src/opaque`). Apps need an OPAQUE client; see
[OPAQUE sign-in](docs/authentication.md#opaque-sign-in-experimental). There is an
experimental TypeScript client for browsers and Node
([`sdk/typescript/opaque`](sdk/typescript/opaque); not published, not independently
reviewed). Clients for mobile apps are [not built yet](docs/roadmap.md#after-that).

**What it does not solve:**
- If someone steals Chabi's data and secrets, they could still guess weak passwords.
- It cannot protect a password typed into a fake sign-in page or on an infected device.
- In a browser, users still have to trust the website that runs the sign-in code.

### How sign-in works today

**In short: use the main sign-in.** Your app sends the password to Chabi over HTTPS. Chabi
checks it and keeps only a salted hash, a one-way scrambled copy, never the password itself.
Users can add a second step (MFA).

**Built and ready to use**
- Sign in with email and password (the main sign-in).
- A second step after the password (MFA): a code from an authenticator app (TOTP) or a
  recovery code.
- Remembering a known device, so MFA is asked less often.

**Built, but new or experimental (not independently reviewed)**
- [Security keys (WebAuthn)](docs/authentication.md#security-keys-webauthn) as the second
  step. Not FIDO certified.
- [Sign in with Google or GitHub](docs/authentication.md#sign-in-with-google-or-github).
  Off unless `CHABI_SOCIAL_KEY` is set.
- [Sign in with an OpenID Connect provider that a tenant names](docs/authentication.md#a-generic-openid-connect-provider).
  Off unless `CHABI_SOCIAL_OIDC` is set too.
- [OPAQUE sign-in](docs/authentication.md#opaque-sign-in-experimental), where the password
  never leaves the device. Experimental, off unless `CHABI_OPAQUE_KEY` is set.

**Only for moving older apps to Chabi**
- [Challenge-based sign-in](docs/legacy-tutorial-api.md). Off by default. A stolen verifier
  works like a password, and it refuses users who have MFA. Do not use it for new apps.

**Not built yet, or not ready**
- OPAQUE clients for mobile apps. Until they exist, those apps would have to bring their own
  OPAQUE client. The TypeScript client for browsers and Node is experimental and not
  published.
- Single sign-on across a tenant's applications. Its API is built, but it is **not ready to use** and not
  independently reviewed.
- Passkey sign-in for Android, iOS and Flutter apps, and passkey-only accounts. Passkey sign-in for browser apps is built (new, not independently reviewed).

These are on the [roadmap](docs/roadmap.md), with no date promised.

<details>
<summary>Compare the three password sign-ins</summary>

| | Main sign-in | Challenge-based sign-in | OPAQUE sign-in |
|---|---|---|---|
| **Use it?** | **Yes** | Only to move older apps | Only to try it out |
| **Is the password sent to Chabi?** | Yes, over HTTPS | No, but a verifier is sent at sign-up | **No** |
| **What Chabi stores** | A salted hash | A verifier | A protected record |
| **If Chabi's database is stolen** | The thief cannot sign in, but can try to guess weak passwords | **The thief can sign in with the verifier** | The thief cannot sign in, and guessing also needs Chabi's secret keys |
| **Works with MFA?** | Yes | No | Yes |

[![How sign-in works today. The main sign-in sends the password over HTTPS, and Chabi checks it against a salted hash, then checks an MFA code if the user turned MFA on. The challenge-based sign-in keeps the password on the device, but Chabi stores a verifier and refuses users with MFA.](docs/design/diagrams/password-today.drawio.svg)](docs/design/diagrams/password-today.drawio.svg)

</details>

## Why Chabi

| | |
|---|---|
| **Your own sign-in screens** | Web, mobile, desktop and command-line apps use the same API. There is no hosted login page to customise. |
| **Local token checks** | Services check signed tokens with cached public keys and read the user's roles and permissions from them. |
| **One core, three APIs** | REST, GraphQL and gRPC share the same rules, credentials and error codes. |
| **Built for multiple tenants** | Each tenant has its own users, roles, applications and audit events. |
| **Simple to run** | One static binary or a small container, with SQLite built in. Use PostgreSQL, MySQL or MongoDB to run several instances, and add Redis if you need it. |
| **Small, auditable core** | The core uses only the Go standard library, and `make check` fails if it gains a dependency. |

### How it compares

|  | Typical identity server | Typical identity SaaS | **Chabi** |
|---|---|---|---|
| Sign-in screens | Its own hosted pages, themed | The vendor's pages or widgets | **Your app's own UI** |
| Browser redirects | Usually required | Usually required | **None** |
| Where user data lives | Your servers | The vendor's cloud | **Your servers** |
| APIs for your apps | Mostly REST | REST and vendor SDKs | **REST, GraphQL and gRPC** |
| What you run | A server with its own admin console | Nothing | **One ~23 MB binary or container** |
| Cost | Free or licensed | Usually per active user | **Free and open source (GPL-3.0)** |

### When to choose something else

Chabi signs people in to **your own** applications. Choose something else if you need
other companies' apps to offer "Sign in with *your company*", because that needs a hosted
consent screen. **Single sign-on is built and tested, but [not ready to use](docs/roadmap.md) and
not independently reviewed.**
Security keys work as a second factor, users can sign in with a passkey (off unless
`CHABI_PASSKEYS` is set) and users can sign in with Google, GitHub or an OpenID Connect
provider that a tenant names (off unless you turn them on; all new, not independently
reviewed).

## Features

<table>
<tr>
<td width="50%" valign="top">

**Identity**
- Registration, login, profile, password change
- Email verification and password reset
- Optional two-step sign-in with authenticator apps (TOTP) and recovery codes
- "Remember this device" for two-step sign-in, if the tenant allows it (up to 30 days)
  and the application tracks devices
- Brute-force lockout, account disable, admin unlock

**Tokens and sessions**
- RS512 access tokens (RS256 or RS384 if you choose) with a JWKS endpoint
- Rotating refresh tokens with reuse detection
- Known devices, for each application that turns them on (off by default): list, rename
  and remove them (removing signs the device out), with an email on a sign-in from a new
  device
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
- In-memory, SQLite, MySQL, MongoDB, or PostgreSQL (also through PgBouncer)
- Optional Redis cache: cache-aside or write-through
- Built-in migrations

</td>
<td valign="top">

**Operations**
- JSON logs, request IDs, Prometheus metrics, health probes
- Rate limiting (shared across instances with Redis), CORS, security headers
- Audit trail of every security event
- Graceful shutdown, non-root container

</td>
</tr>
</table>

## Architecture

Your app collects the user's email and password and sends them to Chabi. Chabi returns
an access token and a refresh token. Your API checks each access token locally.

```mermaid
flowchart TB
    user["User<br/>[Person]"]:::person
    admin["Administrator<br/>[Person]"]:::person

    subgraph yours["Your systems"]
        app["Your application<br/>Any language,<br/>your own screens"]:::app
        api["Your API<br/>Checks tokens locally"]:::app
    end

    subgraph chabi["Chabi: one Go binary"]
        apis["REST · GraphQL · gRPC"]:::part
        core["Identity core<br/>Sign-in, tokens,<br/>roles, tenants"]:::focus
        apis --> core
    end

    db[("PostgreSQL, MySQL,<br/>MongoDB or SQLite")]:::data
    keys[("Signing keys")]:::secret

    user --> app
    app -- "sign in, refresh, sign out" --> apis
    app -- "access token" --> api
    api -. "public keys, then cached" .-> apis
    admin -- "manage" --> apis
    core --> db
    core --> keys

    style yours fill:none,stroke:#A3AAB8,stroke-dasharray:5 5
    style chabi fill:none,stroke:#007AFF,stroke-width:2px,stroke-dasharray:5 5

    classDef person fill:#EDE9FE,stroke:#7C3AED,stroke-width:2px,color:#14171C
    classDef app fill:#CCFBF1,stroke:#0F766E,stroke-width:2px,color:#14171C
    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
```

Inside, Chabi is a **modular monolith**: one process with a clear job for each layer.

| Layer | Responsible for |
|---|---|
| **APIs** | REST, GraphQL and gRPC, with no business rules |
| **Access gate** | Identifying callers, enforcing tenant access and limiting credential requests. All three APIs share it |
| **Identity service** | Every use case, policy and audit event |
| **Storage** | One interface for the PostgreSQL, MySQL, MongoDB, SQLite and in-memory stores, all checked by one shared test suite |

**Design documents**

| Document | Covers |
|---|---|
| **[Chabi in pictures](docs/design/visual-guide.md)** | **New to Chabi? Start here.** How it works, in pictures and plain language |
| [System design](docs/design/system-design.md) | The whole system end to end: sign-in, API calls, trust boundaries, failures and scaling |
| [C4 model](docs/design/c4-model.md) | Context, container, component, code and deployment diagrams |
| [High-level design (HLD)](docs/design/hld.md) | Requirements, responsibilities, interfaces, data, design decisions and known limits |
| [Low-level design (LLD)](docs/design/lld.md) | Algorithms, lifecycles, token formats, database schema and concurrency |

See also the [repository layout and Go modules](docs/architecture.md).

## Quick start

Two steps, about five minutes: start Chabi with Docker, then run one small program in
your language that signs a user up and in. You need Docker and one of Node.js, Go, Java,
.NET, Python or Ruby. There are no packages to install.

### 1. Start Chabi

The **admin key** is the password for Chabi's management API. The commands below make a
random one, start Chabi with it, and wait up to a minute until Chabi is ready.

If `docker run` says *denied* or *unauthorized*, build the image from the source
first (a minute or two), then run the commands below again:

```sh
docker build -t ghcr.io/rabbicse/chabi:latest "https://github.com/rabbicse/chabi.git#master:src"
```

If it says the name `chabi` is already in use, remove the old container with
`docker rm -f -v chabi` and try again.

macOS or Linux:

```sh
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -e CHABI_ADMIN_KEY ghcr.io/rabbicse/chabi:latest &&
  for i in $(seq 60); do curl -fs localhost:8080/readyz >/dev/null && break; sleep 1; done &&
  curl -fs localhost:8080/readyz >/dev/null && echo "Chabi is ready" ||
  echo "Chabi did not start: read the message above, or run: docker logs chabi"
```

Windows (PowerShell):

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

### 2. Run the example in your language

Each example is one file in [`examples/quickstart`](examples/quickstart). In the same
terminal (it needs `CHABI_ADMIN_KEY`), download it and run it. On Windows, type
`curl.exe` instead of `curl`.

**Node.js** (22 or newer)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.mjs
node quickstart.mjs
```

**Go** (1.27 or newer)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/main.go
go run main.go
```

**Java** (17 JDK or newer)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/QuickStart.java
java QuickStart.java
```

**C#** (.NET 10 SDK)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.cs
dotnet run quickstart.cs
```

**Python** (3.11 or newer; on Windows, `python` or `py` instead of `python3`)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.py
python3 quickstart.py
```

**Ruby** (a recent version)

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.rb
ruby quickstart.rb
```

Every one does the same five steps and prints:

```
1. Created tenant "quickstart-9b960f" and application app_aa36338d19a242c4befa39114e654a58
2. Signed up ada-9b960f@example.com
3. Signed in and got an access token (eyJhbGci..., 1142 characters)
4. The token belongs to ada-9b960f@example.com (status: active)
5. Chabi works! Next:
   ...
```

That is the whole idea of Chabi: your app sends the sign-up and sign-in requests, gets an
access token back, and uses it. Open the file to see each request, explained step by
step. If you see `Error: ...` instead, the [quick start README](examples/quickstart#output)
says what to do.

### The full way: the same thing with curl, over REST, GraphQL and gRPC

This shows the raw requests, and that one token works over every API. It needs `curl`
and `jq`, and Chabi from step 1 still running:

```sh
K=http://localhost:8080; JSON="Content-Type: application/json"; ADMIN="Authorization: Bearer $CHABI_ADMIN_KEY"

# 1. A tenant and an application
TENANT=$(curl -s $K/api/v1/tenants -H "$ADMIN" -H "$JSON" -d '{"slug":"acme","name":"Acme"}' | jq -r .data.id)
APP=$(curl -s $K/api/v1/tenants/$TENANT/applications -H "$ADMIN" -H "$JSON" -d '{"name":"web","type":"confidential"}')
CLIENT="$(jq -r .data.client_id <<<"$APP"):$(jq -r .data.client_secret <<<"$APP")"

# 2. Sign a user up and in: the requests your own forms would send
CREDS='{"email":"ada@example.com","password":"correct horse battery"}'
curl -s $K/api/v1/auth/register -u "$CLIENT" -H "$JSON" -d "$CREDS" >/dev/null
TOKEN=$(curl -s $K/api/v1/auth/login -u "$CLIENT" -H "$JSON" -d "$CREDS" | jq -r .data.access_token)

# 3. One token, every API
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

The tenant's slug must be unique, so to run this a second time, change `acme`. The
[API walkthrough](docs/walkthrough.md) explains every call, and adds roles, permissions,
refresh and sign-out.

When you are finished, including the full way above, remove Chabi and its data with
`docker rm -f -v chabi`.

**Next:**

- [Getting started](docs/getting-started.md): run a complete Next.js and Go app on Chabi,
  then build your own.
- [API walkthrough](docs/walkthrough.md): all the API calls, from setup to signing out.
- [Mobile, desktop and single-page apps](docs/walkthrough.md#apps-without-a-secret-authorization-code-with-pkce):
  sign in without a client secret, using PKCE.

## Protecting your API

In Go, the [`guard`](src/guard) package uses only the standard library:

```go
g, err := guard.New(guard.Config{
    Issuer:   "https://id.example.com",      // Chabi's CHABI_ISSUER
    Audience: os.Getenv("CHABI_CLIENT_ID"),  // accept only tokens issued to this application
})
if err != nil {
    log.Fatal(err)
}

mux.Handle("GET /orders",
    g.Middleware(guard.RequirePermission("orders:read")(http.HandlerFunc(listOrders))))
```

In other languages, use a standard JWT library and check **all** of these:

1. **The algorithm and signature.** Accept only your `CHABI_ACCESS_TOKEN_ALG` (RS512 by
   default), and check the signature with Chabi's public keys.
2. **`exp`, and `nbf` if present.** The token has not expired and is already valid.
3. **`iss`.** It matches `CHABI_ISSUER`.
4. **`aud`.** It is your application's client ID.
5. **`token_use`.** It is `access`, so ID tokens are rejected.

Then check that the user has the permission the request needs. Every API example below
shows how.

## APIs

Every operation in the versioned REST API is also available through GraphQL and gRPC. An
access token from one works with the others.

| | REST | GraphQL | gRPC |
|---|---|---|---|
| Endpoint | `http://host:8080/api/v1/…` | `POST http://host:8080/graphql` | `host:9090` (when `CHABI_GRPC_ADDR` is set) |
| Contract | [`api/openapi.yaml`](src/api/openapi.yaml) | [`schema.graphql`](src/transport/graphql/schema.graphql) | [`proto/chabi/v1`](src/transport/grpc/proto/chabi/v1) |
| Credentials | `Authorization` header | `Authorization` header | `authorization` metadata |
| Error code | `error.code` | `errors[].extensions.code` | `ErrorInfo.reason` |
| Guide | [docs/api.md](docs/api.md) | [docs/graphql.md](docs/graphql.md) | [docs/grpc.md](docs/grpc.md) |

The gRPC port, like the HTTP port, does not use TLS. In production, put both behind a
proxy that does. See [GraphQL and gRPC examples](docs/walkthrough.md#one-core-three-apis-rest-graphql-grpc).

## Examples

**For a first look**, the [quick start programs](examples/quickstart) sign a user up and
in from one dependency-free file in Node.js, Go, Java, C#, Python or Ruby (see the
[quick start](#quick-start)).

**Then build on the [full-stack Next.js and Go app](examples/fullstack)** ([six more stacks](docs/examples/fullstack.md)). Its backend keeps
tokens in an encrypted, `HttpOnly` cookie, so JavaScript in the browser never sees them.
It includes sign-up, sign-in, automatic refresh, sessions and role-based pages. CI runs
its end-to-end checks.

<p>
  <a href="examples/fullstack"><img src="docs/images/fullstack/dashboard-writer.png" alt="The full-stack example's notes dashboard, signed in as a writer: a form to add a note, a list of notes by author, and a panel with the account's roles and permissions." width="560"></a>
  <a href="examples/fullstack"><img src="docs/images/fullstack/signin-phone.png" alt="The full-stack example's sign-in page at phone width." width="206"></a>
</p>

The full-stack example running: the notes dashboard for a writer, and sign-in on a phone.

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

The language examples for APIs build the same small notes service.
[`verify.py`](examples/verify.py) makes 37 checks on a running example, including
tampered tokens, expiry, roles and reused refresh tokens. CI runs it on the JavaScript
and TypeScript Express apps, FastAPI and ASP.NET Core. The mobile apps have their own
tests, which CI runs with a real Chabi server.

To run one:

```sh
CHABI_ADMIN_KEY=$CHABI_ADMIN_KEY ./examples/setup.sh   # creates a tenant, apps and roles; writes examples/.env
# start the example as its README describes, then:
python3 examples/verify.py http://localhost:9001         # the example's port
```

See the [examples guide](examples/README.md).

## Security

- **Passwords are hashed** with PBKDF2-SHA256. Common and breached passwords on a
  built-in list are rejected.
- **Client secrets and refresh tokens are stored only as hashes.** Signing keys can be
  encrypted on disk.
- **Tokens use RSA signatures.** Chabi accepts only RS256, RS384 and RS512, and rejects
  `none` and HMAC.
- **Refresh tokens work once.** If an application uses one again, Chabi revokes the
  session.
- **The authorization code flow always requires PKCE** with `S256`.
- **All three APIs share the same security checks.** These include tenant boundaries,
  rate limits and account locks.

**Services that check tokens locally accept a revoked token until it expires.** Access
tokens last 15 minutes by default. Use introspection when that is too long. The optional
[legacy sign-in](docs/legacy-tutorial-api.md) has weaker protection, and is off by
default.

The [security model](docs/security.md) explains the threats, protections and
trade-offs. It also has a [hardening checklist](docs/security.md#hardening-checklist) and
explains how to [verify a release](docs/security.md#verifying-a-release).

**To report a vulnerability,** follow [SECURITY.md](SECURITY.md). Please do not open a
public issue.

## Deployment

| | SQLite | PostgreSQL, MySQL or MongoDB |
|---|---|---|
| **Use it for** | Development, internal tools and small installations | Several instances, or when you need redundancy |
| **Instances** | Exactly one | One or more. They must share the database, signing keys and settings |
| **Connection** | Built in | Direct. PostgreSQL also works through PgBouncer. MySQL must be 8.0.17 or later, not MariaDB. MongoDB must be a [replica set](docs/deployment.md#mongodb) |
| **Example** | [SQLite](deploy/docker-compose.sqlite.yml) | [PostgreSQL](docker-compose.yml), [with PgBouncer](deploy/docker-compose.pgbouncer.yml), [MySQL](deploy/docker-compose.mysql.yml) or [MongoDB](deploy/docker-compose.mongodb.yml) |

**Redis is optional** and works with any of these databases. It caches two sign-in
lookups and shares rate limits between instances. If it fails, Chabi keeps working.
[Add it with Compose](deploy/docker-compose.redis.yml), but first read
[how it works and its limits](docs/deployment.md#redis).

The Compose files are starting points. Review their passwords, TLS settings and ports
before using them in production.

Before going live:

1. **Use HTTPS.** Put Chabi behind a TLS proxy, such as [nginx](deploy/nginx.conf) or
   [Caddy](deploy/Caddyfile). Set `CHABI_ISSUER` to its public URL. Keep Chabi's own
   ports private.
2. **Pass on the client's IP address.** Make the proxy overwrite `X-Forwarded-For`, and
   only then set `CHABI_TRUST_PROXY_HEADERS=true`.
3. **Protect your secrets.** Keep `CHABI_ADMIN_KEY` in a secret manager. Back up the
   signing keys, and encrypt them with `CHABI_KEYS_ENCRYPTION_KEY`. To offer two-step
   sign-in, set `CHABI_MFA_KEY` and back it up too. **It cannot be changed while anyone
   uses two-step sign-in.**
4. **Use real email.** Set `CHABI_MAILER=smtp`, because the default mailer writes tokens
   to the log. Consider `CHABI_REQUIRE_EMAIL_VERIFICATION=true`.
5. **Keep `/metrics` private**, and turn gRPC off if you do not use it.

**Upgrading from 0.2.0 or earlier?** Access tokens now use RS512, which services that
accept only RS256 will reject. [Follow these steps](docs/deployment.md#changing-the-signing-algorithm)
before you upgrade, and the [rename guide](docs/migrating-from-keyora.md) if you use
Keyora names.

The [deployment guide](docs/deployment.md) covers several instances, Redis, PgBouncer, backups,
key changes and monitoring. The system design covers
[failures](docs/design/system-design.md#7-what-happens-when-something-fails) and
[scaling](docs/design/system-design.md#8-scaling).

## Configuration

Chabi uses environment variables. These are the main ones:

| Variable | Default | Purpose |
|---|---|---|
| `CHABI_ADMIN_KEY` | *(unset)* | Root management credential, at least 32 characters |
| `CHABI_ISSUER` | `http://localhost:8080` | Public URL of Chabi; the issuer of every token |
| `CHABI_DB_DRIVER` | `sqlite` | `sqlite`, `postgres`, `mysql`, `mongodb`, or `memory` (development only) |
| `CHABI_DB_DSN` | `file:./data/chabi.db` | Database location |
| `CHABI_DB_PGBOUNCER` | `false` | `true` when PostgreSQL is reached through PgBouncer |
| `CHABI_REDIS_URL` | *(unset)* | Turns on Redis; needs `CHABI_REDIS_SECRET` |
| `CHABI_KEYS_DIR` | `./data/keys` | Signing keys. Back it up; keep it private |
| `CHABI_KEYS_ENCRYPTION_KEY` | *(unset)* | Encrypts the signing keys at rest; at least 32 characters |
| `CHABI_MFA_KEY` | *(unset)* | Turns on two-step sign-in; at least 32 characters. [Do not change or lose it](docs/deployment.md#the-mfa-key) |
| `CHABI_OPAQUE_KEY` | *(unset)* | Turns on [OPAQUE sign-in](docs/authentication.md#opaque-sign-in-experimental) (experimental); base64 of at least 32 random bytes. Back it up apart from the database; do not change or lose it |
| `CHABI_SOCIAL_KEY` | *(unset)* | Turns on [sign in with Google or GitHub](docs/authentication.md#sign-in-with-google-or-github) (new, not independently reviewed); base64 of at least 32 random bytes. Back it up apart from the database; do not change or lose it |
| `CHABI_SOCIAL_OIDC` | `false` | Lets tenants name their own [OpenID Connect providers](docs/authentication.md#a-generic-openid-connect-provider) (new, not independently reviewed); needs `CHABI_SOCIAL_KEY`. Your server then calls [addresses they choose](docs/security.md#generic-openid-connect-providers) |
| `CHABI_ACCESS_TOKEN_ALG` | `RS512` | Signs access tokens: `RS256`, `RS384` or `RS512` |
| `CHABI_ID_TOKEN_ALG` | `RS256` | Signs OpenID Connect ID tokens: `RS256`, `RS384` or `RS512` |
| `CHABI_REQUIRE_EMAIL_VERIFICATION` | `false` | Require a verified email to sign in; also hides which addresses are registered |
| `CHABI_MAILER` | `log` | `smtp` to send real email; `log` prints tokens to the log |
| `CHABI_GRAPHQL_ENABLED` | `true` | Serve GraphQL at `POST /graphql` |
| `CHABI_GRPC_ADDR` | *(empty)*; `:9090` in the image | gRPC listen address; empty disables it |

See [every setting](docs/configuration.md), or copy [`.env.example`](.env.example).

## Documentation

| | |
|---|---|
| **Learn** | [Why Chabi?](docs/why-chabi.md) · [Getting started](docs/getting-started.md) · [API walkthrough](docs/walkthrough.md) · [Integration](docs/integration.md) · [Examples](examples/README.md) |
| **Design** | [Chabi in pictures](docs/design/visual-guide.md) · [System design](docs/design/system-design.md) · [C4 model](docs/design/c4-model.md) · [HLD](docs/design/hld.md) · [LLD](docs/design/lld.md) · [Code layout](docs/architecture.md) |
| **Identity** | [Authentication](docs/authentication.md) · [Authorization](docs/authorization.md) |
| **APIs** | [REST](docs/api.md) ([OpenAPI](src/api/openapi.yaml)) · [GraphQL](docs/graphql.md) · [gRPC](docs/grpc.md) |
| **Operate** | [Deployment](docs/deployment.md) · [Configuration](docs/configuration.md) · [Security model](docs/security.md) |
| **Upgrade** | [Changelog](CHANGELOG.md) · [Rename guide](docs/migrating-from-keyora.md) · [Legacy API](docs/legacy-tutorial-api.md) |
| **Project** | [Roadmap](docs/roadmap.md) · [Testing](docs/testing.md) · [Contributing](CONTRIBUTING.md) · [Project history](docs/assessment.md) · [Brand guide](docs/brand.md) |

A running server also provides its OpenAPI description at `/api/v1/openapi.yaml`.

## Project status

| Status | What |
|---|---|
| **Implemented** | Registration, sign-in, sign-out, profile and password management, email verification, password reset, multi-factor authentication (TOTP and recovery codes), known devices and remembering them for MFA, access and rotating refresh tokens, sessions and revocation, roles and permissions, multiple applications and tenants, audit log, OAuth 2.0 authorization code with PKCE, refresh and client-credentials grants, OpenID Connect ID tokens, userinfo and discovery |
| **Partial** | OpenID Connect: no RP-initiated logout, consent or certification |
| **New, not independently reviewed** | [Security keys (WebAuthn)](docs/authentication.md#security-keys-webauthn) as a second factor after the password, over REST, GraphQL and gRPC. Not FIDO certified |
| **New, not independently reviewed** | [Passkey sign-in](docs/authentication.md#passkey-sign-in): a user with a passkey signs in without typing a password, over REST, GraphQL and gRPC, off unless `CHABI_PASSKEYS` is set. It always sits alongside a password (or another sign-in method): there is no passkey sign-up. For browser apps; Android, iOS and Flutter are a later stage. Not FIDO certified |
| **New, not independently reviewed** | [Sign in with Google or GitHub](docs/authentication.md#sign-in-with-google-or-github), over REST, GraphQL and gRPC, off unless `CHABI_SOCIAL_KEY` is set. A provider account signs in only the user it is linked to, never by email. Not an OpenID Connect certification claim; the tests use fake providers |
| **New, not independently reviewed** | [Sign in with an OpenID Connect provider that a tenant names](docs/authentication.md#a-generic-openid-connect-provider), over REST, GraphQL and gRPC, off unless `CHABI_SOCIAL_OIDC` is set. Public providers with RSA-signed ID tokens only. Not an OpenID Connect certification claim; the tests use a fake provider |
| **New, not independently reviewed** | [Go SDK](sdk/go/README.md), **not published yet**: it verifies access tokens in an API, and signs users in from a server or from a program on the user's computer. Install it from a checkout |
| **New, not independently reviewed** | [TypeScript SDK](sdk/typescript/sdk/README.md), **not published**: it verifies access tokens in an API, and signs users in from a server or from an app without one. Install it from a checkout |
| **New, not independently reviewed** | [Python SDK](sdk/python/sdk/README.md), **not published**: it verifies access tokens in an API, and signs users in from a server or from a program on the user's computer. Install it from a checkout |
| **Experimental** | [Sign-in without sending the password](#our-goal-your-password-stays-on-your-device) (OPAQUE): off by default, not independently reviewed, over REST, GraphQL and gRPC. The only client for apps is an experimental TypeScript one, not published |
| **Not ready to use** | Single sign-on across a tenant's applications: built and tested, off by default, not independently reviewed |
| **Planned** | Passkeys for Android, iOS and Flutter apps, passkey-only accounts, an admin console, SDKs for other languages, and publishing them |

See the [roadmap](docs/roadmap.md) for details and priorities.

## Development

The server's Go code is in [`src/`](src), and the Go SDK is in [`sdk/go`](sdk/go):

```sh
cd src
make check        # format check, vet, zero-dependency check, all tests with the race detector
make test         # tests only
make fuzz         # fuzz the token parser and password verifier
make proto        # regenerate the gRPC code after changing a .proto file
make help         # everything else
```

Every module needs Go 1.27 or newer. They
are separate so that the core has no third-party dependencies:

| Module | Path | Third-party dependencies |
|---|---|---|
| Core: identity logic, REST, `jwt`, `guard` | `/src` | **none** |
| GraphQL transport | `/src/transport/graphql` | a GraphQL engine |
| gRPC transport and Go client (`chabipb`) | `/src/transport/grpc` | gRPC, Protocol Buffers |
| Redis cache and shared rate limits | `/src/cache/redis` | a Redis client |
| MongoDB store | `/src/store/mongodb` | the MongoDB driver |
| OPAQUE sign-in (experimental) | `/src/opaque` | an OPAQUE library and its elliptic-curve and Argon2id packages |
| WebAuthn verifier for security keys (new, not independently reviewed) | `/src/webauthn` | go-webauthn |
| Server binary | `/src/cmd/chabi` | PostgreSQL, MySQL and SQLite drivers, plus the MongoDB, Redis, OPAQUE, WebAuthn, GraphQL and gRPC modules |
| Gin adapter | `/src/adapters/gin` | Gin |
| Go SDK (new, not independently reviewed, not published yet) | `/sdk/go` | none; it uses the core's `jwt` package |
| Smoke command and end-to-end tests (not published) | `/src/tests` | gRPC, an OPAQUE client, and PostgreSQL, MySQL and MongoDB drivers |

See [CONTRIBUTING.md](CONTRIBUTING.md), the [repository layout](docs/architecture.md#repository-layout)
and the [testing guide](docs/testing.md).

## Background

*চাবি (chabi) is Bangla for "key".*

Before Chabi, its author built login, OAuth 2.0 and OpenID Connect in Go and wrote
about it on Medium:

1. [Building a Zero-Knowledge Authentication System in Go Without Ever Sending Passwords](https://medium.com/@rabbi.cse.sust.bd/building-a-zero-knowledge-authentication-system-in-go-without-ever-sending-passwords-358c21279cee)
2. [Building a Zero-Knowledge Login Flow in Go: No Password Ever Sent to the Server](https://medium.com/@rabbi.cse.sust.bd/building-a-zero-knowledge-login-flow-in-go-no-password-ever-sent-to-the-server-956e8cb6c8a8)
3. [Building OAuth 2.0 Authorization Code Flow in Go (RFC 6749)](https://medium.com/@rabbi.cse.sust.bd/building-oauth-2-0-authorization-code-flow-in-go-rfc-6749-12a1f92c1034)
4. [Building a Production-Grade JWT, JWKS and OpenID Connect Provider in Go](https://medium.com/@rabbi.cse.sust.bd/building-a-production-grade-jwt-jwks-and-openid-connect-provider-in-go-b8c964cc7cdd)

The articles are about that earlier work, not how Chabi works today. In particular,
**Chabi does not use zero-knowledge login**: its standard sign-in sends the password
to the server, which stores only a salted hash, so use HTTPS in production. Signing in
without sending the password is [experimental](#our-goal-your-password-stays-on-your-device),
off by default and not independently reviewed. Chabi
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

## License

Chabi is released under the [GNU General Public License v3.0](LICENSE).

<p align="center"><sub><strong>CHABI (চাবি)</strong> — One Key. Every Identity.<br>Build secure identity infrastructure. Keep integration simple.</sub></p>
