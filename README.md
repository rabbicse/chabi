<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo-light.svg" alt="CHABI (চাবি) — One Key. Every Identity." width="440">
  </picture>
</p>

<h1 align="center">CHABI (চাবি)</h1>

<h3 align="center">One Key. Every Identity.</h3>

<p align="center">
  <b>The self-hosted sign-in server that lets your app keep its own sign-in page.</b><br>
  Accounts, MFA, tokens, roles and tenants, over REST, GraphQL and gRPC, from one Go binary.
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
  <a href="#quick-start"><b>Quick start</b></a>
  &nbsp;·&nbsp; <a href="#why-chabi">Why Chabi</a>
  &nbsp;·&nbsp; <a href="#features">Features</a>
  &nbsp;·&nbsp; <a href="#examples">Examples</a>
  &nbsp;·&nbsp; <a href="#architecture">Architecture</a>
  &nbsp;·&nbsp; <a href="#security">Security</a>
  &nbsp;·&nbsp; <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/rabbicse/chabi@7dbdae713df0544485ce489728dc12eca660d3c1/assets/video/chabi-promo.mp4"><img src="assets/video/chabi-promo-preview.webp" alt="Animated preview of the Chabi film: an app's sign-in page and the work behind it, a golden key and a blue door, an API checking a token itself, a refresh token used twice ending the session, REST, GraphQL and gRPC with the same rules, and SQLite, PostgreSQL, MySQL and MongoDB." width="800"></a>
  <br>
  <sub><b><a href="https://cdn.jsdelivr.net/gh/rabbicse/chabi@7dbdae713df0544485ce489728dc12eca660d3c1/assets/video/chabi-promo.mp4">▶ Watch the film with sound</a></b> (88 seconds) or <a href="https://youtu.be/a4r3Znwbi2o">on YouTube</a></sub>
</p>

Every app has a sign-in page. Behind it is the work nobody sees: password resets, lockouts,
two-step codes, sessions, roles, an audit trail. **Chabi does that work in one server you
run, and your app keeps its own screens.** No hosted login page, no redirects, no cookies.

> **Status: pre-release.** Everything described here as a feature is implemented and
> tested, but Chabi has not had an independent security audit, and its API may change
> before 1.0. See [what is not built yet](#project-status).

## Why Chabi

**Use Chabi when you build the app and want to own its sign-in, without building the hard part.**

| Strength | What it means for you |
|---|---|
| **No redirect, no hosted page** | Users never leave your app. Sign-in, MFA and account screens are yours, on web, mobile, desktop and the command line. |
| **API first, three ways** | Everything Chabi does is an API call, over REST, GraphQL or gRPC, with the same rules and the same error codes. |
| **One command to try, one binary to run** | SQLite is built in. No Java runtime, no separate cache or database is needed to start. |
| **The database you already have** | PostgreSQL, MySQL, MongoDB or SQLite. All of them pass one shared test suite. |
| **Your APIs keep answering** | They check signed tokens themselves, so they do not call Chabi for every request. |
| **Safe defaults** | Rotating refresh tokens with reuse detection, account lockout, rate limits, PKCE required, an audit trail. |
| **Built for many customers** | Tenants have their own users, roles, applications, MFA rule and audit events. |
| **A password that stays on the device** | With OPAQUE sign-in (experimental, off by default, not independently reviewed), the server never receives the password. |
| **Small enough to read** | The core uses only the Go standard library, and `make check` fails if it gains a dependency. |
| **Plain about its limits** | What is new, experimental or missing is written next to the feature. |

## Quick start

You need [Docker](https://docs.docker.com/get-docker/). Nothing else to install or set up.

**Prefer to watch?** [Getting started with Chabi](https://youtu.be/1h99Wk0FDQ8) (13 minutes, on YouTube) shows these
steps, a live demo, the system design, sign-in from seven languages, and five attacks on a test server.

### 1. Start Chabi with one command

```sh
curl -fsSL https://raw.githubusercontent.com/rabbicse/chabi/master/start.sh | sh
```

That starts Chabi on your computer, creates your first application, and signs a test user up
and in to show you that it works:

```
Chabi is running, and a test user just signed up and signed in:
  ada-85cde9@example.com (active)

  REST      http://localhost:8080/api/v1
  GraphQL   http://localhost:8080/graphql
  gRPC      localhost:9090
  Settings  chabi.env (your client ID, client secret and admin key: keep it private)
```

The first run can take a few minutes while Docker gets or builds Chabi. Run the command again
whenever you want to start it: your data and settings stay. You can
[read the script](start.sh) first; it is short.

### 2. Sign a user in from your own code

Your form collects the email and password, and your server sends them to Chabi. In the folder
that has `chabi.env`:

```sh
. ./chabi.env

# Sign up
curl $CHABI_URL/api/v1/auth/register -u "$CHABI_CLIENT_ID:$CHABI_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"email":"grace@example.com","password":"correct horse battery"}'

# Sign in: the answer has an access token and a refresh token
curl $CHABI_URL/api/v1/auth/login -u "$CHABI_CLIENT_ID:$CHABI_CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"email":"grace@example.com","password":"correct horse battery"}'
```

Those are the same two requests in every language.

### 3. Pick your language

| | Start here |
|---|---|
| **One small file, no packages** | [Node.js, Go, Java, C#, Python and Ruby](examples/quickstart) |
| **An API that checks the token** | [Express, FastAPI, Gin, Spring Boot, ASP.NET Core, Laravel, Sinatra and more](#examples) |
| **A complete web app** | [Next.js and Go, step by step](docs/getting-started.md#4-run-the-full-stack-example) |
| **A mobile, desktop or single-page app** | [Sign in without a client secret, using PKCE](docs/walkthrough.md#apps-without-a-secret-authorization-code-with-pkce) |

<details>
<summary><b>Windows</b></summary>

Run the same command in Git Bash or in a WSL terminal, with Docker Desktop running. In
PowerShell, get or build the image, then start it:

```powershell
docker build -t ghcr.io/rabbicse/chabi:latest "https://github.com/rabbicse/chabi.git#master:src"
$key = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($key)
$env:CHABI_ADMIN_KEY = -join ($key | ForEach-Object { $_.ToString("x2") })
docker run -d --name chabi -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 -e CHABI_ADMIN_KEY ghcr.io/rabbicse/chabi:latest
```

Then run one of the [small programs](examples/quickstart) in the same window. It creates the
application and signs a user in.

</details>

<details>
<summary><b>Other ports, stopping and removing</b></summary>

If a port is in use, choose others:

```sh
curl -fsSL https://raw.githubusercontent.com/rabbicse/chabi/master/start.sh | CHABI_PORT=8081 CHABI_GRPC_PORT=9091 sh
```

Stop Chabi with `docker stop chabi`. Remove it, with its data and settings, with
`docker rm -f chabi && docker volume rm chabi-data && rm chabi.env`.

The script is for trying Chabi and for development: only your own computer can reach that
Chabi. To put it on a server, see [deployment](#deployment).

</details>

### The full way: the same thing with curl, over REST, GraphQL and gRPC

<details>
<summary><b>Show the raw requests</b>, and one token working over every API</summary>

This makes a tenant and an application itself, then uses one token with every API. It needs
`curl` and `jq`, and Chabi from step 1 still running. In the folder that has `chabi.env`:

```sh
. ./chabi.env
K=$CHABI_URL; JSON="Content-Type: application/json"; ADMIN="Authorization: Bearer $CHABI_ADMIN_KEY"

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

</details>

**Next:** the [getting started guide](docs/getting-started.md) builds a complete app on Chabi,
and the [API walkthrough](docs/walkthrough.md) shows every call from setup to signing out.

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

## How it compares

|  | Typical identity server | Typical identity SaaS | **Chabi** |
|---|---|---|---|
| Sign-in screens | Its own hosted pages, themed | The vendor's pages or widgets | **Your app's own UI** |
| Browser redirects | Usually required | Usually required | **None** |
| Where user data lives | Your servers | The vendor's cloud | **Your servers** |
| APIs for your apps | Mostly REST | REST and vendor SDKs | **REST, GraphQL and gRPC** |
| What you run | A server with its own admin console | Nothing | **One ~23 MB binary or container** |
| Cost | Free or licensed | Usually per active user | **Free and open source (GPL-3.0)** |

## When to choose something else

Chabi signs people in to **your own** applications. Choose something else if you need
other companies' apps to offer "Sign in with *your company*", because that needs a hosted
consent screen. **Single sign-on is built and tested, but [not ready to use](docs/roadmap.md) and
not independently reviewed.**
Security keys work as a second factor, users can sign in with a passkey (off unless
`CHABI_PASSKEYS` is set) and users can sign in with Google, GitHub or an OpenID Connect
provider that a tenant names (off unless you turn them on; all new, not
independently reviewed).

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
- New, not independently reviewed, and each off until you turn it on: security keys, passkeys
  for browser apps, sign-in with Google, GitHub or an OpenID Connect provider that a tenant names

**Tokens and sessions**
- RS512 access tokens (RS256 or RS384 if you choose) with a JWKS endpoint
- Rotating refresh tokens with reuse detection
- Known devices, for each application that turns them on (off by default): list, rename
  and remove them (removing signs the device out), with an email on a sign-in from a new
  device
- Per-device sessions you can list and revoke
- Live token introspection
- New, not independently reviewed: access tokens bound to a key the client holds
  ([DPoP](docs/authentication.md#sender-constrained-tokens-dpop), ES256 proofs only)

</td>
<td width="50%" valign="top">

**OAuth 2.0 and OpenID Connect**
- Authorization code flow with mandatory PKCE, API only
- Refresh-token and client-credentials grants
- ID tokens, userinfo, discovery

**Authorization and tenancy**
- Roles and permissions carried in the token
- Roles for machine clients too
- New, not independently reviewed: [groups](docs/authorization.md#groups) that give their roles
  to all of their members
- New, not independently reviewed: [user fields](docs/user-fields.md), which a tenant declares for
  its users, with values in access tokens if an administrator lists them for the application
- New, not independently reviewed: [invitations](docs/authentication.md#invitations) by email, with
  roles, groups and field values, also while a tenant has closed sign-up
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
- Optional in-memory cache when you do not use Redis
- Built-in migrations

</td>
<td valign="top">

**Operations**
- JSON logs, request IDs, Prometheus metrics, health probes
- Rate limiting (shared across instances with Redis), CORS, security headers
- Audit trail of every security event
- New, not independently reviewed: [webhooks](docs/integration.md#receiving-webhooks) that post
  audit events, signed, to your own systems. Off until you turn them on
- Graceful shutdown, non-root container

</td>
</tr>
</table>

## Our goal: your password stays on your device

Most sign-in systems ask you to trust the server with your password, even if only for a
moment. Chabi's goal is to remove that trust. With **OPAQUE sign-in** turned on:

1. **Prove it, don't send it.** Your device uses the password to make a proof that works
   only once. The password is never sent to Chabi or stored by it, even at sign-up.
2. **Then check a second factor.** Chabi opens a session only after the proof **and**
   an MFA code are both right.

[![Experimental, off by default and not independently reviewed: the password stays on the user's device. The app sends Chabi a one-time proof, and Chabi checks it with a protected record that is not the password. Chabi then checks an MFA code, and signs the user in only after both steps.](docs/design/diagrams/password-goal.drawio.svg)](docs/design/diagrams/password-goal.drawio.svg)

> **The first stage is built, and it is experimental, off by default and not independently
> reviewed.** Chabi's main sign-in still sends the password over HTTPS and stores only a
> salted hash. OPAQUE sign-in is served over REST, GraphQL and gRPC when `CHABI_OPAQUE_KEY`
> is set.

<details>
<summary><b>How it is built, and what it does not solve</b></summary>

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

</details>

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
- [Sender-constrained tokens (DPoP)](docs/authentication.md#sender-constrained-tokens-dpop): a
  client can bind its access tokens to a key it holds. An application can require it.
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

Chabi uses environment variables. The first to set are `CHABI_ADMIN_KEY`,
`CHABI_ISSUER`, `CHABI_DB_DRIVER` and `CHABI_DB_DSN`.

<details>
<summary><b>The main settings</b></summary>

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

</details>

See [every setting](docs/configuration.md), or copy [`.env.example`](.env.example).

## Documentation

| | |
|---|---|
| **Learn** | [Why Chabi?](docs/why-chabi.md) · [Getting started](docs/getting-started.md) · [API walkthrough](docs/walkthrough.md) · [Integration](docs/integration.md) · [Examples](examples/README.md) |
| **Design** | [Chabi in pictures](docs/design/visual-guide.md) · [System design](docs/design/system-design.md) · [C4 model](docs/design/c4-model.md) · [HLD](docs/design/hld.md) · [LLD](docs/design/lld.md) · [Code layout](docs/architecture.md) |
| **Identity** | [Authentication](docs/authentication.md) · [Authorization](docs/authorization.md) · [User fields](docs/user-fields.md) |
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
| **New, not independently reviewed** | [Sender-constrained tokens (DPoP)](docs/authentication.md#sender-constrained-tokens-dpop), over REST, GraphQL and gRPC: a client that sends a proof (ES256 only) gets an access token bound to its key, and an application can require it (off by default). No server nonce, and no claim of conformance to RFC 9449 |
| **New, not independently reviewed** | [Groups](docs/authorization.md#groups), managed over REST, GraphQL and gRPC: a group gives its roles to all of its members. Groups do not nest, and their names are in no token |
| **New, not independently reviewed** | [User fields](docs/user-fields.md), over REST, GraphQL and gRPC: a tenant declares typed fields for its users, who can fill them in at sign-up or later, or only administrators can. Values are not encrypted, and what a user enters is not checked to be true |
| **New, not independently reviewed** | [Invitations](docs/authentication.md#invitations), over REST, GraphQL and gRPC: an administrator invites a person by email with roles, groups and field values, and the person creates the account, also while the tenant has closed sign-up. Chabi mails the token or hands it to the administrator |
| **New, not independently reviewed** | [Webhooks](docs/integration.md#receiving-webhooks), managed over REST, GraphQL and gRPC, off unless `CHABI_WEBHOOK_KEY` is set: Chabi posts signed audit events to public HTTPS addresses, retries failures, and can deliver an event more than once |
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

<p align="center"><sub>Film music: 'Vanguard' by Scott Buckley, released under <a href="https://creativecommons.org/licenses/by/4.0/">CC-BY 4.0</a>. <a href="https://www.scottbuckley.com.au">www.scottbuckley.com.au</a>. Changes: shortened and lowered under the voice.</sub></p>
