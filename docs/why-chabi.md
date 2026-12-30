# Why Chabi?

**Chabi is a self-hosted identity server that gives your apps accounts, sign-in, MFA,
tokens, roles and tenants through one API, over REST, GraphQL or gRPC, while your apps
keep their own sign-in screens.**

CHABI (চাবি) is Bangla for "key". Up to and including 0.2.0 it was called Keyora (see the
[rename guide](migrating-from-keyora.md)).

- [Who it is for, and who it is not for](#who-it-is-for-and-who-it-is-not-for)
- [Eight reasons to choose Chabi](#eight-reasons-to-choose-chabi)
- [How it compares](#how-it-compares)
- [Get started in 5 minutes](#get-started-in-5-minutes)
- [Status and maturity](#status-and-maturity)
- [FAQ](#faq)
- [Links](#links)

## Who it is for, and who it is not for

**Chabi fits you if:**

- You build your own applications (web, mobile, desktop, command line or services) and
  want to design every sign-in screen yourself.
- You want user data on your own servers, in a database you already run: SQLite,
  PostgreSQL (also through PgBouncer), MySQL 8.0.17 or later, or MongoDB as a replica set.
- Your services are in several languages, or some of them speak GraphQL or gRPC.
- You serve several organisations or customers and need tenants, each with its own users,
  roles, applications and audit events.
- You want to read and check the identity server you depend on: a small Go core with no
  third-party dependencies, and docs that list what is not built and not tested.

**Choose something else if you need, today:**

- **Hosted, themed sign-in pages.** Chabi serves no pages, sets no cookies and never
  redirects a browser. Your app builds the UI.
- **An admin console.** Administration is through the API. A web console is on the
  [roadmap](roadmap.md), not built.
- **Single sign-on across applications.** It is built and tested, but not ready to use and not
  independently reviewed.
- **Accounts that have only a passkey.** Passkey sign-in exists (new, off by default) but
  always alongside a password or another sign-in method; there is no passkey sign-up.
- **Other companies' apps offering "Sign in with *your company*".** That needs a hosted
  consent screen, which Chabi does not have.
- **SAML or LDAP.** Chabi signs in with Google, GitHub and
  [OpenID Connect providers that a tenant names](authentication.md#a-generic-openid-connect-provider)
  (new, not independently reviewed, off by default). Those need a public address and
  RSA-signed ID tokens.
- **A certified OpenID Connect provider, an independent security audit, or a managed
  service with a support contract.** Chabi has none of these yet.
- **Published SDKs.** A [Go SDK](../sdk/go/README.md) and a
  [TypeScript SDK](../sdk/typescript/sdk/README.md) are in the repository (new, not independently
  reviewed, not published yet). Other languages are served by documented examples.

## Eight reasons to choose Chabi

### 1. Your app owns the sign-in experience

Chabi is a JSON API. Your app collects the email and password on its own screen and sends
them to Chabi, which answers with tokens. There is no hosted login page to theme, and no
redirect through a page you did not build.

This also removes whole classes of attack: with no pages, cookies or redirects there is no
login page to clickjack, no session to fix and no open redirect through the identity
server.

**Proof:** the [security model](security.md#security-by-design) lists each attack this
design removes. `TestNoBrowserInterface` in `src/internal/httpapi/oauth_test.go` fails if
an OAuth endpoint serves a form, sets a cookie or redirects.

### 2. One set of operations over REST, GraphQL and gRPC

Every operation in the versioned REST API is also served over GraphQL and gRPC, with the
same rules, the same credentials and the same error codes. A token from one works with the
others. The OpenID Connect
discovery document and the JWKS are plain HTTP documents.

**Proof:** the [testing guide](testing.md#which-test-covers-which-feature) names a test for
each feature in each API. `src/internal/httpapi/openapi_test.go` fails if a served route is
missing from `src/api/openapi.yaml` or a documented route is not served. The
[quick start](../README.md#the-full-way-the-same-thing-with-curl-over-rest-graphql-and-grpc)
shows one token working over all three.

### 3. Your services check tokens locally

Access tokens are signed with RSA (RS512 by default; RS256 or RS384 if you choose). Your
services check them with Chabi's public keys, cached from its JWKS, and read the user's
roles and permissions from the token, so they do not call Chabi on every request. Chabi
rejects `none` and HMAC, so a service never holds a key that can mint tokens. In Go, the
[`guard`](../src/guard) package does this with the standard library only.

The trade-off is stated plainly: a revoked session's access token still verifies until it
expires (15 minutes by default). Use introspection where that is too long.

**Proof:** the `jwt` tests reject `alg: none`, HS256 key confusion, tampered tokens, wrong
issuer or audience and expired tokens, and the token parser is fuzzed (`make fuzz`; CI runs
a short fuzz too). See [what is tested](testing.md#what-is-tested-and-where).

### 4. A small core you can audit

The core module (identity logic, REST, `jwt` and `guard`) uses only the Go standard
library. Database drivers, GraphQL, gRPC, Redis, MongoDB, OPAQUE and WebAuthn each live in
their own module, which the core never imports.

**Proof:** `make check-deps` fails if the core module gains a dependency, and CI's Core job
runs it. CI actions are pinned to full commit SHAs. Releases carry build provenance, an
SBOM, and a container image signed with cosign; [verifying a release](security.md#verifying-a-release)
shows the commands. `make vuln` runs govulncheck on every module, and CI runs it too.

### 5. Simple to run, on the database you already have

Chabi is one static Go binary (built with `CGO_ENABLED=0`) or a distroless container that
runs as a non-root user. SQLite is built in and is the default. For several instances, use
PostgreSQL (directly or through PgBouncer), MySQL or MongoDB. Redis is optional: it caches
two sign-in lookups and shares rate limits between instances, and Chabi keeps working if
Redis fails. Migrations are built in. Release binaries are built for Linux, macOS and
Windows.

**Proof:** `src/Dockerfile`, `.github/workflows/release.yml`, the Compose files in
[`deploy/`](../deploy) and the [deployment guide](deployment.md).

### 6. Tenants and role-based access, built in

Each tenant has its own users, roles, permissions, applications and audit events. Roles
and permissions travel in the access token. A tenant administrator (a user with the
`chabi:admin` permission) manages only their own tenant, so the root admin key is not
needed for routine work.

**Proof:** the tenant ID is in every query, token and management path, and tests attack
it from each side: `TestCrossTenantAccessIsDenied` and `TestPrivilegeEscalation` for REST,
and the `security_test.go` files of the GraphQL and gRPC modules. See
[authorization](authorization.md) and [tenant isolation](security.md#tenant-isolation).

### 7. Every database passes the same tests, and a skipped test cannot pass

One storage test suite (`internal/store/storetest`) runs against the memory store, SQLite,
PostgreSQL, PostgreSQL through PgBouncer, MySQL, MongoDB and the Redis cache wrapper. It
covers constraints, single-use tokens and codes under concurrency, cascades, tenant
isolation and injection payloads stored inertly. CI starts real PostgreSQL, PgBouncer,
MySQL, MongoDB and Redis, and fails unless each named database test prints a pass, so a
test that skips for lack of a service cannot count as passing. Other tests run two server
processes on one database and check that they share state.

**Proof:** [what CI requires](testing.md#what-ci-requires) and
`.github/scripts/require-passed.sh`. The project's rule is that a security test must fail
when its check is removed. The testing guide also lists
[what is not tested](testing.md#what-is-not-tested), including load and performance.

### 8. Working examples in many languages

- [Quick start programs](../examples/quickstart) in Node.js, Go, Java, C#, Python and
  Ruby, one file each with no packages to install. CI runs every one against a real Chabi.
- API examples in Go (net/http, Gin), JavaScript and TypeScript (Express), Python (FastAPI,
  Flask), Java (Spring Boot, plain Java), C# (ASP.NET Core), PHP (Laravel) and Ruby
  (Sinatra).
- Mobile apps for Android (Kotlin), iOS (Swift) and Flutter (Dart).
- A [full-stack Next.js and Go app](../examples/fullstack) whose server keeps tokens in an
  encrypted `HttpOnly` cookie, with browser tests in CI.

**Proof:** [`examples/verify.py`](../examples/verify.py) runs the same black-box checks
(tampered tokens, expiry, roles, reused refresh tokens) against an example and a live
Chabi; CI runs it on four of the language examples. See the [examples guide](../examples/README.md).

## How it compares

Only claims we could check are in this table. "Not compared" means we did not verify it,
not that the product lacks it. Every product here changes; check its own documentation
before you decide.

| | Runs where | Sign-in screens | License | Written in |
|---|---|---|---|---|
| **Chabi** | Your servers | **Your app's own; Chabi serves no pages** | GPL-3.0 | Go |
| Keycloak | Your servers | Its own login pages, which you customise with themes | Apache 2.0 | Java |
| Ory Kratos | Your servers, or Ory's managed service | Headless and API-first: your app's own | Apache 2.0 | Go |
| Supabase Auth | Your servers, or hosted as part of Supabase | Not compared | MIT | Go |
| authentik | Your servers | Not compared (sign-in flows are built from stages in its admin interface) | MIT, with a separate source-available enterprise edition | Not compared |
| Auth0 (Okta) | The vendor's cloud | Not compared | Commercial service; paid plans priced by monthly active users | — |
| Firebase Authentication | Google's cloud | Not compared | Commercial service; with Identity Platform, priced by monthly active users above a no-cost tier | — |
| A hand-rolled login | Your servers | Your app's own | Yours | Yours |

Where Chabi is different from most of these, according to its own docs: one operation set
over REST, GraphQL **and** gRPC; a core module with no third-party dependencies; and tenants
and roles carried in the token. Ory Kratos shares Chabi's headless, API-first approach; if
that is what draws you, compare the two directly.

Against a hand-rolled login, Chabi gives you, already written and tested: password hashing
with a breached-password list, lockout and rate limits on every sign-in path, rotating
refresh tokens with reuse detection, MFA, email verification and password reset, the
authorization code flow with mandatory PKCE, an audit trail, and tenant isolation.

## Get started in 5 minutes

You need Docker and one of Node.js, Go, Java, .NET, Python or Ruby.

If `docker run` says *denied* or *unauthorized*, build the image from the source first
(a minute or two), then run the command again:

```sh
docker build -t ghcr.io/rabbicse/chabi:latest "https://github.com/rabbicse/chabi.git#master:src"
```

On macOS or Linux:

```sh
# 1. Start Chabi with a random admin key (the admin key stays on your machine or server)
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -e CHABI_ADMIN_KEY ghcr.io/rabbicse/chabi:latest &&
  for i in $(seq 60); do curl -fs localhost:8080/readyz >/dev/null && break; sleep 1; done &&
  curl -fs localhost:8080/readyz >/dev/null && echo "Chabi is ready"

# 2. Sign a user up and in from one file (Node.js 22 or newer shown here)
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.mjs
node quickstart.mjs

# 3. Remove Chabi and its data when you are done
docker rm -f -v chabi
```

The [README quick start](../README.md#quick-start) has the commands for Windows and the
other languages, and says what to do if the image cannot be pulled.

To build from source instead (Go 1.27 or newer):

```sh
git clone https://github.com/rabbicse/chabi.git && cd chabi
make -C src build                                 # writes src/bin/chabi
CHABI_GRPC_ADDR=:9090 ./src/bin/chabi serve       # SQLite in ./data
```

Then follow the [API walkthrough](walkthrough.md) or [getting started](getting-started.md),
which runs a complete Next.js and Go app.

**Keep secrets on servers.** A confidential application (a server, or the server half of a
web app) gets a client secret and keeps it in its own secret store. Browser, mobile and
desktop apps are public applications: they use the authorization code flow with PKCE and
never hold a client secret. The admin key, the client secrets and Chabi's own keys
(`CHABI_MFA_KEY`, `CHABI_KEYS_ENCRYPTION_KEY` and others) never belong in a browser or a
mobile app. See [pick the shape of your app](getting-started.md#3-pick-the-shape-of-your-app).

## Status and maturity

**Chabi is pre-release.** Everything listed as a feature is implemented and tested, but
Chabi has **not had an independent security audit**, and its API may change before 1.0.
Before 1.0, minor versions may contain breaking changes; the [changelog](../CHANGELOG.md)
marks them.

- **Releases:** the latest tagged release is 0.2.0 (2026-11-28), published under the old
  name Keyora. Much of what this page describes, including MFA, MySQL, MongoDB, Redis and
  everything in the lists below, is on the `master` branch and listed under
  `[Unreleased]` in the changelog, not yet in a tagged release.
- **Implemented and tested:** registration, sign-in and sign-out, profile and password
  management, email verification and password reset, MFA with an authenticator app (TOTP)
  and recovery codes, known devices, access tokens and rotating refresh tokens, sessions
  and revocation, roles and permissions, tenants and applications, the audit log, OAuth 2.0
  authorization code with PKCE, refresh and client-credentials grants.
- **OpenID Connect, the parts that are implemented and tested:** ID tokens (with `nonce`
  and `at_hash`), `prompt` and `max_age`, userinfo and discovery. RP-initiated logout,
  consent and certification are missing.
- **New, not independently reviewed:** [security keys (WebAuthn)](authentication.md#security-keys-webauthn)
  as a second factor after the password, not FIDO certified, tested with a software
  authenticator rather than real devices;
  [passkey sign-in](authentication.md#passkey-sign-in) with a discoverable passkey and no
  password step, off unless `CHABI_PASSKEYS` is set, always alongside a password or another
  sign-in method, with the same testing limits; and
  [sign in with Google or GitHub](authentication.md#sign-in-with-google-or-github), off
  unless `CHABI_SOCIAL_KEY` is set, or with an
  [OpenID Connect provider that a tenant names](authentication.md#a-generic-openid-connect-provider),
  off unless `CHABI_SOCIAL_OIDC` is set too, all tested against fake providers. None of
  these makes a conformance or certification claim.
- **Experimental, off by default, not independently reviewed:**
  [OPAQUE sign-in](authentication.md#opaque-sign-in-experimental), where the password is
  never sent to Chabi. Off unless `CHABI_OPAQUE_KEY` is set. The main
  sign-in sends the password over HTTPS and stores only a salted hash.
- **Not ready:** single sign-on across a tenant's applications. Its storage, rules and API
  calls exist, but it is documented as not ready to use.
- **Planned, no date:** an admin console, publishing the [Go SDK](../sdk/go/README.md) and the
  [TypeScript SDK](../sdk/typescript/sdk/README.md) that are in the repository (new, not
  independently reviewed, not published yet), SDKs for other languages, and an independent
  security review before 1.0. See the [roadmap](roadmap.md).

## FAQ

**Does Chabi need a browser redirect for OAuth?**
No. The authorization request is a JSON call from your app, PKCE with `S256` is required for
every client, and Chabi never sends a redirect. Your app sends the user where it wants.

**Can a single-page app or a mobile app use Chabi without a server?**
Yes, as a public application with the authorization code flow and PKCE, and no client
secret. For web apps with a server, the docs recommend a backend for frontend that keeps
tokens in an encrypted `HttpOnly` cookie, so page JavaScript never sees them. See
[building a secure browser app](security.md#building-a-secure-browser-app).

**How are passwords stored?**
As salted PBKDF2-SHA256 hashes. Common and breached passwords on a built-in list are
refused. [Why PBKDF2 and not Argon2 or bcrypt](security.md#why-pbkdf2-and-not-argon2-or-bcrypt)
explains the choice.

**What happens when I revoke a session?**
Its refresh token stops working, and Chabi's own API and introspection reject its access
tokens at once. Services that check tokens locally accept them until they expire (15
minutes by default); use introspection where that matters. See
[sign out](authentication.md#sign-out).

**Can I run several instances?**
Yes, with PostgreSQL, MySQL or MongoDB, sharing the database, signing keys and settings.
Add Redis to share rate limits. SQLite is for exactly one instance. See the
[deployment guide](deployment.md).

**Is there a GUI for administrators?**
Not yet. Administration is through the API, with the root admin key or a tenant
administrator's token. An admin console is on the roadmap.

**How fast is it?**
There are no published benchmarks or load tests yet; the testing guide says so, and load
testing with published numbers is on the roadmap.

**What does GPL-3.0 mean for me?**
Chabi is free and open source under the [GNU General Public License v3.0](../LICENSE). Read
the license, or ask your lawyer, about how it applies to the way you modify or distribute
Chabi.

## Links

- [README](../README.md) and [quick start](../README.md#quick-start)
- [Getting started](getting-started.md) · [API walkthrough](walkthrough.md) ·
  [Integration guide](integration.md) · [Examples](../examples/README.md)
- [Chabi in pictures](design/visual-guide.md) · [System design](design/system-design.md)
- [Authentication](authentication.md) · [Authorization](authorization.md)
- [REST](api.md) ([OpenAPI](../src/api/openapi.yaml)) · [GraphQL](graphql.md) · [gRPC](grpc.md)
- [Security model](security.md) · [Testing](testing.md) · [Deployment](deployment.md) ·
  [Configuration](configuration.md)
- [Roadmap](roadmap.md) · [Changelog](../CHANGELOG.md) · [Report a vulnerability](../SECURITY.md)
