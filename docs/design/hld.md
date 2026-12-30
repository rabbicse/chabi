# High-level design

What each part of Chabi is responsible for, and why it is designed that way. The
[C4 model](c4-model.md) has the diagrams, and the [low-level design](lld.md) explains
how each part works inside.

**New to Chabi?** Start with [Chabi in pictures](visual-guide.md).

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [Requirements](#2-requirements)
3. [Constraints](#3-constraints)
4. [Architecture](#4-architecture)
5. [Interfaces](#5-interfaces)
6. [Data](#6-data)
7. [Cross-cutting concerns](#7-cross-cutting-concerns)
8. [Design decisions](#8-design-decisions)
9. [Known limits](#9-known-limits)

## 1. Goals and non-goals

**Goals**

- Provide identity for your own applications: accounts, sign-in, sessions, tokens,
  roles and tenants.
- Let each application keep its own sign-in screens.
- Let services authorise requests without calling Chabi each time.
- Keep each customer organisation's data separate in one installation.
- Stay small enough to read, audit and run.

**Non-goals**

- **Hosted pages.** Chabi has no login or consent screens, so it cannot offer "Sign in
  with *your company*" to third-party apps.
- **HMAC-signed tokens.** A service that can check tokens must not be able to create
  them.
- **The OAuth implicit and password grants.** Chabi's own sign-in endpoints take
  passwords, but its OAuth token endpoint does not.

Single sign-on is built and tested, but [not ready to use](../roadmap.md) and not independently reviewed. Passkey sign-in is [built](../authentication.md#passkey-sign-in) (new, not independently reviewed, off unless `CHABI_PASSKEYS` is set); native apps and passkey-only accounts are planned. Sign in with Google or GitHub is [built](../authentication.md#sign-in-with-google-or-github) (new, not independently reviewed); other providers are planned.

## 2. Requirements

### What it does

| Area | Features |
|---|---|
| Accounts | Register, sign in, sign out, edit the profile, change or reset the password, verify the email address |
| Multi-factor authentication (MFA) | Optional for each user, or required by the tenant's policy: authenticator app codes (TOTP) and recovery codes. Administrators can reset it |
| Sessions | List and revoke sessions, rotate refresh tokens, detect a reused one |
| Tokens | RSA-signed access tokens, public keys (JWKS), introspection. Tokens and introspection carry `amr` and `auth_time` |
| OAuth 2.0 | Authorization code with mandatory PKCE, refresh token and client credentials grants |
| OpenID Connect | ID tokens, userinfo and discovery. [Partial](../roadmap.md) and not certified |
| Authorization | Roles and permissions per tenant, included in user access tokens |
| Management | Tenants and their policy (MFA rule, password minimum, lockout), applications, users, roles, permissions, sessions and audit events |

### How well it does it

Chabi has **no published performance or availability targets**, because load tests have
not been published. These are the qualities the design supports:

| Quality | How the design supports it | Limit |
|---|---|---|
| Security | Secure defaults, checks shared by every API, only hashes of passwords and tokens stored | No independent audit. [Legacy mode](../legacy-tutorial-api.md) is weaker |
| Speed | Services check tokens locally, without calling Chabi | Each sign-in hashes a password, which uses a lot of CPU on purpose |
| Scaling | With PostgreSQL, MySQL or MongoDB, any instance can serve any request. Redis can share rate limits and cache some lookups | Some state is [kept per process](lld.md#9-state-and-concurrency) |
| Availability | Services can use cached keys while Chabi is down, and Chabi works without Redis if it fails | Sign-in needs Chabi and its database. See [failures](system-design.md#7-what-happens-when-something-fails) |
| Portability | One static binary, or a small container image | SQLite supports one instance only |
| Maintainability | Core with no dependencies, one storage test suite for every store | – |
| Monitoring | JSON logs with request IDs, HTTP metrics, health checks, audit events | Metrics do not include gRPC. There is no tracing |

## 3. Constraints

| Constraint | Effect on the design |
|---|---|
| The core module may use only the Go standard library. `make check-deps` enforces this | Database drivers, Redis, GraphQL and gRPC are in separate modules. Passwords use PBKDF2, because the standard library does not include Argon2 |
| No cgo | SQLite uses a pure-Go driver |
| API only | Chabi serves no pages, sets no cookies and never redirects a browser |
| The same tables on PostgreSQL, MySQL and SQLite | Times are stored as Unix milliseconds, and lists as JSON text |
| PgBouncer in transaction pooling mode must work | Nothing depends on the state of a database connection. Migrations use a transaction-level lock |

## 4. Architecture

Chabi is a **modular monolith**: one process with clear boundaries inside it, built as
ports and adapters.

[![A request enters through REST, GraphQL or gRPC. If the caller must be checked, it goes through the access layer first. The service layer makes every decision, and uses storage, email and security tools.](diagrams/hld-layers.drawio.svg)](diagrams/hld-layers.drawio.svg)

| Layer | Packages | Responsible for | Does not |
|---|---|---|---|
| Delivery | `httpapi`, `transport/graphql`, `transport/grpc` | Reading and writing each protocol, logging, limiting request size | Make business decisions |
| Access | `access`, `ratelimit` | Identifying callers, protecting tenant boundaries in the management API, limiting credential requests | Read a protocol, such as HTTP headers |
| Service | `service` | Every use case and policy, writing audit events | Know about HTTP or databases |
| Ports | `store`, `mailer` | The storage and email interfaces (`mailer` also contains the implementations) | – |
| Storage adapters | `sqlstore`, `memory`, `store/mongodb` | Storing data, atomic operations | Make policy decisions |
| Security tools | `security`, `jwt` | Passwords, random tokens, signing keys and JWTs | Access the database |
| Startup | `server`, `config`, `cmd/chabi` | Reading settings, connecting the parts, starting and stopping | – |

A request passes through delivery, then the access layer if it needs one, and then the
service, which calls storage, email and the security tools. Errors come back as
`domain.Error` values, and each API translates them for its own protocol. Any other
error is logged, and the client sees only `internal_error`.

## 5. Interfaces

| Interface | Address | Contract | Used by |
|---|---|---|---|
| REST | `:8080/api/v1/*` | [OpenAPI](../../src/api/openapi.yaml) | Apps, administrators |
| OAuth 2.0 and OpenID Connect | `:8080/api/v1/oauth/*`, `/.well-known/*` | [Authentication guide](../authentication.md) | OAuth and OIDC clients |
| GraphQL | `:8080/graphql` | [`schema.graphql`](../../src/transport/graphql/schema.graphql) | Apps, administrators |
| gRPC | `CHABI_GRPC_ADDR` | [`chabi/v1` protos](../../src/transport/grpc/proto/chabi/v1) | Apps, administrators |
| Public keys (JWKS) | `:8080/.well-known/jwks.json` | RFC 7517 | Services that check tokens |
| Health and metrics | `:8080/livez`, `/readyz`, `/metrics` | JSON, and Prometheus text format | Orchestrators, monitoring |
| Go libraries | `guard`, `jwt`, `adapters/gin` | Go API | Go services |

The authorization endpoint accepts a JSON `POST` and returns the code as JSON. It never
redirects, so a library that opens a browser at that endpoint cannot run that step. The
token endpoint uses the standard OAuth format, so libraries can exchange codes and
refresh tokens.

### Who can call what

| Caller | Proves who it is with | Can |
|---|---|---|
| Confidential application | Client ID and secret | Sign users in, introspect tokens, use client credentials |
| Public application | Client ID. Browser requests must also come from an allowed origin. The authorization code flow adds PKCE | Sign users in |
| User | Access token | Manage their own account and sessions |
| Tenant administrator | Access token of a user with the `chabi:admin` permission | Manage **their own** tenant, including its policy, but not rename or suspend it |
| Root administrator | `CHABI_ADMIN_KEY` | Create and manage every tenant |

A public application's client ID is not a secret. Scripts can imitate a browser's
`Origin` header, so checking it only protects users in real browsers.

## 6. Data

[![The database holds tenants, apps, users, roles, sessions, MFA records and audit events. Files and settings hold the signing keys, admin key and MFA key. Redis is optional and holds encrypted copies and rate limits.](diagrams/hld-data.drawio.svg)](diagrams/hld-data.drawio.svg)

How the stored records relate to each other:

```mermaid
erDiagram
    TENANT ||--o{ APPLICATION : has
    TENANT ||--o{ USER : has
    TENANT ||--o{ ROLE : has
    TENANT ||--o{ PERMISSION : has
    TENANT ||--o{ AUDIT_EVENT : records
    USER }o--o{ ROLE : "is given"
    ROLE }o--o{ PERMISSION : grants
    USER ||--o| MFA : "can turn on"
    USER ||--o{ SESSION : "signs in to"
    APPLICATION ||--o{ SESSION : opens
    SESSION ||--o{ REFRESH_TOKEN : rotates
    SESSION ||--o{ AUTHORIZATION_CODE : "is opened for"
    USER ||--o{ VERIFICATION_TOKEN : receives
```

- **Users belong to a tenant, not to one application.** Any application in the tenant
  can sign them in. Single sign-on between applications is built, but not ready to use.
- **A session is one sign-in.** It belongs to one user and one application, and its
  refresh tokens rotate.
- **Access tokens are not stored.** They carry a session ID, which Chabi can check.
  Client credentials tokens have no session.
- **Audit events belong to one tenant.**

| Data | Where | How long |
|---|---|---|
| Tenants, applications, users, roles, permissions | Database | Until deleted. The API can suspend a tenant, but cannot delete it |
| MFA: encrypted app secrets, hashes of recovery codes, and the count of wrong codes | Database | Until MFA is turned off or the user is deleted. A setup that was never finished stays until the user starts again or is deleted |
| Sessions, refresh and verification tokens, authorization codes | Database | Removed by an hourly cleanup, once they have been expired for at least 24 hours |
| Audit events | Database | **No automatic removal.** Plan for the table to grow |
| Signing keys | Files | Until an operator deletes them |
| Optional encrypted copies of applications and tenants | Redis | 30 seconds by default, up to 5 minutes |
| Optional shared rate limits | Redis | Until an idle limit is full again, plus 1 second |

The [LLD](lld.md#7-data-design) has the full schema.

## 7. Cross-cutting concerns

### Security

The [security model](../security.md) is the main reference. At this level, it relies on
these boundaries:

- **The app collects the password, and Chabi checks it.** The app must protect the
  password while it handles it, and send it over HTTPS.
- **Only Chabi can sign tokens.** Services need only public keys.
- **Tenant boundaries are checked in more than one place:** management access, token
  checks and storage queries.
- **The proxy terminates TLS.** Chabi uses plain HTTP and plaintext gRPC, so its ports
  must not be reachable from the internet.

### Configuration

All settings are `CHABI_*` environment variables, checked together at startup. If any
are invalid, Chabi lists them all and does not start. Settings and signing keys are read
only at startup, so changing them needs a restart.

### Monitoring

| Signal | Contents |
|---|---|
| Logs | JSON by default, or text. One line for each HTTP and gRPC request, with a request ID. They leave out request bodies and credentials, except that the development mailer logs tokens |
| Metrics | HTTP request counts and durations by route, and uptime. With Redis, also its status, failures, cache results and requests checked only by the local limit. GraphQL counts as one route, and gRPC is not included |
| Health | `/livez`: the process is running. `/readyz`: the database responds within 2 seconds. The gRPC health service reports on the gRPC server only, **not the database** |
| Audit | Security events for each tenant, available through all three APIs |

### Upgrades

Database migrations are built into the binary and only move forward. They run at startup
unless `CHABI_AUTO_MIGRATE=false`. Going back after a migration means restoring a
backup. Changing the token algorithm needs its
[own upgrade steps](../deployment.md#changing-the-signing-algorithm).

## 8. Design decisions

| # | Decision | Why | What it costs |
|---|---|---|---|
| D1 | API only, with no hosted pages | Apps control their screens, and Chabi has no login page to attack | No third-party sign-in. Every app handles passwords |
| D2 | Signed access tokens, checked locally | Services do not need Chabi for each request | Services may accept a revoked token until it expires |
| D3 | Single-use refresh tokens. Reusing one revokes the session | A stolen token can be detected | If a client loses the response and retries, its session is revoked |
| D4 | PKCE with `S256` for every app | Protects against stolen authorization codes | Clients without PKCE cannot use the flow |
| D5 | The core uses only the standard library | Less third-party code to trust | More code to maintain. Passwords use PBKDF2, which is not memory-hard |
| D6 | One service behind REST, GraphQL and gRPC | Security rules cannot differ between APIs | Each feature needs three API mappings |
| D7 | One `Store` interface, with atomic operations as methods | Callers cannot get the locking wrong | Each new store must implement every method |
| D8 | The database is the source of truth | Chabi's own checks see revocations immediately | Chabi reads the database on each authenticated API request |
| D9 | Access tokens use RS512 by default (RS256 and RS384 also available) | A stronger default hash | Upgrading breaks services that accept only RS256. The RSA key size, not the hash, usually limits the strength |
| D10 | ID tokens use RS256 by default | OpenID Connect requires providers to support it | Access and ID tokens use different defaults |
| D11 | One RSA key for all three algorithms, each with its own key ID | Changing the algorithm does not need a new key file | Sharing a key does not fully follow RFC 8725. See the [security model](../security.md#security-by-design) |
| D12 | Audit writes are best effort | If writing an audit event fails, the operation can still succeed | Audit events can be lost |
| D13 | Rate limits are kept in memory. Redis can share them | Chabi does not need Redis. If it fails, the limit stays on | Without Redis, each instance has its own limit, which resets on restart |
| D14 | Only applications and tenants are cached, and only to identify the calling application | These are read on almost every sign-in, and rarely change. Checks on users and sessions always use the database | Most of Chabi's reads still go to the database |
| D15 | Cached copies are removed before each change, and each has its own expiry time | Finished changes apply straight away. If Redis fails, copies can be used only for a limited time | In rare cases, [an old copy can be used](../deployment.md#if-redis-fails) until it expires. The optional [memory cache](../deployment.md#memory-cache) is the exception: other instances use their copy until it expires |
| D16 | No write-behind caching | A confirmed change is always in the database | Each change waits for the database |
| D17 | On MongoDB, only deletes use transactions | In tests, cancelled sign-ins that used transactions blocked the same user's next sign-ins | Ending all of a user's sessions can [stop partway](lld.md#mongodb). Repeating it finishes |
| D18 | The `mfa_token` is encrypted and not stored, and works once, as each code does. Each token has a number: its issue time, or just above the record's mark if that is higher. The write that uses up the code raises the MFA record's mark to that number, and refuses a token at or below it, so the database decides who was first | Any instance can finish a sign-in, and there is no table of spent tokens to clean up. Wrong codes spend nothing | Finishing a sign-in also spends the user's other pending `mfa_token`s numbered at or below it (earlier ones and, with clock differences, some a moment later), so another device waiting at the code step must enter the password again. During a rolling upgrade, older instances still accept a token more than once |
| D19 | Each MFA guess is saved before it is checked, and locks get longer | Sending many guesses at once gives no extra tries | Someone who knows the password can keep MFA locked |
| D20 | Without the right `CHABI_MFA_KEY`, sign-in fails for users with MFA | It can never be skipped by mistake | Losing the key means resetting MFA for those users. It cannot be changed while anyone uses MFA |
| D21 | When a tenant requires MFA of a user who has none, the first step opens nothing and answers with an `enrollment_token`. The token is encrypted and not stored, under its own label, and the session opens only after the new authenticator's first code is right | No session or token exists before the second factor, and an `mfa_token` and an `enrollment_token` cannot stand in for each other. The token stops working once MFA is on: confirming it is a compare-and-swap on the MFA record | The first set-up is trust on first use: whoever knows the password can set up the authenticator. Sessions without a second step are refused at their next check rather than revoked, so access tokens verified offline last until they expire |

## 9. Known limits

Most are also explained in the [security model](../security.md#known-trade-offs).

| Limit | What you can do now | On the roadmap? |
|---|---|---|
| Without Redis, rate limits are separate on each instance | Use [Redis](../deployment.md#redis) or a limit at the proxy | No |
| Redis Cluster and Sentinel are not supported | Use one server, or a managed service with one address | No |
| Sessions, users and roles are never cached | Use local token checks. Scale the database | No |
| Only PostgreSQL, MySQL, MongoDB and SQLite can store data permanently | Use any of them except SQLite for more than one instance | No |
| MongoDB must be a replica set, and some changes to several records [can stop partway](../deployment.md#what-works-differently) | Repeat the change, or use an SQL database | No |
| Email has no queue or retries | Let users request another email, and watch the logs for failures | No |
| Sessions have no maximum age, because each refresh extends them | Use a short refresh-token lifetime, or revoke sessions | No |
| Audit events are never removed automatically | Copy them out with the [export](../integration.md#pulling-the-audit-trail-into-a-siem) (new, not independently reviewed), then delete old events in the database | No |
| One signing key and issuer for all tenants | Run a separate Chabi for each tenant that needs its own | [Yes](../roadmap.md) |
| Authenticator app codes can be phished, and tenants cannot require security keys | [Require MFA](../authentication.md#tenant-policy) in the tenant's policy, and ask users to add [security keys](../authentication.md#security-keys-webauthn) (new, not independently reviewed) | [Passkey sign-in is built](../authentication.md#passkey-sign-in) (new, not independently reviewed, alongside a password or other method); [more MFA features](../roadmap.md) |
| `CHABI_MFA_KEY` cannot be changed while anyone uses MFA | Keep it safe, and [back it up](../deployment.md#the-mfa-key) | [Yes](../roadmap.md) |
| No published load test results | Test on your own hardware | [Yes](../roadmap.md) |
