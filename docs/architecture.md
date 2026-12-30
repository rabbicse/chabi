# Architecture

How the code is organised, and why. For diagrams and a fuller explanation, see the
[design documentation](design/README.md):

- [Chabi in pictures](design/visual-guide.md): for anyone new to Chabi
- [System design](design/system-design.md): the whole system end to end, failures and
  scaling
- [C4 model](design/c4-model.md): context, container, component, code and deployment
  diagrams
- [High-level design](design/hld.md): responsibilities, decisions and limits
- [Low-level design](design/lld.md): algorithms, lifecycles, the full schema and
  concurrency

## Design goals

1. **The core depends on nothing but the Go standard library.** Every third-party
   package is confined to a separate Go module that the core never imports.
2. **Identity logic does not know about HTTP or databases.** It can be tested in memory and
   is served by three transports — REST, GraphQL and gRPC — that share it.
3. **API only.** Chabi serves no pages, sets no cookies and never redirects a
   browser. Every user interface belongs to the application; Chabi is the API behind it.
4. **Tenant isolation is enforced at the lowest layer**, not by callers remembering to
   filter.
5. **Pragmatic over layered.** One package per concern, interfaces only where there are
   really two implementations.

## Repository layout

The server's Go code is under `src/`; the core module is `github.com/rabbicse/chabi/src`. The Go SDK
is a module of its own outside it, in `sdk/go`.

```
chabi/
├── src/
│   ├── go.mod                    core module — zero dependencies
│   ├── jwt/                      public: RS256/384/512 JWT + JWKS (sign, verify)
│   ├── guard/                    public: verify Chabi tokens in a Go service (net/http middleware)
│   ├── api/openapi.yaml          REST API description (embedded into the binary)
│   ├── internal/
│   │   ├── domain/               entities and the error vocabulary
│   │   ├── security/             password hashing, random tokens, signing key ring
│   │   ├── pake/                 interface to the OPAQUE server in src/opaque (the core cannot import it)
│   │   ├── fido/                 interface to the WebAuthn verifier in src/webauthn (the core cannot import it)
│   │   ├── social/               clients for sign-in with Google, GitHub and OpenID Connect providers that a tenant names (new, not independently reviewed): standard library, src/jwt and netguard only; socialtest/ holds fake providers for tests
│   │   ├── netguard/             which addresses the server may connect to when a tenant chose the destination (also for webhooks)
│   │   ├── webhook/              sender of webhook deliveries (new, not independently reviewed): the signature and the outbound rules, standard library and netguard only; webhooktest/ holds a receiver for tests
│   │   ├── service/              use cases: auth, tokens, sessions, RBAC with groups, user fields, invitations, tenants, applications
│   │   ├── store/                persistence port (one interface)
│   │   │   ├── cached/           optional Redis or in-memory cache for any adapter (applications and tenants only)
│   │   │   ├── memory/           in-memory adapter
│   │   │   ├── sqlstore/         PostgreSQL (direct or via PgBouncer), MySQL and SQLite adapter + migrations
│   │   │   └── storetest/        conformance suite every implementation must pass
│   │   ├── access/               who is calling: shared by every transport
│   │   ├── httpapi/              REST delivery: routing, middleware, envelope, metrics
│   │   ├── config/               environment configuration
│   │   ├── mailer/               SMTP and development mailers
│   │   ├── cache/                what Chabi needs from a shared server: encryption, time limits, outages
│   │   │   └── cachetest/        conformance suite for cache backends, and an in-memory one for tests
│   │   ├── ratelimit/            token-bucket limiter, per instance or shared
│   │   └── server/               wiring, CLI, graceful shutdown
│   ├── transport/
│   │   ├── graphql/              GraphQL delivery — own module; schema.graphql is the contract
│   │   └── grpc/                 gRPC delivery — own module; proto/ is the contract, chabipb/ the generated code
│   ├── cache/redis/              Redis cache and shared rate limits — own module
│   ├── store/mongodb/            MongoDB adapter — own module
│   ├── opaque/                   OPAQUE sign-in server (experimental) — own module, behind internal/pake
│   ├── webauthn/                 WebAuthn verifier for security keys and passkeys (new, not independently reviewed) — own module, behind internal/fido; softkey/ is a test authenticator, not for production
│   ├── cmd/chabi/                server binary — own module, links the SQL drivers, MongoDB, Redis, OPAQUE, WebAuthn and both transports
│   ├── adapters/gin/             Gin middleware — own module
│   └── Makefile, Dockerfile      developer tasks; container image (build context: src/)
│
├── sdk/go/                   Go SDK (new, not independently reviewed, not published yet) — own module
│   ├── chabi/                the package: Verifier, clients, Session, RefreshGate
│   ├── internal/             fakechabi/ for the unit tests; contract/ for examples/verify.py
│   └── live/                 tests against a real Chabi (build tag live)
├── sdk/typescript/sdk/       TypeScript SDK (new, not independently reviewed, not published): verify, server and client halves
├── examples/                 full-stack Next.js + Go app; integrations in Go, JavaScript, TypeScript, Python, Java, .NET, PHP, Ruby; Android, iOS and Flutter apps
├── deploy/                   Compose, nginx and Caddy examples
└── docs/
```

### Why several modules

`database/sql` is in the standard library, but drivers are not, and a server that
cannot talk to a database is not useful. The same goes for GraphQL and gRPC: neither is
in the standard library. Rather than give up the zero-dependency core, everything that
needs third-party code lives in a module of its own:

| Module | Imports | Why separate |
|---|---|---|
| `github.com/rabbicse/chabi/src` | standard library only | The library others import and audit. `make check-deps` fails the build if it ever gains a dependency. |
| `…/chabi/src/transport/graphql` | a GraphQL execution library | The GraphQL API. A binary that does not want it does not link it. |
| `…/chabi/src/transport/grpc` | `google.golang.org/grpc`, `protobuf` | The gRPC API. Its `chabipb` package is also what Go clients import. |
| `…/chabi/src/cache/redis` | `go-redis` | Cached lookups and shared rate limits. A binary that does not want them does not link it. |
| `…/chabi/src/store/mongodb` | the official MongoDB driver | The MongoDB store. MongoDB does not work through `database/sql`, so it has a store of its own. A binary that does not want it does not link it. |
| `…/chabi/src/opaque` | `github.com/bytemare/opaque` and its `ecc` and `ksf` packages | The server side of OPAQUE sign-in (experimental, off unless `CHABI_OPAQUE_KEY` is set). The core reaches it only through the `internal/pake` interface. |
| `…/chabi/src/webauthn` | `github.com/go-webauthn/webauthn` (pinned at v0.18.2) | Checks the responses of security keys and passkeys (new, not independently reviewed; always wired by the `chabi` command). The core reaches it only through the `internal/fido` interface. |
| `…/chabi/src/cmd/chabi` | `pgx` (PostgreSQL), `go-sql-driver/mysql` (MySQL), `modernc.org/sqlite` (pure-Go SQLite), the two transports, MongoDB, Redis, OPAQUE, WebAuthn | `sqlstore` speaks `database/sql`; this module registers its drivers and hands the transports, MongoDB, Redis, OPAQUE and WebAuthn to the server. |
| `…/chabi/src/adapters/gin` | Gin | Only for applications that already use Gin. |
| `…/chabi/sdk/go` | standard library and `src/jwt` | The Go SDK (new, not independently reviewed, not published yet), for applications that call Chabi. The server does not use it. |

The nested modules use `replace` directives to build against the repository they sit
in, so the server is built from a checkout (or installed from a release binary or
container image) rather than with `go install …@version`.

The drivers were chosen for being the maintained, widely used options that need no
cgo, which is what lets the binary stay static. Their standard-library alternative
would be to implement each database's wire protocol and a storage engine by hand, which
is far more risk than pinned, widely reviewed drivers.

## Request path

```mermaid
flowchart TD
    R["HTTP request"]:::ext --> M["httpapi.ServeHTTP<br/>request ID · security headers · panic recovery<br/>CORS · rate limit · access log · metrics"]:::part
    M --> H["Handler<br/>decode JSON strictly · identify caller"]:::part
    H -->|application credentials| S
    H -->|bearer token → Principal| S["service<br/>validation · policy · audit"]:::focus
    S --> ST["store.Store"]:::part
    S --> K["security.KeyRing<br/>sign / verify"]:::secret
    S --> ML["mailer"]:::part
    ST --> DB[("SQLite / PostgreSQL / MySQL / MongoDB / memory")]:::data
    S -->|domain.Error| H
    H --> E["envelope: data or error, plus meta.request_id"]:::part

    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

- `httpapi` contains no business rules. It turns HTTP into calls on `service` and
  `domain.Error` into status codes. The GraphQL and gRPC transports do the same job for
  their protocols.
- `service` returns `*domain.Error` values with a stable `Code`. Anything else is
  logged and reported to the client as an opaque `internal_error`.
- The middleware chain is a single function (`ServeHTTP`) rather than a stack of
  wrappers, so the order — which is security-relevant — is visible in one place.

## Three transports, one core

```mermaid
flowchart LR
    REST["REST<br/>internal/httpapi<br/>/api/v1/*"]:::part --> G
    GQL["GraphQL<br/>transport/graphql<br/>POST /graphql"]:::part --> G
    GRPC["gRPC<br/>transport/grpc<br/>own listener"]:::part --> G
    G["access.Gate<br/>bearer token or admin key → Principal<br/>application credentials · tenant boundary · credential rate limit"]:::part --> S["service"]:::focus

    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
```

- Every operation of the versioned REST API exists in all three transports. They
  differ only in wire format: JSON envelope, GraphQL `data`/`errors`, protobuf
  messages with status codes.
- **Who is calling is decided in one place.** `internal/access` holds the checks that
  matter for security — which credential identifies whom, who may manage which tenant,
  and the per-address limit on operations that take credentials. No transport
  re-implements them, so they cannot drift apart.
- **Error codes are the same everywhere.** A `domain.Error` code such as
  `invalid_credentials` is `error.code` in REST, `extensions.code` in GraphQL and the
  `ErrorInfo` reason in gRPC.
- **The core does not import the other two.** `internal/server` accepts transports as
  `server.Extension` values; `cmd/chabi` passes them in. GraphQL is mounted on the HTTP
  listener behind the REST middleware; gRPC runs a listener of its own and is off until
  `CHABI_GRPC_ADDR` names an address.

## Data model

```mermaid
erDiagram
    TENANT ||--o{ APPLICATION : owns
    TENANT ||--o{ USER : owns
    TENANT ||--o{ ROLE : owns
    TENANT ||--o{ PERMISSION : owns
    TENANT ||--o{ GROUP : owns
    TENANT ||--o{ AUDIT_EVENT : records
    ROLE }o--o{ PERMISSION : "role_permissions"
    USER }o--o{ ROLE : "user_roles"
    GROUP }o--o{ ROLE : "user_group_roles"
    USER }o--o{ GROUP : "user_group_members"
    TENANT ||--o{ USER_FIELD : declares
    TENANT ||--o{ INVITATION : sends
    USER ||--o{ SESSION : has
    APPLICATION ||--o{ SESSION : "signed in through"
    SESSION ||--o{ REFRESH_TOKEN : rotates
    USER ||--o{ VERIFICATION_TOKEN : "email verify / password reset"
    SESSION ||--o{ AUTHORIZATION_CODE : "PKCE-bound, single use"
    TENANT ||--o{ IDENTITY_PROVIDER : "configures Google, GitHub or its own"
    USER ||--o{ EXTERNAL_IDENTITY : "linked provider accounts"

    TENANT { text id PK  text slug UK  text status }
    APPLICATION { text id PK  text client_id UK  text client_secret_hash  text type  text allowed_origins }
    USER { text id PK  text email "unique per tenant"  text password_hash  int failed_logins  bigint locked_until }
    SESSION { text id PK  bigint expires_at  bigint revoked_at }
    REFRESH_TOKEN { text token_hash UK  bigint used_at }
    IDENTITY_PROVIDER { text tenant_id PK  text provider PK  text client_secret "sealed"  bool allow_sign_up }
    EXTERNAL_IDENTITY { text id PK  text provider UK  text subject UK  text email }
```

Decisions worth knowing:

- **Users belong to a tenant, not to an application.** Every application in a tenant
  signs in the same users; a session records which application opened it. Coupling
  users to one application would make "one identity, every application" impossible.
- **A session is one sign-in on one device.** Refresh tokens rotate inside it. Revoking
  the session is what logout, password reset and reuse detection all do.
- **Access tokens are not stored.** They are self-contained and short-lived; what is
  stored is the session they point to (`sid`).
- **Permissions are a catalogue, roles reference them.** A role cannot be given a
  permission that does not exist in its tenant.
- **A user's roles are read in one place.** The store call `ListEffectiveUserRoles` gives the
  roles assigned to the user and those of their [groups](authorization.md#groups) (new, not
  independently reviewed). Tokens, introspection, Chabi's own API, the MFA rule for
  administrators and the effective-permissions view all use it, so they cannot disagree. Groups
  are flat: a group holds users and roles, never groups.
- **A user leaves the service only as a view for one reader.** The values of
  [user fields](user-fields.md) (new, not independently reviewed) are in `users.fields`, by the ID of
  the declaration. One file, `internal/service/views.go`, turns them into names and decides which ones
  the user or an administrator sees. Declarations are always read from the main database, so hiding
  or deleting a field does not wait for a cache.
- **An invitation creates its user in one step.** [Invitations](authentication.md#invitations) (new, not
  independently reviewed) hold the roles, groups and values that the person will get. One store call,
  `AcceptInvitation`, creates the user with all of them and closes the invitation: in one transaction on
  SQL, and with a short claim on MongoDB. See the [low-level design](design/lld.md#511-invitations).
- **A provider account is found by the provider's own identifier, never by email.**
  `external_identities` is unique on tenant, provider and `subject`, so signing in at a
  provider finds the one user the account is linked to. Sign-ins in progress are a third
  table, `external_logins`. See the [low-level design](design/lld.md#59-sign-in-with-google-or-github).
- **Timestamps are Unix milliseconds and lists are JSON text**, so one schema runs
  unchanged on SQLite and PostgreSQL.

## Multi-tenancy

A tenant is a hard boundary. Isolation is enforced in three places, and each is tested
on its own:

1. **Storage.** Every read and write of tenant-owned data takes the tenant ID, and the
   SQL carries `WHERE tenant_id = ?`, and the MongoDB filters match `tenant_id` too. An ID from another tenant is simply not found.
   Cross-tenant references are refused — for example a role cannot be assigned to a
   user of another tenant, because the assignment checks that both rows belong to the
   tenant in one query.
2. **Tokens.** Access tokens carry `tid`. Introspection answers `active: false` to an
   application of a different tenant. A refresh token only works for the application
   that issued it.
3. **Management API.** The tenant is in the path (`/api/v1/tenants/{tenant_id}/…`) and
   one function, `tenantAdmin`, decides access to it: the caller holds the root key, or
   is a user of *that* tenant with the `chabi:admin` permission.

The same email address in two tenants is two unrelated accounts with separate
passwords.

What tenancy does **not** give you today: per-tenant signing keys or issuers, per-tenant
password policy, or per-tenant rate limits. All tenants share one key ring and one
issuer.

## Storage abstraction

There is a single `store.Store` interface, with these properties:

- **Atomic operations are methods, not transactions handed to callers.**
  `ConsumeRefreshToken` uses one conditional update, and `IncrementFailedLogins` one
  atomic update that also returns the new count. Callers cannot get the locking wrong because they never see it.
- **No driver types leak.** `sqlstore` maps driver errors to `domain.ErrNotFound` /
  `ErrConflict` by SQLSTATE, error number or message, without importing a driver. The
  MongoDB store returns the same errors.
- **One conformance suite** (`storetest`) runs against the memory store, SQLite, MySQL,
  MongoDB, PostgreSQL, and PostgreSQL through PgBouncer in transaction-pooling mode. It also runs
  with the Redis cache in both modes, and with the memory cache. A new backend must pass it.

**Cached reads are kept apart.** `cached.Store` (Redis) and `cached.Memory` (the
instance's own memory) can add a cache to any store, one at a time, but their own methods
always read the database. Only `Lookup` uses the cache, and the service uses that only to
identify the calling application and its tenant. This stops management code from changing
an old copy and saving it. See the low-level design of the
[shared cache](design/lld.md#shared-cache) and the
[memory cache](design/lld.md#memory-cache).

## Extension points

The pieces that planned features plug into already exist:

| Planned | Hooks into |
|---|---|
| Single sign-on across applications (built, **not ready to use**, not independently reviewed) | `service/sso*.go` and the `sso_sessions` table. Still to come: an independent review, mobile examples and checks on real devices ([roadmap](roadmap.md)) |
| A tenant setting that requires an external identity provider ([Google, GitHub and generic OpenID Connect providers](authentication.md#sign-in-with-google-or-github) are built: new, not independently reviewed) | The tenant policy, whose MFA rule is already enforced on every first step |
| Passkeys in Android, iOS and Flutter apps, and passkey-only accounts (passkey sign-in for browsers and security keys as a second factor are built) | The `passkeys` table, `service/passkey.go` and `fido.Verifier.VerifyPasskey`. Native apps need their own origins and are untested; an account with no password would need a rule for what a passkey replaces, which the code does not have (a passkey never counts as a sign-in method) |
| More ways to send audit events out (webhooks are built, new, not independently reviewed) | `service.audit`, the single place every security event passes through. With webhooks on, it also writes the event to an outbox, which the worker loops of each instance empty: `service/webhooks.go`, and the sender in `internal/webhook`, which `server.Extension.Webhooks` can replace in a test. See the [low-level design](design/lld.md#510-webhooks) |
