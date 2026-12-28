# C4 model

Chabi at four levels of detail, each zooming in on part of the one before, followed by
how it is deployed. See the [notation](README.md#notation).

**New to Chabi?** Start with [Chabi in pictures](visual-guide.md).
It has simpler
pictures of levels 1 to 3.

- [Level 1: system context](#level-1-system-context)
- [Level 2: containers](#level-2-containers)
- [Level 3: components](#level-3-components)
- [Level 4: code](#level-4-code)
- [Deployment](#deployment)

## Level 1: system context

Who uses Chabi, and what it connects to.

```mermaid
flowchart TB
    user["User<br/>[Person]<br/>Signs up and signs in"]:::person
    admin["Administrator<br/>[Person]<br/>Manages tenants, apps,<br/>users and roles"]:::person

    subgraph yours["Your systems"]
        app["Your application<br/>[Software system]<br/>Web, mobile, desktop<br/>or CLI. Owns the<br/>sign-in screens"]:::app
        api["Your API or service<br/>[Software system]<br/>Checks access tokens locally"]:::app
    end

    chabi["Chabi<br/>[Software system]<br/>Accounts, sign-in,<br/>sessions, tokens, roles,<br/>tenants and audit"]:::focus

    smtp["Email relay<br/>[External system]<br/>Optional, for verification<br/>and reset emails"]:::ext
    mon["Monitoring<br/>[External system]<br/>Optional, for metrics<br/>and logs"]:::ext

    user -- "uses" --> app
    app -- "signs in, refreshes,<br/>signs out<br/>[REST, GraphQL or gRPC]" --> chabi
    app -- "calls with an access token" --> api
    api -. "fetches public keys, then caches them<br/>[JWKS over HTTPS]" .-> chabi
    admin -- "manages with the admin key<br/>or an admin's access token" --> chabi
    chabi -. "sends email [SMTP]" .-> smtp
    mon -. "scrapes /metrics, collects logs" .-> chabi

    style yours fill:none,stroke:#A3AAB8,stroke-dasharray:5 5

    classDef person fill:#EDE9FE,stroke:#7C3AED,stroke-width:2px,color:#14171C
    classDef app fill:#CCFBF1,stroke:#0F766E,stroke-width:2px,color:#14171C
    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

- **Users never deal with Chabi directly.** Your application collects the password and
  sends it to Chabi. Chabi has no pages, cookies or browser redirects.
- **Your API does not call Chabi for each request.** It checks tokens with cached public
  keys. A service that needs to know about a revocation immediately can call the
  introspection endpoint instead.
- **There is no admin console.** Administrators use the same APIs, for example with
  `curl` or a script.

## Level 2: containers

What runs, and where data is kept. Chabi is **one process**. REST and GraphQL share a
listener; gRPC has its own.

```mermaid
flowchart TB
    app["Your application<br/>[External system]"]:::app
    api["Your API or service<br/>[External system]<br/>Go services can use guard"]:::app
    admin["Administrator<br/>[Person]"]:::person
    proxy["Reverse proxy<br/>[External system: nginx, Caddy, …]<br/>Terminates TLS"]:::ext

    subgraph sys["Chabi"]
        server["Chabi server<br/>[Container: one static Go binary]<br/>:8080 REST, GraphQL, JWKS, health, metrics<br/>:9090 gRPC (optional)"]:::focus
        db[("Database<br/>[Container: PostgreSQL,<br/>MySQL, MongoDB<br/>or SQLite]<br/>Everything except signing keys")]:::data
        keys[("Signing keys<br/>[Container: directory of PEM files]<br/>RSA private keys,<br/>optionally encrypted")]:::secret
        redis[("Redis<br/>[Container, optional]<br/>Encrypted copies and<br/>shared rate limits")]:::data
    end

    smtp["Email relay<br/>[External system]"]:::ext

    app -- "HTTPS, or gRPC over TLS" --> proxy
    api -. "HTTPS: JWKS, introspection" .-> proxy
    admin -- "HTTPS, or gRPC over TLS" --> proxy
    proxy -- "HTTP to :8080,<br/>plaintext HTTP/2 to :9090" --> server
    server -- "SQL (also through<br/>PgBouncer), or the<br/>MongoDB protocol" --> db
    server -- "reads at startup,<br/>creates the first key" --> keys
    server -. "RESP, over TLS<br/>with rediss://" .-> redis
    server -. "SMTP" .-> smtp

    style sys fill:none,stroke:#007AFF,stroke-width:2px,stroke-dasharray:5 5

    classDef person fill:#EDE9FE,stroke:#7C3AED,stroke-width:2px,color:#14171C
    classDef app fill:#CCFBF1,stroke:#0F766E,stroke-width:2px,color:#14171C
    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

| Container | Technology | Holds | If it is lost |
|---|---|---|---|
| Chabi server | One static Go binary, built without cgo | Short-lived state only ([list](lld.md#9-state-and-concurrency)) | Start another one |
| Database | PostgreSQL, MySQL or MongoDB, or SQLite in the server's process. An in-memory store exists for development | Tenants, users, hashes, sessions, roles, audit events | Restore a backup. This is the source of truth |
| Redis (optional) | One server, or a managed service with one address | Encrypted copies of applications and tenants, and shared rate limits. Never the only copy of important data | Chabi [works without it](../deployment.md#if-redis-fails) |
| Signing keys | RSA private keys, one PEM file each | The power to create tokens | Issued access tokens stop verifying. Sessions survive, so clients can refresh |

SQLite is a library inside the server process. It is shown separately because its file
must be stored and backed up.

## Level 3: components

Inside the Chabi server. Arrows show calls at run time.

```mermaid
flowchart TB
    http["HTTP client"]:::ext
    grpcc["gRPC client"]:::ext

    subgraph proc["Chabi server"]
        subgraph delivery["Delivery"]
            rest["REST API<br/>[internal/httpapi]<br/>Middleware, routes, JSON,<br/>JWKS, discovery, metrics"]:::part
            gql["GraphQL API<br/>[transport/graphql]<br/>Own Go module"]:::part
            grpc["gRPC API<br/>[transport/grpc]<br/>Own Go module and listener"]:::part
        end

        gate["Access gate<br/>[internal/access]<br/>Who is calling?<br/>Which tenant may<br/>they manage?"]:::part
        limit["Rate limiter<br/>[internal/ratelimit]<br/>Per address, in memory"]:::part
        svc["Identity service<br/>[internal/service]<br/>All use cases and policy"]:::focus

        sec["Security<br/>[internal/security]<br/>Passwords, random tokens,<br/>signing keys, MFA codes"]:::part
        jwt["JWT<br/>[jwt, public package]<br/>Sign and verify, JWKS"]:::part
        mail["Mailer<br/>[internal/mailer]<br/>SMTP, or the log"]:::part
        store["Store interface<br/>[internal/store]<br/>112 methods"]:::part
        sql["SQL store<br/>[store/sqlstore]<br/>PostgreSQL, MySQL, SQLite<br/>and migrations"]:::part
        mongo["MongoDB store<br/>[store/mongodb]<br/>Own Go module"]:::part
        mem["Memory store<br/>[store/memory]<br/>Development and tests"]:::part
    end

    db[("Database")]:::data
    files[("Key files")]:::secret
    smtp["Email relay"]:::ext

    http --> rest
    rest -- "POST /graphql" --> gql
    grpcc --> grpc
    rest --> gate
    gql --> gate
    grpc --> gate
    gate -- "credential requests" --> limit
    gate -- "check credentials" --> svc
    rest --> svc
    gql --> svc
    grpc --> svc
    svc --> sec
    svc --> jwt
    svc --> store
    svc --> mail
    sec --> files
    sec --> jwt
    store --> sql
    store --> mongo
    store --> mem
    sql --> db
    mongo --> db
    mail --> smtp

    style proc fill:none,stroke:#007AFF,stroke-width:2px,stroke-dasharray:5 5
    style delivery fill:none,stroke:#A3AAB8,stroke-dasharray:5 5

    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

- **GraphQL requests pass through the REST middleware.** gRPC has its own chain of
  interceptors for the same jobs.
- **All three APIs use the same gate, rate limiter and service.** A check added there
  applies to all of them.
- **Redis is optional and not shown.** `store/cached` sits between the service and the
  store. It and the shared rate limiter use `internal/cache`, which calls `cache/redis`,
  a Go module of its own. See the [shared cache](lld.md#shared-cache).
- **Not shown:** `internal/server` connects the components at startup,
  `internal/config` reads the settings, and `internal/domain` holds the shared types and
  errors.

### Package dependencies

These are the compile-time imports, which point towards `domain` and `jwt`. Neither
imports any other Chabi package. To keep the diagram readable, only the main imports
are shown.

```mermaid
flowchart TB
    cmd["cmd/chabi"]:::ext --> server["internal/server"]:::part
    cmd --> gql["transport/graphql"]:::ext
    cmd --> grpc["transport/grpc"]:::ext
    cmd --> redis["cache/redis"]:::ext
    cmd --> mongodb["store/mongodb"]:::ext
    cmd --> opaque["opaque"]:::ext
    gql --> server
    grpc --> server
    redis --> server
    mongodb --> server
    mongodb --> store
    opaque --> server
    opaque --> pake["internal/pake"]:::part
    service --> pake
    redis --> cache["internal/cache"]:::part
    server --> cached["store/cached"]:::part
    cached --> cache
    cached --> store
    server --> httpapi["internal/httpapi"]:::part
    server --> sqlstore["store/sqlstore"]:::part
    server --> memory["store/memory"]:::part
    httpapi --> access["internal/access"]:::part
    access --> service["internal/service"]:::focus
    server --> ratelimit["internal/ratelimit"]:::part
    service --> store["internal/store"]:::part
    service --> security["internal/security"]:::part
    service --> mailer["internal/mailer"]:::part
    sqlstore --> store
    memory --> store
    store --> domain["internal/domain"]:::part
    security --> jwt["jwt"]:::part
    guard["guard"]:::part --> jwt
    gin["adapters/gin"]:::ext --> guard

    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

Blue boxes are in the core module, which uses only the Go standard
library. Grey boxes are in separate modules that may use third-party packages. The core
never imports them: `cmd/chabi` passes GraphQL, gRPC, MongoDB, Redis and the
experimental OPAQUE module to the server as `server.Extension` values. The service reaches
OPAQUE only through the `internal/pake` interface.

## Level 4: code

The main types around the identity service. Most methods are left out; the
[LLD](lld.md) covers how they behave.

```mermaid
classDiagram
    direction TB
    class Gate {
        +Principal(ctx, token, meta)
        +User(ctx, token, meta)
        +Root(ctx, token, meta)
        +TenantAdmin(ctx, token, tenantID, meta)
        +Client(ctx, id, secret, origin, requireConfidential)
        +Throttle(ip) error
    }
    class Service {
        +Register()
        +Login()
        +LoginMFA()
        +AuthorizeUser()
        +ExchangeCode()
        +Refresh()
        +Logout()
        +Authenticate()
        +Introspect()
        -verifyCredentials()
        -completeMFA()
        -issueTokens()
        -audit()
    }
    class Store {
        <<interface>>
        +ConsumeRefreshToken()
        +ConsumeAuthorizationCode()
        +ConsumeVerificationToken()
        +IncrementFailedLogins()
        +UpdateMFA()
        +RevokeSession()
        +AppendAuditEvent()
    }
    class KeyRing {
        +Signer(alg) Signer
        +PublicKey(kid, alg)
        +JWKS() JWKS
    }
    class PasswordHasher {
        +Hash(password)
        +Verify(password, encoded)
    }
    class Mailer {
        <<interface>>
        +Send(ctx, message) error
    }
    class Limiter {
        +Allow(key)
    }
    class Extension {
        +Name
        +HTTP(deps) handlers
        +Serve(ctx, deps) error
    }
    class Principal {
        +Root
        +UserID
        +TenantID
        +SessionID
        +Roles
        +Permissions
        +CanManage(tenantID) bool
    }

    Gate --> Service
    Gate --> Limiter
    Gate ..> Principal : returns
    Service --> Store
    Service --> KeyRing
    Service --> PasswordHasher
    Service --> Mailer
    Extension ..> Gate : receives in Deps
    Extension ..> Service : receives in Deps
    Store <|.. SQLStore
    Store <|.. MemoryStore
    Mailer <|.. SMTP
    Mailer <|.. Log
    style Gate fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Service fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Store fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style KeyRing fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style PasswordHasher fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Mailer fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Limiter fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Extension fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Principal fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style SQLStore fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style MemoryStore fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style SMTP fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    style Log fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
```

`SQLStore` and `MemoryStore` stand for `sqlstore.Store` and `memory.Store`.

## Deployment

### One server with SQLite

The smallest setup, for development, internal tools and small installations. **Run
exactly one instance.**

```mermaid
flowchart LR
    client["Clients<br/>[External system]"]:::ext
    subgraph host["One host"]
        proxy["Reverse proxy<br/>[TLS]"]:::ext
        server["Chabi<br/>[Process or container]"]:::focus
        vol[("Data volume<br/>chabi.db and keys/")]:::data
    end
    client -- "HTTPS, or gRPC over TLS" --> proxy
    proxy -- "HTTP, or HTTP/2" --> server
    server --> vol

    style host fill:none,stroke:#A3AAB8,stroke-dasharray:5 5

    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

### Several servers with PostgreSQL

Every instance handles every kind of request. They share the database, the signing keys
and their settings. PgBouncer and Redis are optional.

```mermaid
flowchart TB
    client["Clients<br/>[External system]"]:::ext
    lb["Load balancer or proxy<br/>[TLS, optional shared rate limit]"]:::ext

    subgraph net["Private network"]
        a["Chabi instance A<br/>[Process or container]"]:::focus
        b["Chabi instance B<br/>[Process or container]"]:::focus
        pgb["PgBouncer<br/>[Optional, transaction pooling]"]:::ext
        pg[("PostgreSQL")]:::data
        secret[("Shared signing keys<br/>[Read-only secret mount]")]:::secret
        rds[("Redis<br/>[Optional]")]:::data
        prom["Monitoring<br/>[Scrapes each instance]"]:::ext
    end

    client -- "HTTPS, or gRPC over TLS" --> lb
    lb --> a
    lb --> b
    a -- "SQL" --> pgb
    b -- "SQL" --> pgb
    pgb --> pg
    a -.-> rds
    b -.-> rds
    a -- "reads at startup" --> secret
    b -- "reads at startup" --> secret
    prom -. "/metrics" .-> a
    prom -. "/metrics" .-> b

    style net fill:none,stroke:#A3AAB8,stroke-dasharray:5 5

    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

**Create the keys before the first start.** Chabi generates a key when its directory is
empty, so instances with separate empty directories would each create a different key.
A read-only mount must also already hold keys in their final form: with
`CHABI_KEYS_ENCRYPTION_KEY` set, Chabi encrypts unencrypted files in place at startup,
which needs write access.

This diagram shows how Chabi can be run. Chabi does not provide high availability for
PostgreSQL, Redis or the load balancer; that depends on how you run them. See
[deployment](../deployment.md#several-instances) and
[what happens when something fails](system-design.md#7-what-happens-when-something-fails).
