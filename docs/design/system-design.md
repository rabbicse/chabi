# System design

How a complete system built on Chabi works, from a user signing in to a service
allowing a request. It also covers what happens when something fails, and how to scale.

**New to Chabi?** Start with [Chabi in pictures](visual-guide.md).

1. [The whole system](#1-the-whole-system)
2. [Setting up](#2-setting-up)
3. [Signing in](#3-signing-in)
4. [Calling an API](#4-calling-an-api)
5. [Keeping users signed in, and signing out](#5-keeping-users-signed-in-and-signing-out)
6. [Trust boundaries](#6-trust-boundaries)
7. [What happens when something fails](#7-what-happens-when-something-fails)
8. [Scaling](#8-scaling)
9. [Before you go live](#9-before-you-go-live)

## 1. The whole system

This example has a web app with its own backend, a mobile app and an API. Each shows a
recommended way to use Chabi.

```mermaid
flowchart TB
    browser["Browser<br/>[Client]<br/>Holds a session cookie,<br/>no tokens in JavaScript"]:::person
    mobile["Mobile app<br/>[Public application]<br/>Uses PKCE, keeps tokens<br/>in secure storage"]:::person

    bff["Your web backend (BFF)<br/>[Confidential application]<br/>Holds the client<br/>secret and tokens"]:::app
    api["Your API<br/>Checks the token and<br/>permissions each time"]:::app
    appdb[("Your data")]:::data

    subgraph chabisys["Chabi"]
        chabi["Chabi server<br/>[One or more instances]"]:::focus
        db[("Database<br/>[Source of truth]")]:::data
        keys[("Signing keys")]:::secret
    end

    browser -- "Step 1: HTTPS, with a cookie" --> bff
    bff -- "Step 2: sign in, refresh, sign out" --> chabi
    mobile -- "Step 2: sign in with PKCE, refresh, sign out" --> chabi
    bff -- "Step 3: access token" --> api
    mobile -- "Step 3: access token" --> api
    api -. "Step 4: public keys, cached" .-> chabi
    api --> appdb
    chabi --> db
    chabi --> keys

    style chabisys fill:none,stroke:#007AFF,stroke-width:2px,stroke-dasharray:5 5

    classDef person fill:#EDE9FE,stroke:#7C3AED,stroke-width:2px,color:#14171C
    classDef app fill:#CCFBF1,stroke:#0F766E,stroke-width:2px,color:#14171C
    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
```

To keep the picture simple, TLS proxies are left out. The
[full-stack example](../../examples/fullstack) and the
[mobile examples](../../examples/README.md#mobile-apps) implement the web and mobile
parts. **A browser app with no backend** would use the same PKCE flow as the mobile app,
but has nowhere as safe to keep its tokens. See
[building a secure browser app](../security.md#building-a-secure-browser-app).

There are two kinds of traffic:

| | Traffic to Chabi | Traffic to your API |
|---|---|---|
| **What** | Sign in, refresh, sign out, manage | Every request your API handles |
| **How often** | When users sign in, and as tokens expire | All the time |
| **Needs Chabi?** | Yes, usually with its database | Not while its cached keys are usable |
| **Sees a revoked session** | Immediately | When the access token expires, or immediately with introspection |

## 2. Setting up

An administrator does this once for each tenant, using any of the three APIs.

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    autonumber
    participant Op as Root administrator
    participant C as Chabi
    participant App as Your application

    Op->>C: Create a tenant (with CHABI_ADMIN_KEY)
    C-->>Op: tenant_id. The tenant has a chabi-admin role
    Op->>C: Create an application
    C-->>Op: client_id, plus client_secret if confidential (shown once)
    Op->>App: Save the client ID, and any secret, in its settings
    Op->>C: Create permissions and roles
    Op->>C: Give a user the chabi-admin role
    Note over Op,C: That user can now manage this tenant without the root key
```

The [API walkthrough](../walkthrough.md) has every command.

## 3. Signing in

### Web app with a backend

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    autonumber
    participant U as User
    participant B as Browser
    participant W as Web backend (BFF)
    participant C as Chabi
    participant D as Database

    U->>B: Enter email and password
    B->>W: POST to your sign-in route (HTTPS)
    W->>C: POST /api/v1/auth/login<br/>with client ID and secret
    C->>C: Check the rate limit<br/>and application
    C->>D: Read the user
    C->>C: Check the lock, password<br/>and account status
    C->>D: Save the session and<br/>refresh token hash
    C-->>W: Access token and refresh token
    W-->>B: Encrypted, HttpOnly, SameSite cookie
    Note over B,W: JavaScript in the browser never sees the tokens
```

For a user with [MFA](../authentication.md#multi-factor-authentication), the first call
returns `mfa_required` and an `mfa_token` instead. The backend keeps the `mfa_token`, asks
for a code, and finishes with `POST /api/v1/auth/login/mfa`. Any instance can handle that
call. Chabi opens a session only after the second step succeeds.

### Mobile app

The app makes two API calls without opening a browser. It creates a new PKCE verifier
for each sign-in and sends only its hash first. A stolen code cannot be used without the
verifier.

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    autonumber
    participant U as User
    participant A as Mobile app
    participant C as Chabi
    participant D as Database

    U->>A: Enter email and password
    A->>A: Create code_verifier,<br/>code_challenge and state
    A->>C: POST /api/v1/oauth/authorize<br/>JSON: code_challenge, password
    C->>C: Check the app, redirect URI,<br/>PKCE request and password
    C->>D: Save the session and<br/>code hash (valid for 60 s)
    C-->>A: code, state and iss
    A->>A: Check state and iss
    A->>C: POST /api/v1/oauth/token<br/>form: code, code_verifier
    C->>D: Mark the code as used
    C->>C: Check the redirect URI<br/>and hash of code_verifier
    C->>D: Save a hash of the refresh token
    C-->>A: Access and refresh tokens<br/>(and an ID token with openid)
    A->>A: Save the refresh token in secure storage
```

### With a second step (MFA)

If the user has turned on MFA, both ways of signing in need a second request:

[![In step 1, the user's password is checked and Chabi replies mfa_required with an mfa_token. In step 2, the app sends that token with the user's code, and Chabi signs the user in.](diagrams/sign-in-with-mfa.drawio.svg)](diagrams/sign-in-with-mfa.drawio.svg)

The picture shows direct sign-in. With PKCE, the app sends the second step to
`/api/v1/oauth/authorize` and gets an authorization code instead of tokens. Chabi opens the
session when it issues the code. See
[authentication](../authentication.md#multi-factor-authentication) and
[how codes are checked](lld.md#53-the-second-step-mfa).

## 4. Calling an API

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    autonumber
    participant X as Client or web backend
    participant S as Your API
    participant C as Chabi

    X->>S: Request with Authorization: Bearer (access token)
    opt The cached keys are missing or too old
        S->>C: GET /.well-known/jwks.json
        C-->>S: Public keys
    end
    S->>S: Check the algorithm, key ID and signature
    S->>S: Check exp, nbf, iss, aud and token_use
    alt The token is not valid
        S-->>X: 401
    else The user lacks permission
        S-->>X: 403
    else Allowed
        S->>S: Do the work
        S-->>X: 200
    end
```

Your API must check **all** of these. The examples show how, and Go services can use
[`guard`](../../src/guard):

| Check | Stops |
|---|---|
| The algorithm is one you expect | Forged tokens that use another algorithm |
| The signature, using the key for that key ID | Forged and changed tokens |
| `exp`, and `nbf` if present | Tokens that have expired, or are not valid yet |
| `iss` is your Chabi | Tokens from another issuer |
| `aud` is your client ID | Tokens meant for another application |
| `token_use` is `access` | ID tokens used as access tokens |
| The permission this action needs | Users doing things they are not allowed to do |

`guard` rejects ID tokens by checking for `token_use: id`.

**Keep clocks in sync.** Access tokens are valid from the second they are issued, and
`guard` allows no clock difference by default. A service whose clock is behind can
reject a new token. Sync the clocks, and allow a small difference with `Leeway`.

## 5. Keeping users signed in, and signing out

Access tokens last 15 minutes by default. Before one expires, the client exchanges its
refresh token for a new pair.

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    autonumber
    participant X as Client
    participant C as Chabi
    participant D as Database
    participant T as Attacker

    X->>C: Refresh with token R1
    C->>D: Mark R1 as used, if it is unused
    D-->>C: 1 row changed
    C->>D: Extend the session, save a hash of R2
    C-->>X: New access token and R2

    Note over X,T: Later, an attacker uses a stolen copy of R1
    T->>C: Refresh with R1, as the same application
    C->>D: Mark R1 as used, if it is unused
    D-->>C: 0 rows changed
    C->>D: Revoke the session, record token.reuse_detected
    C-->>T: 401 refresh_token_reused
    Note over X,C: R2 stops working too,<br/>so the user must sign in again
```

Chabi cannot tell which copy is stolen, so it ends the session either way. **Clients must
send one refresh at a time, and should not retry it automatically if the response is
lost.** Chabi may already have used the first token, so a retry would look like theft.

### How quickly changes take effect

| Change | Chabi's own APIs and introspection | Services checking tokens locally |
|---|---|---|
| Turn on MFA (ends the user's other sessions) | Immediately | When the access token expires |
| Sign out or revoke a session | Immediately | When the access token expires |
| Reset a password (ends every session) or change it (ends the others) | Immediately | When the access token expires |
| Disable a user | Immediately | When the access token expires |
| Suspend a tenant | Immediately. Its applications cannot authenticate, so introspection answers `401 invalid_client` (with the [memory cache](../deployment.md#memory-cache), another instance may answer `{"active": false}` instead until its copy expires) | When the access token expires |
| Change a user's roles | Immediately | When the client gets a new access token. Services accept the old one until it expires |
| Replace a leaked signing key | After **every** Chabi instance restarts without it | After that, when the service fetches the keys again |

**An application's own sign-in** also uses its settings and its tenant's status. Changes
to these apply straight away, unless the cache is on and Redis fails during the change.
In rare cases, [an old copy can then be used](../deployment.md#if-redis-fails) for up to
`CHABI_CACHE_TTL` (30 seconds by default). With the
[memory cache](../deployment.md#memory-cache), a change reaches the other instances only
when their copy expires, after up to `CHABI_MEMORY_CACHE_TTL`.

This timing is for user tokens. A client credentials token has no session. Introspection
reports it as active while its application and its tenant are active, and Chabi's user
and management APIs never accept it.

By default, locally checked user tokens keep working for **up to 15 minutes** after one
of these changes. Each application can have a different access-token lifetime. Use
introspection when you need a quicker answer.

## 6. Trust boundaries

```mermaid
flowchart TB
    subgraph untrusted["Not trusted"]
        dev["Browser or<br/>mobile app"]:::person
    end
    subgraph edge["Edge"]
        proxy["TLS proxy<br/>[Sets the client's<br/>IP address]"]:::ext
    end
    subgraph private["Trusted"]
        bff["Web backend<br/>[Client secret]"]:::app
        chabi["Chabi<br/>[Admin key and<br/>private signing keys]"]:::focus
        db[("Database<br/>[Personal data<br/>and hashes]")]:::data
    end
    subgraph services["Partly trusted"]
        api["API<br/>[Public keys only]"]:::app
    end

    dev -- "A" --> proxy
    proxy -- "B" --> bff
    proxy -- "B" --> chabi
    bff -- "C" --> chabi
    chabi -- "D" --> db
    bff -- "E" --> api
    proxy -- "E" --> api
    api -. "F" .-> chabi

    style untrusted fill:none,stroke:#A3AAB8,stroke-dasharray:5 5
    style edge fill:none,stroke:#A3AAB8,stroke-dasharray:5 5
    style private fill:none,stroke:#007AFF,stroke-width:2px,stroke-dasharray:5 5
    style services fill:none,stroke:#A3AAB8,stroke-dasharray:5 5

    classDef person fill:#EDE9FE,stroke:#7C3AED,stroke-width:2px,color:#14171C
    classDef app fill:#CCFBF1,stroke:#0F766E,stroke-width:2px,color:#14171C
    classDef focus fill:#0A5FD9,stroke:#083E8C,stroke-width:3px,color:#FFFFFF
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
```

| Boundary | Main risks | Protection |
|---|---|---|
| **A**: device to proxy | Eavesdropping, password guessing, stolen codes or tokens | **You:** TLS, and keeping web tokens in the backend. **Chabi:** rate limits, account locks, PKCE and refresh token rotation |
| **B**: proxy to your systems | Fake client IP addresses, reaching Chabi directly | **You:** make the proxy overwrite `X-Forwarded-For`, keep Chabi's ports private, and block public access to `/metrics` |
| **C**: backend to Chabi | A leaked client secret | **You:** keep the secret safe, use TLS or a private connection, and rotate the secret if it leaks. **Chabi:** stores only its hash |
| **D**: Chabi to the database | Leaked data, SQL or MongoDB injection | **Chabi:** user input is never run as part of a query, plus tenant checks and hashes. **You:** TLS, a limited database user, and encrypted backups |
| **E**: clients to your API | Tokens for another app, or not enough permission | **You:** use TLS, and make all the [token checks](#4-calling-an-api) |
| **F**: your API to Chabi | **Fake public keys**, which would let an attacker forge tokens | **You:** fetch the keys over HTTPS, or a private connection you trust |

If one of your services is compromised, the attacker cannot create new tokens, because
the service has only public keys. They can still misuse any tokens the service receives
until those expire.

**The signing keys and admin key are the most sensitive secrets.** Anyone with a private
signing key can create tokens for any user. Anyone with the admin key can manage every
tenant. The [security model](../security.md) covers the threats in detail.

## 7. What happens when something fails

| Failure | What happens | What to do |
|---|---|---|
| **One instance stops** | Other instances can serve its clients. Its rate limits, unfinished emails and unfinished legacy sign-ins are lost | Use at least two instances, and send traffic only to those where `/readyz` succeeds |
| **The database is down** | Sign-in, refresh and management fail. `/readyz` returns `503`; `/livez` and the keys endpoint still work. **gRPC still reports itself healthy** | Use `/readyz` for readiness checks, even for gRPC. Make the database highly available |
| **Redis is down, slow or full** | If you use it, Chabi works without it: lookups read the database, and each instance uses its own rate limit. `/readyz` still succeeds. [See the details](../deployment.md#if-redis-fails) | Alert on `chabi_redis_available` at 0. Make sure the database can handle the extra reads |
| **Chabi is down and refuses connections** | Nobody can sign in or refresh. Services with usable cached keys keep accepting tokens until they expire. `guard` keeps using the keys it has, but a service that has never fetched them rejects every token | Run several instances |
| **Chabi hangs** | Sign-in and refresh wait until the client times out. Services that use `guard` keep accepting tokens with cached keys, with short waits. [See below](#if-chabi-hangs) | Set timeouts in your clients. Check how other JWT libraries behave |
| **A refresh fails after its token was marked as used** | The client may not get a new token. Retrying the old one revokes the session, so the user must sign in again | Keep the database reliable. Do not retry refreshes automatically |
| **Email is down** | Sign-in still works if the address is already verified, or verification is not required. The failure is logged, but the email is not retried | Monitor for errors. Users can ask for another email |
| **`CHABI_MFA_KEY` is missing or wrong** | Users who have MFA cannot sign in. Chabi never falls back to only the password. Other users and open sessions are not affected | Put the right key back. If it is lost, [reset those users' MFA](../deployment.md#the-mfa-key) |
| **A server's clock is wrong** | Right authenticator app codes may be refused. Recovery codes still work, unless the clock is also wrong enough to break `mfa_token`s or locks | Keep every server's clock accurate |
| **An audit event cannot be saved** | The operation can still succeed. Chabi gives each audit write at most 20 seconds, so a database that does not answer can delay the request that long for each event. Only the type, the tenant and the error are logged, so the event itself is lost | Alert on `audit event not recorded` in the logs |
| **The key files are lost** | Running instances keep their keys in memory. With an empty, writable directory, the next start creates a new key. With no other copy, tokens signed by the old keys stop working once services refresh their keys. Sessions survive, so clients can refresh | Back up the keys, and keep the encryption secret somewhere else. **Alert if a new key is unexpectedly created** |
| **Instances have different keys** | A token from one instance may be rejected by another. Services may reject it too, depending on which instance gave them the keys | Give every instance the same keys before its first start |
| **A migration fails** | It is rolled back, and Chabi does not start | Read the log, and back up before every upgrade |
| **Too many sign-ins** | Password hashing uses up the CPU. Limits apply to each address, so requests from many addresses can still get through. Without Redis, each instance also has its own limit | Add instances, share the limits with Redis, and add protection at the proxy |

When stopping normally, Chabi stops accepting new requests and gives current ones up to
`CHABI_SHUTDOWN_TIMEOUT` (20 seconds by default) to finish. It does not wait for
emails being sent in the background.

### If Chabi hangs

A keys endpoint that accepts connections but never answers is harder to handle than one
that refuses them. In Go services that use `guard`:

| Token's key | What happens |
|---|---|
| Cached and fresh | The check does not wait |
| Cached, but older than `CacheTTL` | Checks wait up to 1 second from the start of each refresh, then use the old key. Refreshes are at least 30 seconds apart |
| Not cached | The check waits for the refresh, up to the `HTTPClient` timeout (5 seconds by default). If the key is still missing, the token is rejected |

All waiting checks share one refresh. See [how guard caches keys](lld.md#8-checking-tokens-with-guard).
In other languages, check how your JWT library behaves when a key fetch hangs.

## 8. Scaling

[![Clients connect through a load balancer to two Chabi instances. Both use PostgreSQL through an optional PgBouncer, the same signing keys, and Redis if it is enabled.](diagrams/production-deployment.drawio.svg)](diagrams/production-deployment.drawio.svg)

| Work | Limited by | To handle more |
|---|---|---|
| Checking tokens in your services | Each service's CPU | Add service instances. This does not add sign-in work for Chabi |
| Signing in and registering | **Chabi's CPU**: at least one password hash for each attempt that reaches the check | Add CPU cores or Chabi instances |
| Refreshing tokens | The database, plus one RSA signature | Make the database faster, then add Chabi CPU |
| Chabi's own authenticated APIs | Several database reads for each user request | Make the database faster |
| Identifying the calling application | Two database reads, unless they are cached | Add [Redis](../deployment.md#redis), or turn on the [memory cache](../deployment.md#memory-cache) |
| Writing audit events | Database writes and storage | Archive old events |

**Estimate sign-in capacity** by measuring how long one password hash takes on your
servers:

```
sign-ins per second, at most ≈ CPU cores available ÷ seconds per hash
```

For example, if a hash takes 0.2 seconds, 8 available cores could handle **at most**
about 40 sign-ins per second. This is an example, **not a benchmark**. Password resets,
refreshes and other work use the same CPU, and the database may be the limit instead.
Registering an address hashes its password once; changing a password needs two hashes.
No load test results have been published, so test your own setup.

**Adding instances** needs PostgreSQL, MySQL or MongoDB, and every instance must have the same:

- database and signing keys
- `CHABI_ISSUER`, `CHABI_ADMIN_KEY` and, if set, `CHABI_KEYS_ENCRYPTION_KEY`
- `CHABI_MFA_KEY`, if you use MFA, and accurate clocks
- Redis settings, if you use Redis, including `CHABI_REDIS_SECRET`
- policy settings, such as password and lockout rules. Token algorithms may differ
  briefly during a [planned change](../deployment.md#changing-the-signing-algorithm)

Any instance can then handle any standard request. Three things can still be separate
on each instance:

- **Rate limits:** without Redis, *N* instances may allow one address up to *N* times the
  limit. With Redis, they share one limit unless Redis fails.
- **Browser origins:** each instance caches the allowed list, so a change made on
  another instance can take up to 30 seconds to reach its general CORS check. Separate
  checks for public applications use the database every time.
- **Legacy sign-in:** its challenge and login tokens are kept in memory. Each must
  return to the instance that created it, so use one instance or sticky sessions.

Set connection limits so that all instances together stay within what your database or
PgBouncer allows. Each instance opens up to `CHABI_DB_MAX_OPEN_CONNS` connections
(20 by default). With MongoDB, this is the limit for each member, and each instance also
opens a few connections to monitor each member.

## 9. Before you go live

1. Work through the [hardening checklist](../security.md#hardening-checklist).
2. Follow the [deployment guide](../deployment.md), and **test restoring** the database
   and signing keys.
3. Set up [monitoring and alerts](../deployment.md#monitoring).
4. Run a load test on your own setup.
5. Practise each failure in [section 7](#7-what-happens-when-something-fails) that
   matters to you.

**Chabi is a pre-release and has not had an independent security audit.** These documents
explain its design, but do not prove that it is ready for your production use.
