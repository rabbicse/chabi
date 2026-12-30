# Low-level design

How Chabi works inside, for people changing or reviewing the code. Start with the
[C4 model](c4-model.md) and the [high-level design](hld.md). Paths are relative to
[`src/`](../../src).

For simpler pictures of the main flows, see [Chabi in pictures](visual-guide.md).

1. [Startup and shutdown](#1-startup-and-shutdown)
2. [Request handling](#2-request-handling)
3. [Identifying callers](#3-identifying-callers)
4. [Errors](#4-errors)
5. [Core flows](#5-core-flows)
6. [Tokens and keys](#6-tokens-and-keys)
7. [Data design](#7-data-design)
8. [Checking tokens with guard](#8-checking-tokens-with-guard)
9. [State and concurrency](#9-state-and-concurrency)
10. [Limits and defaults](#10-limits-and-defaults)
11. [Audit events](#11-audit-events)
12. [Tests](#12-tests)

## 1. Startup and shutdown

`server.Main` runs the command. For `serve`, it calls `server.Run`:

```mermaid
flowchart TB
    A["Read and check all settings"]:::part -->|invalid| X["List every error, exit 2"]:::secret
    A --> B["Open the database, ping it (10 s limit)"]:::part
    B --> C["Run migrations, unless CHABI_AUTO_MIGRATE=false"]:::part
    C --> D["Encrypt unencrypted keys, if an encryption secret is set"]:::part
    D --> E["Load the keys, or create the first one"]:::part
    E --> R["Create the mailer. If Redis is set up, ping it once.<br/>A failure is logged, and startup continues"]:::part
    R --> F["Create the service, gate and REST API"]:::part
    F --> G["Add extension routes, such as POST /graphql"]:::part
    G --> H["Start the HTTP listener, cleanup and extension listeners"]:::part
    H --> I["Run until a signal or failure"]:::part
    I -->|"SIGINT, SIGTERM or an<br/>extension failed"| J["Stop HTTP and gRPC, each with<br/>up to CHABI_SHUTDOWN_TIMEOUT"]:::part
    I -->|"HTTP listener failed"| Y["Return the error, exit 1"]:::secret
    J --> K["Close the database"]:::part
    B & C & D & E & R & F & G & H -.->|"other errors"| Y

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
```

The in-memory store skips opening a database and running migrations. Chabi does not
start if one of its MongoDB indexes is different. With `CHABI_AUTO_MIGRATE=false`, it
does not create missing indexes, and does not start without them. An extension can
provide HTTP routes (GraphQL), its own listener (gRPC), a database (MongoDB) or a shared
cache (Redis). If a listener fails, the server shuts down and returns its error. It does
not keep running with only some of its APIs. Redis is different: Chabi keeps running
without it.

Expired records are removed every hour. The first cleanup runs an hour after startup.
With `CHABI_WEBHOOK_KEY` set, two loops also fan out and send [webhooks](#510-webhooks), and the cleanup logs
at `warn` how many events it dropped unsent. At shutdown the server
waits for both loops before it closes the database.

## 2. Request handling

### HTTP

`API.ServeHTTP` in `internal/httpapi/middleware.go` contains **all the middleware**.
Keeping it in one function makes the order, which matters for security, easy to check.

```mermaid
flowchart TB
    A["Set the request ID and client IP"]:::part --> B["Set security headers"]:::part
    B --> C["Find the route"]:::part
    C --> D["Set up panic recovery, metrics and logging<br/>(these run when the request ends)"]:::part
    D --> E{"CORS preflight?"}:::ask
    E -->|yes| P["204"]:::part
    E -->|no| F{"Route found?"}:::ask
    F -->|no| N["404 or 405, in the standard format"]:::secret
    F -->|yes| G{"Rate-limited<br/>path?"}:::ask
    G -->|yes| L{"Rate limit OK?"}:::ask
    L -->|no| R["429 with Retry-After"]:::secret
    L -->|yes| H["Run the handler"]:::part
    G -->|no| H
    H --> Q["Standard, OAuth or OIDC response"]:::part

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
```

- **Request ID:** uses the client's `X-Request-ID` if it matches
  `[A-Za-z0-9._-]{1,64}`. Otherwise, Chabi creates a UUID.
- **Client IP:** the connection's address. With `CHABI_TRUST_PROXY_HEADERS=true`, it
  uses the **last** entry in the **last** `X-Forwarded-For` header, if that is a valid
  IP address. Clients can fake the earlier entries.
- **Rate-limited paths:** `/api/v1/auth/*`, `/api/v1/oauth/*`, `/api/v1/sso/*`,
  `/api/v1/users/me/password`, `/api/v1/users/me/mfa/*`, `/api/v1/users/me/opaque/*`,
  `/api/v1/users/me/passkeys` (and below), `/api/v1/users/me/external-identities/*` and, if the
  legacy API is on, its
  endpoints except `GET /health`.
- **JSON requests:** REST handlers that read JSON reject unknown fields, extra data,
  other content types (if one is set) and bodies over 1 MiB. Some legacy endpoints
  follow different rules.
- **GraphQL:** runs behind this middleware, but **the rate limit is checked for each
  credential field**, so aliases cannot be used to make extra password guesses.

### gRPC

gRPC has a separate listener and five interceptors, in this order:

| # | Interceptor | What it does |
|---|---|---|
| 1 | `identifyCall` | Sets the request ID and client IP, and reads the [DPoP proof](#tokens-bound-to-a-key-dpop) |
| 2 | `accessLog` | Writes one log line for each call |
| 3 | `recoverPanic` | Turns a panic into `internal_error` |
| 4 | `statusErrors` | Turns a `domain.Error` into a gRPC status |
| 5 | `throttle` | Limits requests to `AuthService` and `OAuthService` |

All calls are unary, so there is no streaming. The gRPC health service says `SERVING`
until shutdown begins, and **does not check the database**.

## 3. Identifying callers

Each API reads the credentials. `access.Gate` makes the decisions:

```mermaid
flowchart TB
    T["Access token or admin key"]:::part --> A{"Empty?"}:::ask
    A -->|yes| U["unauthenticated"]:::secret
    A -->|no| B{"Matches the admin key?<br/>(compare hashes in constant time)"}:::ask
    B -->|yes| R["Root caller"]:::part
    B -->|no| C["Service.AuthenticateRequest"]:::part
    C --> D{"Valid signature, issuer<br/>and expiry, and not an ID token?"}:::ask
    D -->|no| I["invalid_token"]:::secret
    D -->|yes| E{"Session active, and its user and<br/>tenant match the token?<br/>Are the user and tenant active?"}:::ask
    E -->|no| I
    E -->|yes| F["Read current roles<br/>and permissions"]:::data
    F --> K{"Right scheme and,<br/>for a bound token,<br/>a good DPoP proof?"}:::ask
    K -->|no| J["invalid_dpop_proof, or invalid_token for<br/>a bearer token under the DPoP scheme"]:::secret
    K -->|yes| P["User caller"]:::part

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
```

| Method | Accepts |
|---|---|
| `Principal` | The root key or a user |
| `User` | A user only |
| `Root` | The root key only |
| `TenantAdmin` | The root key, or a user with `chabi:admin` **in that tenant** |
| `Client` | An application |

`AuthenticateRequest` **does not trust the roles in the token.** It reads current roles and
permissions from the database, and that is why changes to them apply immediately in
Chabi's own APIs. It does not check `aud`, so user tokens from any application work with
Chabi itself. Other services must check `aud`. The proof comes last, so it is used up only by a
call whose caller is accepted. `Authenticate` is the same without a request, so it refuses every
bound token. See [tokens bound to a key](#tokens-bound-to-a-key-dpop).

## 4. Errors

Use cases return a `*domain.Error` with a `Kind`, a fixed `Code`, a message and optional
details. Any other error is logged. Except for cancelled or timed-out gRPC calls, the
client only sees `internal_error`.

| Kind | HTTP status | gRPC status |
|---|---|---|
| `KindInvalid` | 400 | `InvalidArgument` |
| `KindUnauthenticated` | 401 | `Unauthenticated` |
| `KindForbidden` | 403 | `PermissionDenied` |
| `KindNotFound` | 404 | `NotFound` |
| `KindConflict` | 409 | `AlreadyExists` |
| `KindLocked` | 423 | `FailedPrecondition` |
| `KindRateLimited` | 429 | `ResourceExhausted` |
| `KindInternal` | 500 | `Internal` |

- **REST** returns `error.code`. A body that is too large gets 413 instead of 400.
- **GraphQL** returns `extensions.code`, with HTTP status 200 for errors during
  execution.
- **gRPC** returns the code as the `ErrorInfo` reason.
- **The OAuth token endpoint** uses OAuth's error format. Every unusable code or refresh
  token returns `invalid_grant`, without saying which check failed. A refused DPoP proof is
  about the request, not the grant: it stays `invalid_dpop_proof`, with status 400. A good
  request whose access token would be over 16 KiB returns `token_too_large` with 400.

## 5. Core flows

### 5.1 Checking a password

Both sign-in flows use `verifyCredentials`. Only the legacy login has its own checks, and
it refuses users who have MFA or whom the tenant's rule covers. Password and MFA changes
use `confirmPassword`, which shares the failure count and lock. The limit and the lock's
length are the tenant's effective values ([tenant policy](#tenant-policy)).

```mermaid
flowchart TB
    A["Find the user by email<br/>in the application's tenant"]:::part --> B{"Found?"}:::ask
    B -->|no| C["Check a dummy hash,<br/>so it takes similar time"]:::part
    C --> D["invalid_credentials"]:::secret
    B -->|yes| E{"Locked?"}:::ask
    E -->|"yes, still locked"| F["account_locked,<br/>without checking the password"]:::secret
    E -->|"yes, but the lock expired"| G["Reset the failure count"]:::part --> H
    E -->|no| H{"Password correct?"}:::ask
    H -->|no| I["Add 1 to failed_logins (atomic)"]:::part
    I --> J{"Limit reached?"}:::ask
    J -->|yes| K["Lock until now + the lockout"]:::part --> D
    J -->|no| D
    H -->|yes| L{"Account active?"}:::ask
    L -->|no| M["account_disabled"]:::secret
    L -->|yes| N{"Email verified, if required?"}:::ask
    N -->|no| O["email_not_verified"]:::secret
    N -->|yes| P["Update the hash if it uses<br/>too few iterations"]:::part
    P --> T{"MFA turned on?"}:::ask
    T -->|yes| V["Reset the failure count"]:::part --> W["mfa_required,<br/>with an mfa_token"]:::secret
    T -->|no| U{"Does the tenant's<br/>MFA rule cover the user?"}:::ask
    U -->|yes| V2["Reset the failure count"]:::part --> W2["mfa_enrollment_required,<br/>with an enrollment_token"]:::secret
    U -->|no| Q["Reset the failure count,<br/>record the sign-in time"]:::part
    Q --> S["Continue signing in"]:::data

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
```

Only someone who knows the correct password can see `account_disabled`,
`email_not_verified`, `mfa_required` or `mfa_enrollment_required`. The attempt that triggers a lock still returns
`invalid_credentials`, and later attempts return `account_locked`. A locked account also
answers faster, because its password is not checked. Failed attempts from before a lock
do not carry over once it expires.

### 5.2 Authorization code with PKCE

`AuthorizeWithPassword` creates a session and a code that is valid for 60 seconds. The
code is linked to the app, redirect URI, code challenge, scope and nonce. `exchangeCode`
then checks, in this order:

```mermaid
flowchart TB
    A["Mark the code as used (atomic)"]:::part --> B{"Found?"}:::ask
    B -->|no| X["invalid_grant"]:::secret
    B -->|yes| C{"Issued to this app?"}:::ask
    C -->|no| X
    C -->|yes| D{"Already used?"}:::ask
    D -->|yes| R["Revoke its session<br/>Record code.reuse_detected"]:::secret --> X
    D -->|no| E{"Not expired, and do the<br/>redirect URI and verifier match?"}:::ask
    E -->|no| S["Revoke its session<br/>(best effort)"]:::secret --> X
    E -->|yes| F{"Are the session and<br/>user still active?"}:::ask
    F -->|no| X
    F -->|yes| G["Issue access and refresh tokens"]:::data
    G --> H["Add an ID token,<br/>if the scope has openid"]:::data

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
```

The code is marked as used **before** the other checks. After a failure it cannot be
tried again, even if **the wrong application** used it. The legacy flow issues codes
without a challenge. Each flow rejects the other's codes.

A [DPoP proof](#tokens-bound-to-a-key-dpop), or a missing one that the application requires, is
checked **before** the code is marked as used, so a refusal leaves the code usable. A code that
was already used goes through the steps above whatever the proof, and still ends its session.

### 5.3 The second step (MFA)

`LoginMFA` and `AuthorizeWithMFA` both use `completeMFA`. For the authorization endpoint,
`AuthorizeUser` chooses the step from the fields it receives, and refuses a mix. The
second step checks the whole authorization request and the origin again.

```mermaid
flowchart TB
    A["Decrypt the mfa_token"]:::part --> B{"Same application, not expired,<br/>user active, and the same<br/>password and MFA record?"}:::ask
    B -->|"no, or the token<br/>is already spent"| X["invalid_mfa_token"]:::secret
    B -->|yes| S{"Can the TOTP secret<br/>be decrypted?"}:::ask
    S -->|no| I["internal_error.<br/>No guess is counted"]:::secret
    S -->|yes| C{"Is MFA locked?"}:::ask
    C -->|yes| L["account_locked"]:::secret
    C -->|no| D["Save failures + 1, and a lock<br/>if the limit is reached"]:::part
    D --> E{"Is it a newer app code,<br/>or an unused recovery code?"}:::ask
    E -->|no| F["invalid_mfa_code"]:::secret
    E -->|yes| G["Use up the code, spend the token<br/>and clear the failures and lock,<br/>in one update"]:::part
    G --> H["Open the session"]:::data

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
```

- **Every update must match the version that was read.** If another request changed the
  record first, Chabi reads it again and repeats the checks, up to 10 times, and then
  returns `mfa_busy`. This lets only one request use a code. The record's ID must match
  too, so a request cannot change MFA that has since been set up again.
- **The guess is saved before it is checked.** Otherwise, requests sent at the same time
  could all be checked before any was counted. The guess that triggers the lock is still
  checked, and later ones are refused.
- **The count does not reset when a lock ends.** Lock number *n* lasts
  `CHABI_LOCKOUT_DURATION` × 2^(*n* − 1), up to 24 hours (or `CHABI_LOCKOUT_DURATION`, if
  that is longer).
- **The `mfa_token` is AES-256-GCM ciphertext** tied to the application. It contains the
  tenant, user and MFA record IDs, a MAC of the password hash, its expiry time and a
  number: its issue time in Unix nanoseconds, or one more than the record's
  `tokens_spent_through` if that is higher. A new password or MFA record makes it stop
  working.
- **An `mfa_token` works once.** The update that uses up the code also sets the record's
  `tokens_spent_through` to the token's number, and refuses (`invalid_mfa_token`) a token
  whose number is not above it. Because it is the same versioned update, of two requests
  with one token and two right codes only one succeeds. A wrong code changes nothing but
  the count. The user's other tokens with a number up to the mark are spent with it (with
  clocks that differ between instances, that can include one issued a moment later): there
  is one mark, not a list. A
  token without a number, from an earlier version, is refused.
- **App codes** use HMAC-SHA-1, six digits and 30-second steps, because authenticator apps
  reliably support only these. SHA-1's known collision attacks do not affect HMAC. Chabi
  accepts one step either side, but only if it is later than the last step used.

**Turning MFA on** (`BeginTOTP`, then `ConfirmTOTP`) replaces any unfinished setup, and
uses up the code that confirms it. It then ends the user's other sessions. If that fails,
Chabi logs the error and still returns the recovery codes, because they cannot be shown
again. `RegenerateRecoveryCodes` and `DisableMFA` check a code in the same way as signing
in, and make their change in the same update that uses it up.

#### Tenant policy

A tenant's policy (`mfa_required`, `password_min_length`, `max_failed_logins`,
`lockout_seconds`) is resolved by one function, `effectivePolicy`, from the tenant record
and the server's settings: the stricter of the two for each number (a stored 0 follows the
server), and an `mfa_required` value it does not know counts as `all`. Every enforcement
point calls it, and nothing else reads `CHABI_PASSWORD_MIN_LENGTH`,
`CHABI_MAX_FAILED_LOGINS` or `CHABI_LOCKOUT_DURATION`. The tenant is read with
`store.GetTenant` from the main database, never the cached lookup, so a change applies at
once. `admins` reads the user's roles, those of their groups included, at each check, and an
error reading the tenant or the roles is returned, never taken as "not covered".

**Closing sign-up** (`sign_up`, new, not independently reviewed) is one check,
`checkSignUpOpen`, on the same `effectivePolicy`. A stored value it does not know counts as
`invited`, and an error reading the tenant is returned, never taken as open. `Register`, both
steps of the OPAQUE sign-up, `LegacyRegister` and a provider sign-in with no link call it
before the address is looked up, so `sign_up_closed` says nothing about who has an account.
`AdminCreateUser` does not call it, nor does [`AcceptInvitation`](#511-invitations). The check and the
new user are not one transaction, so a sign-up that is past the check when the setting changes may
still finish.

**At sign-in,** in this order:

1. Rate limit and application check.
2. Unknown user (a dummy hash, `invalid_credentials`).
3. The lock (an end time already stored on the user).
4. A wrong first factor counts towards the lock, with the tenant's effective limit and
   length.
5. After a right first factor: account status, then email verification, then
   1. a passkey meets the rule, recorded as `passkey`;
   2. a user with MFA gets `mfa_required`, or skips it on a remembered device;
   3. a user with no MFA whom the rule covers (`all`, or `admins` and the user holds
      `chabi:admin`): the failure count is cleared as before `mfa_required`, the sign-in
      time is not recorded, and the answer is `mfa_enrollment_required` with an
      `enrollment_token`;
   4. otherwise the user is signed in.
6. The second step: an `mfa_token` works as before. An `enrollment_token` with the first
   code confirms the waiting TOTP record (a compare-and-swap on the MFA record, so of two
   confirmations one wins), ends the user's other sessions and shared sign-ins as
   `ConfirmTOTP` does, sends the "turned on" email, and continues as a finished second step
   with method `totp`. Wrong codes here are not counted towards the MFA lock.
7. The session is opened with its `auth_methods`, and tokens are minted with `amr` and
   `auth_time`.

**The `enrollment_token`** is sealed with the MFA key under its own label
(`mfa enrollment token`) and the application ID, as the `mfa_token` is under its label, so
neither opens as the other. It contains the tenant and user IDs, a MAC of the password
hash, its expiry (10 minutes, the TOTP setup time) and which first step it followed
(password, OPAQUE or social). It is not stored. It is refused once the user has a confirmed
MFA record, which makes it single use; it is not refused when the rule was turned off
meanwhile. Single sign-on accepts it only after a password. Without the MFA key, a covered
user gets `mfa_unavailable` and nothing opens.

**On every check of a session** (code exchange, refresh, `Authenticate` and `Introspect`),
`checkSessionPolicy` runs next to the shared sign-in check: if the rule covers the user
(as they are now) and the session's `auth_methods` has none of `totp`, `recovery`,
`webauthn`, `passkey` or `remembered`, the session counts as ended (`invalid_grant`,
`invalid_refresh_token`, `invalid_token`, `active: false`). An empty list, from a session
saved before this was recorded, does not meet the rule. Refresh checks before it spends
the refresh token, and again after, so a refused token is not spent. Nothing is revoked: turning
the rule off brings the session back, and so does, with `admins`, a user who no longer holds
`chabi:admin`.

**On password and MFA changes.** Registration, an administrator's create, a password change
and a reset use the tenant's effective minimum. A reset looks its token up without
consuming it, checks the password against that tenant's minimum, and only then consumes
it. While the rule covers a user, `DisableMFA` answers `mfa_required_by_policy`.
`ResetUserMFA` (an administrator's) is still allowed.

### 5.4 Refreshing tokens

```mermaid
flowchart TB
    P["Read only: for a token that could be used,<br/>check the MFA rule, then read the user's roles"]:::part --> Q{"Refused by the rule,<br/>or token over 16 KiB?"}:::ask
    Q -->|yes| W["invalid_refresh_token or token_too_large<br/>The token is not spent"]:::secret
    Q -->|no| A["Mark the token as used (atomic)"]:::part
    A --> B{"Token and session found?"}:::ask
    B -->|no| X["invalid_refresh_token"]:::secret
    B -->|yes| C{"Session opened by this app?"}:::ask
    C -->|no| X
    C -->|yes| D{"Already used?"}:::ask
    D -->|yes| R["Revoke the session<br/>Record token.reuse_detected"]:::secret
    R --> Y["refresh_token_reused"]:::secret
    D -->|no| E{"Are the token and<br/>session active?"}:::ask
    E -->|no| X
    E -->|yes| F{"User found?"}:::ask
    F -->|no| X
    F -->|yes| G{"User active?"}:::ask
    G -->|no| H["Revoke the session<br/>(best effort)"]:::secret --> Z["account_disabled"]:::secret
    G -->|yes| I["Extend the session by the<br/>app's refresh-token lifetime"]:::part
    I --> J["Issue new tokens with<br/>the roles read above"]:::data

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
```

The OAuth token endpoint returns these errors as `invalid_grant`, except
`token_too_large` and `invalid_dpop_proof`, which it names. When changing
this code, remember:

- **A token that is still good has its [DPoP](#tokens-bound-to-a-key-dpop) binding checked before
  it is marked as used,** so a missing, bad or wrong-key proof leaves it unused. A token that was
  used before skips that check and reaches reuse detection, whatever the proof. The order is:
  the MFA rule, the proof and its key, the size of the new access token with its `cnf`, and only
  then the record of the proof. So a refusal for size uses up neither the token nor the proof.
- **These steps are not one database transaction.** If a later step fails, the old token
  has been used, but the client may not have a new one. Retrying it then revokes the
  session.
- **The token is marked as used before the app is checked.** If the wrong app sends it,
  it is still used up. When the right app sends it later, Chabi sees it as reused and
  revokes the session.
- **Each refresh extends the session,** so a session has no maximum age.
- **A session that no longer meets its tenant's MFA rule** is refused before the token is
  marked as used, and checked again after, for a rule changed in between. See
  [tenant policy](#tenant-policy).

### 5.5 Lifecycles

**Session**

```mermaid
stateDiagram-v2
    [*] --> Active: sign in
    Active --> Active: refresh extends expires_at
    Active --> Revoked: sign-out, token revoked, reuse detected, password reset or change,<br/>user disabled, failed code exchange or revoked by someone
    Active --> Expired: expires_at passes
    Expired --> [*]: removed after 24 hours or more
    Revoked --> [*]: removed 24 hours or more after expires_at

    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
    class Active data
    class Revoked secret
    class Expired ext
```

Changing a password keeps the current session and revokes the rest. Deleting a user
deletes all their sessions.

**Refresh token.** A used token is kept until cleanup, so Chabi can detect reuse:

```mermaid
stateDiagram-v2
    [*] --> Unused: issued
    Unused --> Used: refreshed
    Unused --> Expired: expires_at passes
    Used --> Used: used again, so the session is revoked
    Used --> [*]: removed 24 hours or more after expires_at
    Expired --> [*]: removed after 24 hours or more

    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef ext fill:#F1F5F9,stroke:#475569,stroke-width:2px,color:#14171C
    class Unused data
    class Used part
    class Expired ext
```

Only the right application can trigger reuse detection. Signing out or revoking a
session does not change its tokens, but they stop working because the session is
checked too. Tokens are deleted along with their session.

Token revocation (`RevokeToken`: `POST /api/v1/oauth/revoke`, `revokeToken`,
`OAuthService.Revoke`) has no state of its own for the same reason: it revokes the
session that the refresh token's record or the access token's `sid` names, and only for
the application the token was issued to. No single token is revoked, and a
client-credentials token, which has no session, is refused with
`unsupported_token_type`.

**Account lock**

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> Open: wrong password adds 1, success resets to 0
    Open --> Locked: CHABI_MAX_FAILED_LOGINS reached (default 5)
    Locked --> Open: first sign-in after CHABI_LOCKOUT_DURATION<br/>(default 15 min)
    Locked --> Open: admin unlock or password reset

    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    class Open data
    class Locked secret
```

This lock is for wrong passwords. Wrong MFA codes have [their own](#53-the-second-step-mfa).

### 5.6 Email

Verification and password reset emails use single-use tokens, which last 24 hours and 1
hour by default. Chabi stores only their hashes. Emails are sent in the background, so
how long sending takes does not reveal whether an account exists. **There is no queue or
retry.** Background emails get a context with a 30-second limit, but the SMTP mailer
does not use it, so a slow mail server can keep a background task running for longer.

### 5.7 OPAQUE sign-in (experimental)

**Experimental, off by default, not independently reviewed.** REST, GraphQL and gRPC call
the same use cases. GraphQL takes protocol messages in REST's base64url form, decoded by the
same function (`pake.DecodeText`); gRPC takes them as bytes. The core
(`internal/service/opaque.go`) never imports the protocol: it calls the `pake.Server`
interface in `internal/pake`, which the `src/opaque` module implements with an
implementation of RFC 9807 that runs the RFC's test vectors. With no `CHABI_OPAQUE_KEY`,
there is no `pake.Server`, and every OPAQUE method returns `not_found` before anything
else. Everything the protocol needs (the OPRF seed, the server's key pair, the fake
records) is derived from that key, and so is the key that seals the sign-in state and
registration IDs.

The credential ID is `tenant_id:user_id`, for every registration and sign-in, so an email
change keeps the record, and the OPRF key (whose effect ke2 carries in the clear) stays the
same through every registration of the user. Each registration still gets a new random
record ID. A record counts only while the user's `password_hash` is its marker,
`opaque$<record_id>`; no password hash has that form, so password sign-in fails for the
user, and setting a password any other way retires the record. A retired record stays
stored until the user's next registration or deletion.

A user without a record that counts gets a fake answer for the credential ID
`tenant_id:user_id`, the one their record will have; an email without an account gets one
for `tenant_id:email` (or `tenant_id:raw:<input>` for input that is not an email). User IDs
are UUIDs, with no `@` or `:`, so the kinds never meet.

**Sign-in** takes two requests, each with the application's credentials:

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant A as App (OPAQUE client)
    participant K as Chabi
    participant D as Store
    A->>K: login/start: email, ke1
    K->>D: Find the user, and their record
    Note over K: Locked? account_locked, nothing stored
    Note over K: A record that counts: ke2 from it.<br/>Otherwise: ke2 from a made-up record,<br/>the same for that user (or unknown email) every time
    K->>D: Count the attempt (known users only)
    K->>D: Save the login: SHA-256 of login_id, app, user,<br/>record ID, sealed expected MAC, 2 minutes
    K-->>A: login_id, ke2
    A->>K: login/finish (or oauth/authorize): login_id, ke3
    K->>D: Use up the login (atomic, unexpired)
    Note over K: Another app's, a fake one, a wrong proof,<br/>or a record no longer the user's: invalid_credentials
    K->>K: The same checks as after a right password:<br/>status, email verification, MFA, clear the count
    K-->>A: tokens, or mfa_required
```

- **The start counts, the finish does not.** ke2 lets the client test one guess, so each
  start of a known user adds 1 to `failed_logins` and can set the lock. The finish does not
  check the lock again; a right proof clears the count before the status checks, so right
  proofs never lock a disabled user or one whose email is not verified yet. Unknown emails
  have no count, as at password sign-in.
- **Registration starts for an existing user count too.** The registration response
  evaluates the OPRF under the same key as sign-in (the credential ID is the user's), so
  with one sign-in's masked response it lets the client check a guess. Switch and reset
  starts therefore call `checkLock` (a locked user gets `account_locked`, nothing is
  answered or sealed) and then count an attempt, as `login/start` does; a finished switch
  or reset clears the count. A locked user must wait out the lock, or be unlocked by an
  administrator, before an OPAQUE reset or switch; a plain-password reset still works.
  Sign-up has no existing user, so its start is not counted.
- **The finish costs the same for every user.** A wrong or malformed proof records
  `user.login.failed` (reason `bad_password`, or `unknown_user` for an email without an
  account) and does nothing else, whether the user has a record or not.
- **`authorize`** takes `opaque_login_id` and `ke3` in place of `email` and `password`.
  `AuthorizeUser` refuses a request that mixes them with other credential fields, or sends
  only one, with `invalid_input`.

**Registering** also takes two requests. The start picks a new record ID and answers the
client's registration request for `tenant_id:user_id`. The start stores nothing: the
`registration_id` is sealed (AES-256-GCM), lasts 5 minutes, and names its kind, its owner
and its user, so it can be finished only by the same kind of request from the same owner,
and it stores a record for that one user only.

- **Sign-up** (owner: the application). The start checks the email and name and picks the
  new user's ID. The finish checks the request, reads the tenant's [user fields](../user-fields.md)
  if values were sent, and drops those that the user may not set any more. Then it uses up the
  `registration_id` (`UseDPoPProof`, below), and only then creates the user with that ID and stores the record. A
  replay is refused with `invalid_input`, whether the email was new or taken, and also after the
  user was deleted. If the finish fails after that, the app starts again. A taken email is
  answered as `/auth/register` answers it. Storing the record moves the user's `updated_at` on;
  the answer has `created_at` in both fields, as the placeholder for a taken email has.
- **Switch** (owner: the signed-in user), for a password user or one with a record. Both
  requests need a session signed in within 5 minutes. The start checks the lock, counts an
  attempt and seals a MAC of the user's password hash; the finish requires it unchanged,
  stores the record, ends the user's other sessions and clears the count.
- **Reset** (owner: the reset token). The start reads the token, without using it up, to
  answer for its user (`GetVerificationToken`); a token that is unknown, used, expired or of
  another tenant than the application's is `invalid_verification_token`. It then checks the
  lock and counts an attempt for that user, as a sign-in start does. The finish checks
  the registration and the upload first, then uses up the token (which must be for the
  user and tenant the start named), marks the email verified, stores the record, ends every
  session and clears the lock, as a password reset does. The email is marked verified
  before the record is stored on purpose: storing the record and its marker is then the
  last write of the password hash.

Storing the record and the marker is one write (`SetOPAQUERecord`), so a new record ends
whatever the old marker allowed: a sign-in in progress, or an `mfa_token`.

A user with a record has no password to confirm, so `confirmPassword` (before a password
or MFA change) instead needs the caller's session to have signed in within 5 minutes.

### 5.8 Security keys (WebAuthn)

**New, not independently reviewed.** A security key is a second factor: it replaces the
code in `completeMFA`'s place, after the password. Signing in with a passkey alone is a
separate feature, described at the end of this section. The use cases (`internal/service/webauthn.go`) never import the protocol: they call
the `fido.Verifier` interface in `internal/fido`, which the `src/webauthn` module implements
with go-webauthn (v0.18.2). `cmd/chabi` always wires it. With no verifier, every WebAuthn
method returns `not_found` before anything is read, and so do the WebAuthn fields of
`LoginMFA` and `Authorize`.

An application uses keys only when it has both `webauthn_rp_id` and `webauthn_origins`
(rules in `service/webauthn_rp.go`: a lowercase host name of at least two labels, or
`localhost`; at most 20 origins, each `https://` with the RP ID or a subdomain,
`http://localhost` only for `localhost`, or `android:apk-key-hash:` and 43 characters).

```mermaid
sequenceDiagram
    participant A as App
    participant K as Chabi
    participant V as fido.Verifier
    Note over A,K: Adding a key (user is signed in)
    A->>K: password + MFA code
    K->>K: check both, use the code up
    K-->>A: registration_id + creation options
    A->>K: registration_id, name, credential
    K->>K: use up the challenge (user, app, MFA record, kind)
    K->>V: VerifyRegistration
    K->>K: save the key, email the user
    Note over A,K: Signing in (after the password)
    A->>K: mfa_token (BeginWebAuthnLogin)
    K-->>A: challenge_id + request options
    A->>K: mfa_token, challenge_id, credential
    K->>K: open the mfa_token, use up the challenge
    K->>K: count a failure, refuse if locked
    K->>V: VerifyAssertion
    K->>K: sign-count rule, clear failures and spend the mfa_token, record the use
```

- **Counting comes before checking.** Finishing opens the `mfa_token`, uses up the challenge
  (it must match the user, the application, kind `login` and the MFA record), counts a
  failure on the MFA record (refusing while it is locked, with the same lock as codes), finds
  the key by the response's `id` among the user's live keys for this RP ID, verifies, applies
  the sign-count rule, clears the failures and spends the `mfa_token` in one update (which
  answers `invalid_mfa_token` if another request spent it first), and records the use. Any
  other failure on the way is `invalid_webauthn_credential`.
- **A challenge is single use.** `ConsumeWebAuthnChallenge` marks an unused, unexpired
  challenge used in one update, so only one request can finish with it. It is 32 random
  bytes and lasts 5 minutes; the options say `timeout: 300000`.
- **Recording the use is a compare-and-set on the sign count** (`UseWebAuthnCredential`).
  If another request changed it, this one fails.
- **The sign-count rule:** if the saved or the new count is not zero and the new one is not
  higher, the sign-in is refused and `user.mfa.webauthn_clone_suspected` is recorded. Zero
  after zero is allowed, because many passkeys never count.
- **A key counts only while its `mfa_id` is the user's current, confirmed MFA record.** SQL
  deletes keys with the MFA record (a foreign key cascade). MongoDB has no foreign keys, so
  it deletes them after unsetting `mfa` and ignores a failure there: the leftover row never
  counts, because keys are found only under the current record, and registering the same
  authenticator again replaces it. Deleting a user deletes the keys on every backend.
- **Adding needs the password** (or a recent sign-in for an OPAQUE user) **and one MFA code,**
  which is used up and counts towards the lock, as `RegenerateRecoveryCodes` does. Removing
  needs the password. At most 10 keys are allowed, checked when adding starts and again when
  it is confirmed, so concurrent confirmations can pass the limit slightly.
- **The options** use ES256, EdDSA and RS256 in that order, `attestation: "none"`,
  `residentKey` and `userVerification` "preferred", and exclude the user's own keys for this
  RP ID. User presence is always required. Chabi trusts no attestation, and stores the
  authenticator's AAGUID for display only. No minimum RSA key size is set.
- **What is audited:** `user.mfa.webauthn_added`, `user.mfa.webauthn_removed`,
  `user.mfa.webauthn_clone_suspected`, and `user.mfa.failed` and `user.mfa.locked` as for codes.

#### Passkey sign-in

**New, not independently reviewed. Off unless `CHABI_PASSKEYS` is set** (`Service.passkeys`;
with it set and no verifier, `server.Run` refuses to start). The use cases are in
`internal/service/passkey.go`. They call `fido.Verifier.VerifyPasskey`, which returns an
`Assertion` (sign count, user verification, backup flags and the user handle), where the
second-factor path still uses the older method. The same relying party rules as for
security keys apply (`relyingParty`). While off, every passkey method returns `not_found`
before anything is read, and so do the passkey fields of `Authorize`.

- **Adding.** `BeginPasskeyRegistration` needs `confirmPassword` and, with MFA on, an MFA
  code. The options ask for `residentKey` and `userVerification` "required", `attestation:
  "none"` and `credProps`, and exclude only the user's passkeys for this RP ID, not their MFA
  keys. Each user has one random 32-byte user handle, made at their first passkey and kept in
  every passkey of theirs. It is not the user ID that MFA keys use, so a passkey never
  replaces an MFA key on the authenticator. `ConfirmPasskeyRegistration` consumes the
  challenge (kind `passkey_register`), requires user verification, refuses `credProps.rk =
  false`, and refuses a credential ID that is already a passkey or a security key for this RP
  ID. The cross-table check is a read, not one index, and so is the limit of 10.
- **Signing in.** `BeginPasskeyLogin` stores a `passkey_login` challenge with empty user and
  MFA IDs and reads no user. `verifyPasskey` consumes the challenge, finds the passkey by
  tenant, RP ID and credential ID, verifies, requires user verification, a matching user
  handle when one is sent and an unchanged backup-eligible flag, applies the sign-count rule,
  and calls `UsePasskey`, a compare-and-set on the sign count. Every failure up to there is
  `ErrInvalidPasskey`, with a fixed reason in the audit (`user.passkey.login_failed`). Then
  the user is read and `checkLock` applies; the MFA record's lock does not.
- **`passkeyFactor`.** It does not clear the wrong-password count (`clearsPasswordCount` lists
  `passwordFactor` and `opaqueFactor`, so a new factor is safe by default). It satisfies MFA:
  `afterFirstFactor` skips the `activeMFA` step, issues no `mfa_token` and does not remember
  the device. It is refused by single sign-on (`SignInInput.any` and `ssoSignIn` cover the
  passkey fields). A passkey never counts as a sign-in method, so `keepLastSignInMethod`
  ignores passkeys.
- **Recent sign-in.** `recentSignIn` accepts a session made by a passkey sign-in as one made
  by any other sign-in. For a user with no password (`hasNoPassword`: an OPAQUE record, or none),
  a recent passkey sign-in therefore also satisfies every `confirmPassword` caller below.
- **Password reset.** `ResetPassword` and `OPAQUEResetFinish` call `removeForReset`
  (`removeAllPasskeys`, then `removeAllLinks` for the [provider
  accounts](#59-sign-in-with-google-or-github)) before the new password or record is stored,
  and return its error at once, and again after the sessions are revoked. `ForgotPassword` adds a line to the reset email when the user has
  passkeys: "Resetting your password removes every passkey on your account. You can add new
  ones after you sign in." `ChangePassword` and an administrator's MFA reset keep passkeys. A
  confirmation that arrives after the second removal can leave one passkey: a documented
  trade-off.
- **Storage.** A `passkeys` table and a `user_handle` column on `webauthn_challenges`
  (migration `0012_passkeys` on PostgreSQL and SQLite, `0009_passkeys` on MySQL, collection
  `passkeys` on MongoDB). See [data design](#7-data-design).
- **What is audited:** `user.passkey.added`, `user.passkey.removed`,
  `user.passkey.login_failed`, `user.passkey.clone_suspected`, and `user.login.succeeded` with
  `"method": "passkey"`. Challenges, responses, credential IDs, user handles and keys are
  never logged or audited.

### 5.9 Sign in with Google or GitHub

**New, not independently reviewed.** A provider account is a first factor next to the
password, in the same place `afterFirstFactor` ends every first step. The provider clients
(`internal/social`) use only the standard library, `src/jwt` and `internal/netguard`; the use cases
(`service/social.go`, `social_link.go`, `social_admin.go`) call them through `social.Client`,
which `server.Extension.Social` can replace in a test. With no `CHABI_SOCIAL_KEY` there is no
vault, every user method returns `not_found` before anything is read (`SocialEnabled`), the
`authorize` fields too, and the administration methods return `social_login_unavailable`.

```mermaid
sequenceDiagram
    participant A as App
    participant K as Chabi
    participant P as Provider
    A->>K: start (provider, redirect_uri, optional authorize request)
    K->>K: redirect_uri must be the application's, exactly
    K->>K: state, PKCE verifier, nonce; store ExternalLogin (sealed)
    K-->>A: authorization_url, state, expires_in
    A->>P: browser goes to authorization_url, then back to redirect_uri
    A->>K: finish (state, code)
    K->>K: ConsumeExternalLogin: use the state up, whatever follows
    K->>K: bound to application, provider, flow, user, request?
    K->>K: redirect_uri still the application's?
    K->>P: exchange the code (verifier, client secret)
    P-->>K: ID token (Google, generic) or user and emails (GitHub)
    K->>K: verify, normalize the email
    K->>K: find the link by (tenant, provider, subject)
    K->>K: afterFirstFactor: status, email verified, MFA
    K-->>A: tokens, or mfa_required
```

- **The state is the key of the stored login.** The token is `chx_` and 256 random bits.
  Its SHA-256 is the row's ID, so a database copy holds no usable state. The row holds the
  tenant, application, provider, `redirect_uri` and the user (`link_user_id`, empty for a
  sign-in), and the verifier (32 random bytes, base64url), the nonce (`chn_`) and the
  authorization request, each sealed with the vault, with the row's ID as the context.
  It lasts 10 minutes.
- **`ConsumeExternalLogin` is one conditional update** (`used_at IS NULL AND expires_at > now`).
  Of two finishes with one state, one gets the row. It is used up before the binding is
  checked, so a wrong guess burns the state.
- **Binding.** The row's tenant, application and `link_user_id` must equal the finishing
  call's. The direct flow must name the same provider in the path and have no authorization
  request. The code flow compares the sealed request with the finishing request: both are
  `json.Marshal` of the same struct, so they are equal exactly when every field is.
- **`redirect_uri` is compared exactly** with the application's list at the start and with the
  stored one at the finish. Providers are sent the stored one.
- **Exchange.** Google: POST to the token endpoint, then the ID token is verified (RS256, `kid`
  in the cached keys, `iss`, a single `aud`, `azp`, `exp`, `iat` within 5 minutes, nonce in
  constant time, `email_verified` as the JSON `true`, `hd` in `allowed_domains`). GitHub: POST
  to the token endpoint with `Accept: application/json` (a 200 with an `error` member is a
  refusal), then `GET /user` and `GET /user/emails`; the subject is the numeric `id`, the email
  the one entry that is both `primary` and `verified`. Every call has a 10 second timeout,
  follows no redirect and reads at most 1 MiB. A refusal is a `*social.Failure` with a fixed
  `Reason`; nothing the provider sent is put in it.
- **Google's keys** are cached in the client for up to an hour. An unknown `kid` refetches
  once, and a fetch is not repeated within a minute, whether it worked or not, so a flood of
  unknown `kid` values cannot flood Google. Several sign-ins that find the same stale set
  share one fetch.
- **Finding the user.** The link `(tenant, provider, subject)` names the user. With no link, a
  tenant that has closed sign-up refuses first (`sign_up_closed`). Then an
  email that has an account is refused (`email_in_use`), and with none, sign-up must be on for
  the provider (`sign_up_off`). A sign-up creates a user with the verified email, no password
  hash and `email_verified`, then the link; if the link fails, the user is deleted again, so
  there is no user without their link. The user's own email and verification are never changed
  by a sign-in: the provider's email is stored on the link (`UseExternalIdentity` also records
  `last_used_at`).
- **A user with no password hash** is refused by the password check, which still runs a hash
  (`dummyHash`) and counts the failure, so it costs and locks like any wrong password. The
  last-sign-in-method check is `PasswordHash == "" && one link`; an OPAQUE record is a
  password hash. It counts every link, so one whose provider was turned off or removed counts
  too. Reset sets a first password and removes every link.
- **Password reset.** `removeAllLinks` deletes every link of the user, whatever the provider and
  whether or not social sign-in is on, and audits each as `user.external.unlinked` with the
  reason `password_reset`. A link that is already gone is no error. It runs where the passkeys
  are removed ([above](#passkey-sign-in)). `ForgotPassword` says it in the reset email to a
  user with a link. `ChangePassword` and an administrator's MFA reset keep the links. A link
  that is finished after the second removal can stay.
- **The wrong-password count.** `afterFirstFactor` takes the kind of first factor. Only a
  password (or OPAQUE) clears the count of wrong passwords. A social sign-in does not, with
  or without MFA, and finishing it with a code or a security key does not either; nor does a
  skip on a remembered device, whose deferred sign-in record (`Meta.pendingFactor`, used by
  `openOnDevice`) carries the first factor. `confirmPassword`
  is a password check and clears it as for any password change. Its callers are
  `ChangePassword`, `BeginTOTP`, `confirmMFA` (`RegenerateRecoveryCodes`, `DisableMFA`),
  `BeginWebAuthnRegistration`, `RemoveWebAuthnKey`, `BeginPasskeyRegistration`,
  `RemoveMyPasskey`, `StartExternalLink` and `UnlinkExternalIdentity`. A link is not a sign-in: it records no sign-in time.
- **Audit.** `user.external.signed_up`, `user.external.linked`, `user.external.unlinked` and
  `user.external.failed`. The last has the metadata `reason` and `client_id`, for every refusal
  after the state is used up and for a start that fails at a generic provider. The reasons
  come from the code (`externalFailed`, the provider `Failure`s, and the code of a refusal
  after the first factor such as `account_locked`); they are listed in [the authentication guide](../authentication.md#audit-trail).
  Nothing the provider sent is audited or logged. Administration is audited as
  `identity_provider.updated` (with the `issuer` of a generic provider) and
  `identity_provider.deleted`.
- **Throttling.** Start, finish, link start, link finish and unlink are credential endpoints:
  `access.Gate` counts them per client address in REST, GraphQL and gRPC. Listing links is not.
- **The admin sees no secret.** `IdentityProviderView` has `ClientSecretSet` and nothing else;
  the secret is sealed with the vault, tied to the tenant and provider, and opened only to
  call the provider.

#### Generic OpenID Connect providers

**New, not independently reviewed, off unless `CHABI_SOCIAL_OIDC` is set**
(`Service.OIDCProvidersEnabled`). How to use them is in the
[authentication guide](../authentication.md#a-generic-openid-connect-provider), and their limits
are in the [security model](../security.md#generic-openid-connect-providers). A record is generic
exactly when it has an issuer (`IdentityProvider.Generic`). The flow is the one above. What
differs:

- **`providerSettings`** answers `provider_not_configured` while the switch is off, and also for
  a record whose kind does not match its name (`google` with an issuer, another name without).
- **Two HTTP clients.** Google and GitHub keep the client they had. Every request for a generic
  provider goes through a guarded one (`social/egress.go`). `net.Dialer.Control` checks the
  address the socket is about to connect to with `netguard.Public`, so the check holds after
  DNS. No proxy, no redirect, TLS 1.2 or later, and one request for each connection: on a kept
  connection `net/http` logs whatever a server sends after its answer. Only
  `social.NewWithEgress` relaxes the rules, for tests. No setting does.
- **Discovery** (`social/oidc.go`). The document's `issuer` must equal the configured one byte for
  byte, and each endpoint must pass the URL rules before it is used. The cache has one entry
  for each issuer, shared by the tenants that name it: the document and the keys, each used
  for at most an hour. A failed fetch is remembered for a minute. Each entry has its own lock, and the lock of
  the map is never held during a request, so a slow issuer delays only its own callers.
- **One deadline for an exchange.** `OIDCExchange` can make four requests (document, token, keys,
  one refetch of the keys), each with the client's 10 seconds. `exchangeTimeout` (20 seconds)
  bounds them together, waits for an entry's lock included, so that the finish answers before
  the server's write timeout (30 seconds by default). A fetch that this deadline cut short is
  not remembered as a failure of the provider.
- **256 entries.** An entry without a document makes room first, so issuers that fail do not push
  out those that work. An entry in use is never dropped, so the cache can pass the bound for a
  while. A dropped entry takes its refetch limits with it.
- **The ID token** (`social/idtoken.go`). `jwt.VerifySignature` checks the signature. The claims
  are read by their exact names, not with `jwt.Verify`, which would refuse a member that has
  another type than in Chabi's own tokens.
- **Creating** checks the issuer, the number of providers and the discovery document inside the
  compare-and-swap attempt, just before the write. So a retry that turns an update into a create
  is checked too. An update makes no request. `discoverySlots` lets 2 creates of a tenant and 16
  in the process read a document at the same time, and refuses the next with `rate_limited`
  without waiting.
- **The issuer binds the state and the link.** The nonce of a sign-in is sealed for the row's ID
  and the issuer. If only the nonce does not open at the finish, the provider was replaced: the
  answer is `invalid_external_state`, and nothing is sent to the new provider. A link stores the
  issuer, and `linkedSignIn` refuses another one (`link_issuer_changed`).
- **`publicReason`** turns `provider_address_blocked` into `provider_unreachable` for the audit
  trail and the error details. Only the log has the real reason.
- **A sign-up** also needs `TrustEmailVerified` and the provider's `email_verified`, and sends
  the address an email (`notifyExternalSignUp`).

### 5.10 Webhooks

New, not independently reviewed, and off without `CHABI_WEBHOOK_KEY`. The use cases are in
`internal/service/webhooks.go`, and `internal/webhook` has the rules for a target, the signature and
the sender. [Security](../security.md#webhooks) explains what an endpoint may be and what is not
promised.

A request never waits for an endpoint. It writes one row more, and two worker loops do the rest:

```mermaid
flowchart LR
    R["A request writes<br/>an audit event"]:::part -->|"same transaction<br/>(not on MongoDB)"| O[("webhook_outbox")]:::data
    O -->|"claim up to 20 rows"| D["DispatchWebhooks<br/>matches the filters"]:::part
    D -->|"one per endpoint"| Q[("webhook_deliveries")]:::data
    Q -->|"claim for the free slots"| S["SendWebhooks<br/>signs and sends, up to 20 at a time"]:::part
    S --> T["Receiver"]:::secret
    S -->|"result"| Q

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
```

- **Two loops** run in each instance, unless `CHABI_WEBHOOK_WORKER=false`, so that a slow receiver never
  holds up the fan-out. `DispatchWebhooks` runs every second, and again at once while it finds
  work. `SendWebhooks` looks for due deliveries every second, and again whenever a send ends.
  After an error, each of them waits for its next tick.
- **A claim** gives a row to one worker for a minute: it writes a random `lease_token` and a
  `lease_until`. Every later write needs the same token. If the worker stops, the row is free again
  when the lease ends. Every store reads the candidates, then takes each one with a conditional
  update that checks again that it is free.
- **Two workers cannot double a fan-out.** A delivery's ID is a hash of the event ID and the
  endpoint ID, so the second insert finds it there.
- **The filter is evaluated in the dispatch pass,** not when the event happens. An endpoint made
  or changed in between is matched as it is then.
- **Slots.** An instance has 20 sends in flight at most, and 5 for one tenant, counting the sends that
  earlier claims began. A slot that becomes free is filled at once, first for the tenants that hold
  the fewest. A claim never asks for more than the fullest tenant it may return can still get, and it
  leaves out the others (`skipTenants`). The 20 results can be written at the same moment, on as many
  database connections.
- **A long backlog does not slow a claim.** To leave out tenants, a claim reads the 100 oldest due
  deliveries and drops theirs. If too few are left and more are due, it does the same with the 500
  oldest (`store.WebhookClaimWindows`), and then reads the oldest due ones of each endpoint of the
  other tenants, from an index that starts with the endpoint, and takes the oldest of those. The work
  grows with the number of endpoints, not with what is due or waits for later. The SQL queries have no
  condition on the due time and compare it afterwards, because MySQL might not end a scan there, and
  they order by every column of that index, because MySQL would otherwise sort the backlog. The
  memory store keeps a queue for each endpoint instead.
- **A delivery is claimed only for a free slot,** so its lease does not run while it waits. The claim
  and the read of its endpoint have 20 seconds each, and the send starts only if the lease outlasts
  it (15 seconds). Otherwise, the row waits for its next claim.
- **At shutdown** nothing new is started. A send that is cut off is not counted as an attempt. A result that
  is already known is still written, for at most 20 seconds.

A delivery:

```mermaid
stateDiagram-v2
    [*] --> Pending: dispatch, or a test event
    Pending --> Pending: a failed attempt, waits 1 min to 6 h
    Pending --> Delivered: 2xx
    Pending --> Failed: 10th failed attempt, or the endpoint is not active
    Delivered --> Pending: sent again by an administrator
    Failed --> Pending: sent again by an administrator
    Delivered --> [*]: about 7 days
    Failed --> [*]: about 30 days

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef data fill:#DCFCE7,stroke:#15803D,stroke-width:2px,color:#14171C
    classDef secret fill:#FFE4E6,stroke:#BE123C,stroke-width:2px,color:#14171C
    class Pending part
    class Delivered data
    class Failed secret
```

A result is then counted for the endpoint, in a separate write: a success clears the run of failures,
and a failure adds to it and disables the endpoint once there are 5 or more and the first is 24
hours old. A secret that cannot be opened (`secret_unreadable`) counts for the delivery only.

### 5.11 Invitations

New, not independently reviewed. [The guide](../authentication.md#invitations) says how to use them. An
invitation is one record. Its token is stored only as a hash.

**The order of the checks at acceptance** is part of the design, because a stranger may hold a token:

1. The rate limit, then the application.
2. The token: known, pending and not expired, and of the application's tenant.
3. If the roles or groups give `chabi:admin` now, the sender: the root key, or an active user of the tenant
   who holds `chabi:admin` now (`senderIsAdmin`, with `rolesOf`, so groups count).
4. The password policy, the name, the values. Then the hash.
5. The store call.

Steps 2 and 3 are one function, `openInvitation`, with one answer for every refusal
(`invalid_verification_token`). `InspectInvitation` ends after it, and both OPAQUE steps begin with it.
Nothing is written before step 5, except the audit event `invitation.refused`. Losing the right between
steps 3 and 5 is accepted.

- **`AcceptInvitation` does not call `checkSignUpOpen`.** An invitation is the way in while sign-up is
  closed.
- **Values.** `fields.check` applies the rules of a user to what the person sent. `merge` puts it over the
  values of the invitation, and `requireSignUp` looks at the result. So a required field that the
  administrator filled in passes, and one that the person clears does not. Values that are already in the
  invitation are not checked against options that got narrower.
- **Verified addresses.** `mailed` belongs to the current token: create and resend set it. `handOver` mails
  the token or returns it, never both. The new user's `email_verified` is `mailed`.
- **OPAQUE** (experimental). Every start makes a new user ID, and seals it with what the person sent in the
  `registration_id`, which is bound to the hash of the token. The rest is read from the invitation at the
  finish.

## 6. Tokens and keys

### Claims

| Claim | Access token | ID token | Meaning |
|---|:-:|:-:|---|
| `iss` | ✓ | ✓ | `CHABI_ISSUER` |
| `sub` | ✓ | ✓ | User ID. For client credentials, the client ID |
| `aud` | ✓ | ✓ | The application's client ID |
| `exp`, `iat` | ✓ | ✓ | When it expires and was issued |
| `nbf` | ✓ | – | When it becomes valid, which is the same as `iat` |
| `jti` | ✓ | ✓ | Unique ID |
| `sid` | Users only | ✓ | Session ID |
| `tid`, `client_id` | ✓ | – | Tenant ID and client ID |
| `roles`, `permissions` | If any | – | Their values when the token was issued. A user's groups count, but no claim names a group. A client-credentials token narrowed by `scope` has no `roles` |
| `scope` | Client credentials only, if any | – | The names in `permissions`, joined by spaces |
| `fields` | Users only, if any | – | New. The values of the [user fields](../user-fields.md) that the application lists, when the token was issued. Not an OpenID Connect claim |
| `email` | Users only | With the `email` scope | Email address |
| `email_verified` | – | With the `email` scope | Whether the email address is verified |
| `name` | – | With the `profile` scope | Display name, if set |
| `nonce` | – | If sent | The request's nonce |
| `auth_time` | Users only | ✓ | When the user signed in: the session's, or its shared sign-in's, auth time. A refresh does not change it |
| `amr` | Users only, if any | If any | How the user signed in, mapped from the session's `auth_methods` when the token is minted (below) |
| `cnf` | If bound to a key | – | `{"jkt": …}`: the thumbprint of the client's DPoP key ([below](#tokens-bound-to-a-key-dpop)) |
| `at_hash` | – | ✓ | Left half of the access token's hash, using the ID token's algorithm |
| `token_use` | `access` | `id` | Which kind of token it is |

A session stores Chabi's own names for how it was opened (`auth_methods`), written once.
`amrOf` maps them when a token is minted, so the mapping can change without a migration.
Chabi puts these values in `amr`, in this order and without repeats:

| Stored method | Meets the tenant's MFA rule | Adds to `amr` |
|---|:-:|---|
| `password` (checked by Chabi), `opaque` | – | `pwd` |
| `external` (Google, GitHub or a generic provider) | – | nothing |
| `totp` | ✓ | `otp`, `mfa` |
| `recovery` | ✓ | `mfa` |
| `webauthn` (security key) | ✓ | `user`, `mfa` |
| `passkey` | ✓ | `user`, `mfa` |
| `remembered` (MFA step skipped on a remembered device) | ✓ | nothing |

An unknown name adds nothing. A session whose list maps to nothing, or that has no list,
gives no `amr` claim. Introspection reads both values from the session.
`claims_supported` in the discovery document lists `amr`.

A client-credentials token (`Claims.IsMachine`: an access token with no `sid` whose `sub`,
`client_id` and only `aud` are the same) gets its `roles` and `permissions` from the roles
assigned to the application. `ClientCredentialsGrant` reads them from the database, never
from the cache, and leaves out `chabi:` and `keyora:` permissions. Introspection reads them
again and reports only what the token carries and the application still holds.

### Verifying tokens

`jwt.Verify` trusts claims **only after the signature passes**:

1. Reject tokens over 16 KiB, or without exactly three non-empty parts.
2. Decode the header. The algorithm must be supported **and** allowed.
3. Find the key for that key ID **and** algorithm.
4. Verify the signature.
5. Read the claims. Check `exp` (required) and `nbf` (if present), then `iss` and `aud`
   if an expected value was set.

`Algorithm.hash` is the **only** place that matches algorithm names to hash functions. An
algorithm that is not there cannot sign or verify anything.

### Tokens bound to a key (DPoP)

New, not independently reviewed. What clients see is in
[authentication](../authentication.md#sender-constrained-tokens-dpop), and the limits are in the
[security model](../security.md#sender-constrained-tokens-dpop).

`jwt.VerifyDPoP` shares no code path with `jwt.Verify`: ES256 is not a `jwt.Algorithm`, so a
proof never passes as a token of Chabi, nor a token as a proof. It checks, in this order: size and
form, `typ` and `alg`, the key, the signature, and only then `jti`, `htm`, `htu` and `iat`.

**One `service.DPoP` for each request.** REST builds it in `ServeHTTP` and GraphQL uses the same
one; gRPC builds it in `identifyCall`. Every `Meta` of the request shares it. A second object
would turn the request's own proof into a replay. The expected address is the issuer plus the
escaped path (or the full gRPC method name).

**Verify early, record late.** A proof is recorded once, just before a token is issued or a call
accepted, after everything it can be compared with:

| Function | What it does |
|---|---|
| `checkIssuance` | Before a sign-in step or a code is spent: refuses a missing required proof and one that does not verify. Writes nothing |
| `checkIssuanceKey` | The same, and for a bound refresh token compares the key. A refresh calls it before it looks at the size of the new token |
| `issuanceKey` | Decides the key for new tokens. With a bound refresh token it compares the key first, then records the proof. Every token is issued through it |
| `checkBinding` | For a bound access token: compares the key, then `ath`, then records the proof |

So a junk grant or another key's proof writes nothing to the database. A sign-in step finds a
*replayed* proof only when it records it, after the step is spent.

| Proof in the request | Application requires one | Refresh token bound | Result |
|---|---|---|---|
| None | No | No | A bearer token |
| None | Yes | Any | Refused, `missing` |
| None | Any | Yes | Refused, `missing` |
| Bad or replayed | Any | Any | Refused, with its reason |
| Good | Any | No, or to the same key | Bound tokens |
| Good | Any | To another key | Refused, `key_mismatch` |

The new refresh token gets the thumbprint (`dpop_jkt`) only for a public application.

### Signing keys

Each `*.pem` file in `CHABI_KEYS_DIR` holds one RSA private key, and its filename is the
key's base ID. Keys created by Chabi use a UTC time, such as `20261128T021315Z`.

- **The key whose ID sorts last signs new tokens.** The others still verify tokens.
- **The public key list (JWKS) includes each key three times**, with a different ID for
  each algorithm:

  | Algorithm | Key ID |
  |---|---|
  | RS256 | `20261128T021315Z` |
  | RS384 | `20261128T021315Z-rs384` |
  | RS512 | `20261128T021315Z-rs512` |

- Chabi and the Go packages reject a listed key ID used with another algorithm. The
  list does not depend on the algorithm settings, so changing them needs no new key.
- Chabi does not start if two key IDs clash, or if a key is shorter than 2048 bits.

With `CHABI_KEYS_ENCRYPTION_KEY` set, the files use AES-256-GCM. Each file has its own
random salt and an encryption key derived with PBKDF2-HMAC-SHA256 (600,000 iterations
for new files). The base ID is included as authenticated data, so **a renamed encrypted
file cannot be decrypted**. At startup, unencrypted files are encrypted and replaced one
at a time with an atomic rename.

### Other secrets

| Secret | Format | Stored as |
|---|---|---|
| Password | – | `pbkdf2-sha256$i=<iterations>$<salt>$<hash>` |
| Client secret | `chs_` + 256 random bits | SHA-256 |
| Refresh token | `chr_` + 256 random bits | SHA-256 |
| Authorization code | `chc_` + 256 random bits | SHA-256 |
| Email verification token | `chv_` + 256 random bits | SHA-256 |
| Password reset token | `chp_` + 256 random bits | SHA-256 |
| Authenticator app secret | 160 random bits, in base32 | AES-256-GCM, tied to its tenant, user and MFA record |
| Recovery code | 80 random bits, as `XXXX-XXXX-XXXX-XXXX` | HMAC-SHA256, tied to its user and MFA record |
| `mfa_token` | AES-256-GCM ciphertext | Not stored |
| OPAQUE `login_id` | `chl_` + 256 random bits | SHA-256; the expected MAC is stored with it, AES-256-GCM |
| OPAQUE `registration_id` | AES-256-GCM ciphertext | Not stored. For a sign-up that was finished, a SHA-256 of its record ID |
| OPAQUE record | Uploaded by the client | As uploaded; not the password |
| Social sign-in `state` | `chx_` + 256 random bits | SHA-256 |
| Social PKCE verifier, nonce and authorization request | 32 random bytes in base64url; `chn_` + 256 random bits; JSON | AES-256-GCM, tied to the state's row |
| Provider client secret | From the provider | AES-256-GCM, tied to its tenant and provider |
| Webhook signing secret | `whsec_` + 256 random bits | AES-256-GCM, tied to its endpoint |

The three MFA secrets use separate encryption and MAC keys, both derived from
`CHABI_MFA_KEY`. The OPAQUE ones use keys derived from `CHABI_OPAQUE_KEY`, and the social
sign-in ones from `CHABI_SOCIAL_KEY`. The webhook secret uses one derived from `CHABI_WEBHOOK_KEY`.
Without `CHABI_MFA_KEY`, a database copy cannot be used to check guesses at recovery codes.

A fast hash is safe for random 256-bit values, because there are too many to guess.
**Passwords are much easier to guess**, so they need the slow hash. Legacy sign-in also
stores salts and [password-equivalent verifiers](../legacy-tutorial-api.md), so a
database copy is enough to sign in as its users.

## 7. Data design

### Schema

This is the SQL schema. [MongoDB](#mongodb) stores the same information differently.
`schema_migrations`, which records the applied migrations, is not shown. Times are Unix
milliseconds. `PK` is a primary key, `FK` a foreign key and `UK` a unique column. Rules
that cover two columns are listed below.

**Tenants, accounts and access**

```mermaid
erDiagram
    tenants ||--o{ applications : ""
    tenants ||--o{ users : ""
    tenants ||--o{ roles : ""
    tenants ||--o{ permissions : ""
    tenants ||--o{ user_groups : ""
    tenants ||--o{ user_fields : ""
    tenants ||--o{ invitations : ""
    tenants ||--o{ audit_events : ""
    tenants ||--o{ legacy_credentials : ""
    tenants ||--o{ user_mfa : ""
    users ||--o{ user_roles : ""
    applications ||--o{ application_roles : ""
    roles ||--o{ application_roles : ""
    roles ||--o{ user_roles : ""
    user_groups ||--o{ user_group_roles : ""
    roles ||--o{ user_group_roles : ""
    user_groups ||--o{ user_group_members : ""
    users ||--o{ user_group_members : ""
    roles ||--o{ role_permissions : ""
    permissions ||--o{ role_permissions : ""
    users ||--o| legacy_credentials : ""
    users ||--o| user_mfa : ""

    tenants {
        text id PK
        text slug UK
        text name
        text status
        bigint created_at
        bigint updated_at
        text sso_application_id "the sign-in app, or empty"
    }
    applications {
        text id PK
        text tenant_id FK
        text name
        text type
        text client_id UK
        text client_secret_hash
        text redirect_uris "JSON"
        text allowed_origins "JSON"
        bigint access_token_ttl "seconds"
        bigint refresh_token_ttl "seconds"
        text status
        bigint created_at
        bigint updated_at
        boolean sso_enabled
        boolean track_devices
        boolean require_dpop
        text token_fields "JSON: IDs of user_fields"
    }
    users {
        text id PK
        text tenant_id FK
        text email
        text name
        text password_hash
        text status
        boolean email_verified
        integer failed_logins
        bigint locked_until "nullable"
        bigint last_login_at "nullable"
        bigint created_at
        bigint updated_at
        text fields "JSON: values by the ID of the field"
    }
    roles {
        text id PK
        text tenant_id FK
        text name
        text description
        bigint created_at
        bigint updated_at
    }
    permissions {
        text id PK
        text tenant_id FK
        text name
        text description
        bigint created_at
    }
    user_roles {
        text user_id PK, FK
        text role_id PK, FK
        bigint created_at
    }
    application_roles {
        text application_id PK, FK
        text role_id PK, FK
        bigint created_at
    }
    user_fields {
        text id PK
        text tenant_id FK
        text name
        text label
        text type
        text options "JSON"
        integer max_length
        text edit "user or admin"
        boolean visible_to_user
        boolean required_at_sign_up
        bigint created_at
        bigint updated_at
    }
    invitations {
        text id PK
        text tenant_id FK
        text email
        text name
        text token_hash UK
        text open_key "the email while pending, then the ID; unique in the tenant"
        text role_ids "JSON"
        text group_ids "JSON"
        text fields "JSON: values by the ID of the field"
        text status "pending, accepted or revoked"
        text invited_by_type "root or user"
        text invited_by
        boolean mailed
        text user_id "empty until accepted"
        bigint expires_at
        bigint created_at
        bigint updated_at
        bigint closed_at "nullable"
        bigint delete_at
    }
    user_groups {
        text id PK
        text tenant_id FK
        text name
        text description
        bigint created_at
        bigint updated_at
    }
    user_group_roles {
        text group_id PK, FK
        text role_id PK, FK
        bigint created_at
    }
    user_group_members {
        text group_id PK, FK
        text user_id PK, FK
        bigint created_at
    }
    role_permissions {
        text role_id PK, FK
        text permission_id PK, FK
    }
    audit_events {
        text id PK
        text tenant_id FK
        text type
        text actor_type
        text actor_id
        text target_id
        text ip
        text user_agent
        text request_id
        text metadata "JSON"
        bigint created_at
    }
    legacy_credentials {
        text user_id PK, FK
        text tenant_id FK
        text username
        text salt
        text verifier
        bigint created_at
    }
    user_mfa {
        text user_id PK, FK
        text tenant_id FK
        text id
        bigint version
        text totp_secret "encrypted"
        bigint last_step
        text recovery_hashes "JSON"
        bigint failures
        bigint locked_until "nullable"
        bigint tokens_spent_through "mfa_tokens up to this number are spent"
        bigint created_at
        bigint confirmed_at "nullable: MFA is off"
    }
```

**Sessions and single-use tokens.** The columns of `tenants`, `users` and `applications`
are in the first diagram.

```mermaid
erDiagram
    tenants ||--o{ sessions : ""
    tenants ||--o{ authorization_codes : ""
    tenants ||--o{ verification_tokens : ""
    users ||--o{ sessions : ""
    applications ||--o{ sessions : ""
    sessions ||--o{ refresh_tokens : ""
    sessions ||--o{ authorization_codes : ""
    users ||--o{ authorization_codes : ""
    applications ||--o{ authorization_codes : ""
    users ||--o{ verification_tokens : ""
    tenants ||--o{ sso_sessions : ""
    users ||--o{ sso_sessions : ""
    applications ||--o{ sso_sessions : "sign-in app"

    sso_sessions {
        text id PK
        text tenant_id FK
        text user_id FK
        text application_id FK
        text token_hash UK
        text security_stamp
        bigint auth_time
        bigint created_at
        bigint last_used_at
        bigint expires_at
        bigint ended_at "nullable"
    }
    sessions {
        text id PK
        text tenant_id FK
        text user_id FK
        text application_id FK
        text ip
        text user_agent
        bigint created_at
        bigint last_used_at
        bigint expires_at
        bigint revoked_at "nullable"
        text sso_session_id "not a foreign key, or empty"
        bigint auth_time "nullable: created_at"
    }
    refresh_tokens {
        text id PK
        text session_id FK
        text token_hash UK
        bigint created_at
        bigint expires_at
        bigint used_at "nullable"
        text dpop_jkt "key thumbprint, or empty"
    }
    authorization_codes {
        text id PK
        text code_hash UK
        text tenant_id FK
        text application_id FK
        text user_id FK
        text session_id FK
        text redirect_uri
        text code_challenge
        text scope
        text nonce
        bigint created_at
        bigint expires_at
        bigint used_at "nullable"
    }
    verification_tokens {
        text id PK
        text tenant_id FK
        text user_id FK
        text purpose
        text token_hash UK
        bigint created_at
        bigint expires_at
        bigint used_at "nullable"
    }
```

**Within each tenant, these are unique:** application, role, permission and group names, user
email addresses, and legacy usernames.

**Every foreign key deletes related rows automatically** (`ON DELETE CASCADE`). Audit
events do not have foreign keys to the people or items they mention, so they remain
after those are deleted.

**Single sign-on is stored, its rules are in the service and its API exists, but it is not
ready to use** (stages 1 to 3 of its design; REST, GraphQL and gRPC serve it). A shared sign-in
(`sso_sessions`) lets a user who has signed in once open sessions in other applications of
the tenant. Only the SHA-256 hash of its token is stored, and it is never cached.

- `sessions.sso_session_id` is the shared sign-in that opened the session. It is
  **deliberately not a foreign key: if the shared sign-in is missing, the session counts
  as ended.** So deleting the sign-in app, which deletes its shared sign-ins, ends the
  sessions they opened in other apps.
- Once a shared sign-in has ended, nothing can make it work again. If it has only expired,
  the sessions it opened still work.
- `sessions.auth_time` is null on sessions saved by an older server, and stores read it as
  `created_at`.
- `tenants.sso_application_id` and `applications.sso_enabled` are not foreign keys either.
  They have their own write methods, so an edit that read the record earlier cannot undo
  them.
- **Cleanup deletes a shared sign-in only if it expired before the cutoff and no session
  links to it,** even a revoked one. Sessions are deleted first, so one run deletes both.
  The SQL stores use one `DELETE … AND NOT EXISTS (…)`: a renewal that holds the row's lock
  makes it wait, and it then sees the new expiry.

The rules (stage 2, `internal/service/sso*.go`):

- **Ending:** every end marks the shared sign-ins as ended first, then revokes the
  sessions opened from them. A shared logout ends one. A password reset or change
  (including OPAQUE), MFA turned on or off (by the user or an administrator), disabling
  the user, and the administrator's `EndUserSSO` end all of the user's. Changing,
  clearing, deleting or disabling the sign-in app, or suspending the tenant, ends all of
  the tenant's. A password reset or a disabled user also revokes every other session, and
  a password change or MFA turned on every other session except the caller's.
- **The caller's session is kept** by detaching it (`DetachSession`) before the end, with
  its shared sign-in checked before and after; if either check finds it ended, or the
  detach fails, the session is revoked instead.
- **If an end fails,** the change is still made and `sso.ended` is audited with
  `incomplete=true`. The error is returned, except when MFA is turned on: then the user gets the
  recovery codes, and the failure is only logged and audited. The security stamp (user ID,
  password hash and confirmed MFA record ID) still refuses the shared sign-in after a password or
  MFA change. After a password change or reset, MFA turned on or a disabled user, the sessions
  already opened from it are still revoked, in a separate step. After MFA turned off, they stay
  open. The administrator's call, or saving a disabled user again, finishes it. Two events of the
  tenant differ:
  - Setting or clearing the sign-in app is audited as `tenant.sso_application.changed`, not as
    `sso.ended`, and nothing marks it as incomplete. The caller gets the error and repeats the call.
  - Deleting the sign-in app stops **before** the delete if the shared sign-ins cannot be ended. If
    only the revoking fails, the application is gone, `sso.ended` has `incomplete=true`, and setting
    or clearing the tenant's sign-in app finishes it.
- **The checks after saving the session** (the shared sign-in, the tenant and its
  sign-in app, the user, then the target application) revoke the new session and return
  no code if any fails. If a check shows that the shared sign-in can no longer be used, it is
  ended too (`sso.ended` with the reason `sign_in_check_failed`), after a sign-in and after a use.
  Otherwise, after a **use** of an existing `sso_token`, nothing else ends: not after a read that
  fails, nor after a change to the target application (single sign-on turned off, disabled, a
  redirect URI removed or not `https`).
- **A sign-in that cannot deliver its new `sso_token` ends the shared sign-in,** with every
  session opened from it (`ssoUndelivered`; `sso.ended` with the reason `sign_in_not_finished`).
  This is any failure after the shared sign-in was created or its token replaced. Nobody has the
  new token, so no later logout could end it. If the failure is a check above that ends the shared
  sign-in anyway, the reason is `sign_in_check_failed`.
  - A renewal that answers with an error counts as a replaced token, because Chabi cannot know. The
    exception is a conflict: then another request renewed or ended the shared sign-in first.
  - The renewal and this ending go on if the caller has gone (`ssoFinish`). The store calls of each
    have 10 seconds, and the audit event has its own limit. A request that is already cancelled
    starts no renewal.
  - If the ending fails, the caller gets that error, and `sso.ended` has `incomplete=true`.
  - Some cases stay open, such as a crash or an answer lost on the network. They are in the
    [threat model](sso-threat-model.md#a-new-token-that-is-lost).
- **The service can tell** whether a session came from a shared sign-in
  (`Session.FromSharedSignIn`), never which one: `sso_session_id` and `auth_time` stay
  out of the JSON. The APIs show it as `from_shared_sign_in` (GraphQL `fromSharedSignIn`),
  always present, in the administrator's and the user's own session lists.
- **Known limits:**
  - Sessions opened through single sign-on ignore device tokens: they open on no device,
    and a remembered device never skips MFA on that path. The call comes from the sign-in
    app's server, so a relayed device token would prove nothing.
  - Single sign-on accepts only email and password, or `mfa_code` with an `mfa_token` or an
    `enrollment_token`, and only a token from an email and password first step (not from a
    social or OPAQUE sign-in at the sign-in app). A user whose only second step is a security
    key cannot sign in through it.
  - Setting the tenant's sign-in app again to the same application ends every shared
    sign-in, but a sign-in that read the tenant before and stores its new shared sign-in
    after that end would not see it in the sign-in app. So a new shared sign-in also
    needs the tenant's `updated_at` to be unchanged since the sign-in read it; any other
    change to the tenant at that moment refuses that sign-in too (`login_required`).
    `updated_at` is stored to the millisecond, so a change within the same millisecond as
    the tenant's previous one is not seen.
  - A password sign-in through the sign-in app whose password check finished before an
    administrator's `EndUserSSO` can still start a new shared sign-in after it: the call
    ends what exists, and changes nothing that sign-in relies on.

**The API (stage 3).** The tenant's sign-in app calls these from its server, with its client
secret in HTTP Basic or in the body (`sign_in_client_id` and `sign_in_client_secret`), never
in the URL:

- `POST /api/v1/sso/authorize` takes the fields of `/oauth/authorize` (except the OPAQUE,
  external, WebAuthn and device fields) plus `sso_token`; the body's `client_id` is the
  target application. It answers with `code`, `state`, `redirect_uri`, `redirect_to`,
  `expires_in`, `iss`, `auth_time`, `sso_expires_at` and, only after a sign-in,
  `sso_token` and, after an enrolment, `recovery_codes`. When MFA is needed it gives
  `mfa_required` with an `mfa_token`, or `mfa_enrollment_required` with an `enrollment_token`, as
  `/oauth/authorize` does. Errors keep the service's codes (`login_required`,
  `account_selection_required`, `consent_required`, `sso_not_allowed`,
  `origin_not_allowed`, `invalid_client`, `invalid_request`), the same in all three
  transports. `login_required`, `account_selection_required` and `consent_required` also carry
  `redirect_to` in their details (`ssoPromptError`): the redirect URI with `error`, `iss` and,
  if there was one, `state`. It is added only after `ssoTarget` has accepted the application and
  its redirect URI.
- **`prompt` and `max_age`:** `prompt=none` with a usable `sso_token` returns a code. With a
  sign-in it answers `login_required` before any password is checked. A shared sign-in older than
  `max_age` answers `login_required`, also with `prompt=none`.
- `POST /api/v1/sso/logout` ends one shared sign-in (204).
- `PUT /api/v1/tenants/{tenant_id}/sso-application` (root key only) sets or clears the
  sign-in app. `PUT .../applications/{id}/sso` turns single sign-on on or off for an
  application, and `DELETE .../users/{id}/sso-sessions` ends a user's shared sign-ins
  (tenant administrator; 204 each).
- GraphQL has the mutations `ssoAuthorize`, `ssoLogout`, `setTenantSSOApplication`,
  `setApplicationSSO` and `endUserSSO`. gRPC has `SSOService.Authorize` and `Logout` and
  the admin RPCs `SetTenantSSOApplication`, `SetApplicationSSO` and `EndUserSSO`.
- **Checks made once for all three transports:** the sign-in app's ID and secret are
  checked against the database, never the cache. A request with an `Origin` header is
  refused with `origin_not_allowed` before any credential is checked. The two sign-in
  calls spend the same per-address budget as `/api/v1/auth/` and `/api/v1/oauth/`.
  Secrets and `sso_token` are never logged, audited or echoed back.

**The tenant's MFA rule.** `ssoUse` runs `checkSessionPolicy` before anything is opened. A shared
sign-in without a second factor answers `login_required` while the rule covers its user, also with
`prompt=none`, and does not end. The rule is checked again at every check of a session, so a code
that was created while the rule was being turned on cannot be exchanged. A sign-in then asks for the
second step or for [enrolment](#tenant-policy). Enrolment ends the old shared sign-in and starts a new
one with a new `sso_token`.

**Still open:** the independent review, mobile examples and checks on real devices. Until the owner
decides after the review, single sign-on stays marked **not ready**. For the reviewer, the
[threat model](sso-threat-model.md) lists the threats and what is accepted, and the
[review checklist](sso-review-checklist.md) lists each rule with its test.

**OPAQUE sign-in (experimental)** adds two tables (migration `0007_opaque` on PostgreSQL and
SQLite, `0004_opaque` on MySQL). See [OPAQUE sign-in](#57-opaque-sign-in-experimental).

```mermaid
erDiagram
    users ||--o| opaque_records : ""
    tenants ||--o{ opaque_records : ""
    tenants ||--o{ opaque_logins : ""

    opaque_records {
        text user_id PK, FK
        text tenant_id FK
        text id "the record ID"
        int suite
        text record "standard base64"
        bigint created_at
    }
    opaque_logins {
        text id PK "SHA-256 of the login_id"
        text tenant_id FK
        text user_id "not a foreign key, or empty"
        text application_id "not a foreign key"
        text record_id "empty for a fake sign-in"
        text state "sealed"
        bigint expires_at
        bigint used_at "nullable"
    }
```

- A user has at most one record. The user's `password_hash` names it (`opaque$<id>`), and
  `SetOPAQUERecord` changes both in one transaction.
- `opaque_logins.user_id` and `record_id` are deliberately not foreign keys: a fake sign-in
  has no record, and no user when the email has no account, and a sign-in that outlives
  its user only expires. Cleanup deletes expired sign-ins, used or not.

**Passkeys** (new) add a `passkeys` table and a `user_handle` column on `webauthn_challenges`
(migration `0012_passkeys` on PostgreSQL and SQLite, `0009_passkeys` on MySQL). A passkey
belongs to a user, not to an MFA record, and is deleted with its user. The challenges are
the ones of security keys, with the kinds `passkey_register` and `passkey_login`. See
[Passkey sign-in](#passkey-sign-in).

```mermaid
erDiagram
    users ||--o{ passkeys : ""
    tenants ||--o{ passkeys : ""

    passkeys {
        text id PK
        text tenant_id FK
        text user_id FK
        text rp_id
        text credential_id "base64url, no padding; unique with rp_id"
        text public_key "standard base64"
        text aaguid "for display only"
        text user_handle "base64url; one for each user"
        bigint sign_count
        text transports
        bool backup_eligible
        bool backup_state
        text name
        bigint created_at
        bigint last_used_at "nullable"
    }
```

**Security keys (WebAuthn)** (new) add two columns to `applications` (`webauthn_rp_id`, empty
when off, and `webauthn_origins`, a JSON list) and two tables (migration `0008_webauthn` on
PostgreSQL and SQLite, `0005_webauthn` on MySQL). See
[Security keys](#58-security-keys-webauthn).

```mermaid
erDiagram
    user_mfa ||--o{ webauthn_credentials : ""
    users ||--o{ webauthn_credentials : ""
    tenants ||--o{ webauthn_credentials : ""
    tenants ||--o{ webauthn_challenges : ""

    webauthn_credentials {
        text id PK
        text tenant_id FK
        text user_id FK
        text mfa_id FK "the MFA record; deleted with it"
        text rp_id
        text credential_id "base64url, no padding"
        text public_key "standard base64"
        text aaguid "for display only"
        bigint sign_count
        text transports
        bool backup_eligible
        bool backup_state
        text name
        bigint created_at
        bigint last_used_at "nullable"
    }
    webauthn_challenges {
        text id PK
        text tenant_id FK
        text user_id "not a foreign key"
        text application_id "not a foreign key"
        text mfa_id "not a foreign key"
        text kind "register or login"
        text challenge
        bigint expires_at
        bigint used_at "nullable"
    }
```

- `(rp_id, credential_id)` is unique, whichever tenant holds it: the same authenticator
  cannot be registered twice for one relying party. It can exist under two relying parties.
- `user_mfa.id` gets a unique index too, so that a key can have a foreign key to it.
- Challenges are not foreign keys to anything but the tenant: one lives 5 minutes and only
  expires. Cleanup deletes expired ones, and only those.

**Known devices** add a table and three columns (migration `0009_devices` on PostgreSQL
and SQLite, `0006_devices` on MySQL): `applications.track_devices` (false, the default, is
off), `tenants.mfa_remember_days` (0 is off) and `sessions.device_id` (empty for sessions
saved before it or opened by an application that does not track devices). See
[known devices](../authentication.md#known-devices).

```mermaid
erDiagram
    tenants ||--o{ devices : ""
    users ||--o{ devices : ""

    devices {
        text id PK
        text tenant_id FK
        text user_id FK
        text name
        text token_hash UK "SHA-256 of the device token"
        bigint created_at
        bigint last_seen_at
        text last_ip
        text user_agent
        bigint trusted_until "nullable"
        text trust_stamp "HMAC; empty when not remembered"
    }
```

- `sessions.device_id` is deliberately not a foreign key. Removing a device revokes its
  sessions rather than deleting them. `CreateSession` stores the session and then checks
  that the device still belongs to the session's user; if not, it deletes the session
  and returns `ErrNotFound`. `DeleteDevice` deletes the device and then revokes the
  sessions on it, so a session created at the same moment is caught by one of the two.
  The service retries the session (never the authorization code) once, on a new
  device, if `GetDevice` confirms the device is gone, unless the sign-in skipped MFA
  on that device; that one answers `mfa_required` instead.
- `TouchDevice` never moves `last_seen_at` back. `ClearDeviceTrust` returns how many
  devices were remembered, and `DeleteDevice` how many sessions it revoked.

**Sign in with Google or GitHub** (new) adds three tables (migration `0010_social` on PostgreSQL
and SQLite, `0007_social` on MySQL). Migration `0016_oidc_providers` (`0013_oidc_providers` on
MySQL) adds the columns for generic providers, all with defaults. See [Sign in with Google or GitHub](#59-sign-in-with-google-or-github).

```mermaid
erDiagram
    tenants ||--o{ identity_providers : ""
    tenants ||--o{ external_identities : ""
    users ||--o{ external_identities : ""
    tenants ||--o{ external_logins : ""

    identity_providers {
        text tenant_id PK,FK
        text provider PK "google, github or a generic provider's name"
        text client_id
        text client_secret "sealed"
        text allowed_domains "JSON list"
        bool enabled
        bool allow_sign_up
        text issuer "empty for google and github"
        text scopes "JSON list"
        text claim_mapping "JSON object"
        bool trust_email_verified
        text display_name
        bigint created_at
        bigint updated_at
    }
    external_identities {
        text id PK
        text tenant_id FK
        text user_id FK
        text provider
        text subject "the provider's identifier, never the email"
        text email "the provider's, when last used"
        text issuer "the generic provider's, when linked"
        bigint created_at
        bigint last_used_at "nullable"
    }
    external_logins {
        text id PK "SHA-256 of the state"
        text tenant_id FK
        text application_id "not a foreign key"
        text provider
        text redirect_uri
        text verifier "sealed"
        text nonce "sealed"
        text link_user_id "empty for a sign-in; not a foreign key"
        text authorize_request "sealed; empty for the direct flow"
        bigint expires_at
        bigint used_at "nullable"
    }
```

- `external_identities` is unique on `(tenant_id, provider, subject)`, so a provider account
  links to one user, and on `(tenant_id, user_id, provider)`, so a user has one account per
  provider. Rows go with their user and tenant.
- `external_logins` rows are not foreign keys to anything but the tenant: one lives 10 minutes
  and only expires. Cleanup deletes expired ones, used or not.
- A provider's configuration is replaced as a whole by `PutIdentityProvider`; `created_at` of an
  existing one stays.

**Webhooks**

```mermaid
erDiagram
    tenants |o--o{ webhook_endpoints : ""
    webhook_endpoints ||--o{ webhook_deliveries : ""

    webhook_endpoints {
        text id PK
        text tenant_id FK "nullable: a server-wide endpoint"
        text url
        text description
        text event_types "JSON list"
        text secret "sealed"
        text previous_secret "sealed, or empty"
        bigint previous_secret_until "nullable"
        text status "active or disabled"
        text disabled_reason "admin, failures or empty"
        int consecutive_failures
        bigint failing_since "nullable"
        bigint last_success_at "nullable"
        bigint last_failure_at "nullable"
        bigint created_at
        bigint updated_at
    }
    webhook_outbox {
        text id PK "the audit event's ID"
        text tenant_id "not a foreign key"
        text type
        text payload "the event, as the export has it"
        text lease_token
        bigint lease_until
        bigint created_at
        bigint expires_at
    }
    webhook_deliveries {
        text id PK
        text endpoint_id FK
        text tenant_id "nullable; not a foreign key"
        text event_id
        text event_type
        text payload "a copy of the event"
        text state "pending, delivered or failed"
        int attempts
        bigint next_attempt_at
        text lease_token
        bigint lease_until
        int last_status "0 if no answer"
        text last_error "one of a few fixed words"
        bigint created_at
        bigint finished_at "nullable"
        bigint expires_at
    }
```

- The tables come with migration `0017_webhooks` on PostgreSQL and SQLite and `0014_webhooks` on
  MySQL. An instance on the previous version ignores them, so the events it writes have no outbox
  row and give no webhook. Migration `0023_webhook_claims` (`0020_webhook_claims` on MySQL) adds
  `idx_webhook_deliveries_endpoint_due`. Without it, a claim behind a long backlog is slow, and on MySQL
  it fails, because the query names the index.
- Cleanup deletes the outbox rows and deliveries that have passed `expires_at`. An outbox row or a
  pending delivery lasts about 7 days.

| Index | Columns |
|---|---|
| `idx_users_tenant_created` | `users (tenant_id, created_at)` |
| `idx_user_roles_role` | `user_roles (role_id)` |
| `idx_application_roles_role` | `application_roles (role_id)` |
| `idx_user_group_roles_role`, `idx_user_group_members_user` | `user_group_roles (role_id)`, `user_group_members (user_id)` |
| `idx_invitations_list`, `idx_invitations_delete`, `idx_invitations_expiry` | `invitations (tenant_id, created_at, id)`, `(delete_at)`, `(status, expires_at)` |
| `idx_sessions_user`, `idx_sessions_expires` | `sessions (tenant_id, user_id)`, `(expires_at)` |
| `idx_sessions_sso` | `sessions (sso_session_id)` |
| `idx_sso_sessions_user`, `idx_sso_sessions_application`, `idx_sso_sessions_expires` | `sso_sessions (tenant_id, user_id)`, `(application_id)`, `(expires_at)` |
| `idx_refresh_tokens_session`, `idx_refresh_tokens_expires` | `refresh_tokens (session_id)`, `(expires_at)` |
| `idx_verification_tokens_expires` | `verification_tokens (expires_at)` |
| `idx_authorization_codes_expires` | `authorization_codes (expires_at)` |
| `idx_opaque_logins_expires` | `opaque_logins (expires_at)` |
| `idx_user_mfa_id` | `user_mfa (id)`, unique |
| `idx_external_logins_expires` | `external_logins (expires_at)` |
| `idx_webauthn_credentials_user`, `idx_webauthn_challenges_expires` | `webauthn_credentials (tenant_id, user_id)`, `webauthn_challenges (expires_at)` |
| `idx_passkeys_user` | `passkeys (tenant_id, user_id)` |
| `idx_dpop_proofs_expires` | `dpop_proofs (expires_at)` |
| `idx_sessions_device` | `sessions (device_id)` |
| `idx_devices_user` | `devices (tenant_id, user_id)` |
| `idx_audit_tenant_created`, `idx_audit_tenant_type` | `audit_events (tenant_id, created_at)`, `(tenant_id, type)` |
| `idx_webhook_endpoints_tenant` | `webhook_endpoints (tenant_id, created_at)` |
| `idx_webhook_outbox_created`, `idx_webhook_outbox_expires` | `webhook_outbox (created_at)`, `(expires_at)` |
| `idx_webhook_deliveries_due`, `idx_webhook_deliveries_endpoint`, `idx_webhook_deliveries_expires` | `webhook_deliveries (state, next_attempt_at)`, `(endpoint_id, created_at)`, `(expires_at)` |
| `idx_webhook_deliveries_endpoint_due` | `webhook_deliveries (endpoint_id, state, next_attempt_at, id)` |

Primary keys and unique rules have indexes too.

**Tenant policy** adds six columns, each with a default, so a server on the previous
version keeps working against the new schema (migration `0014_tenant_policy` on
PostgreSQL and SQLite, `0011_tenant_policy` on MySQL, one `ALTER TABLE` per column):
`tenants.mfa_required` (`off`), `tenants.password_min_length`,
`tenants.max_failed_logins` and `tenants.lockout_seconds` (0 follows the server), and
`sessions.auth_methods` and `sso_sessions.auth_methods` (the methods, separated by spaces;
empty for sessions saved before it). Stores read an empty `mfa_required` as `off`. On
MongoDB the same fields are on the tenant, session and shared sign-in documents, with no
index; documents written before them read as `off`, 0 and an empty list. A session opened
from a shared sign-in copies its list, and renewing a shared sign-in replaces it with
`auth_time`. An instance on the previous version ignores the columns and does not enforce
the policy, so a tenant should turn a rule on only after every instance runs this version.

**The sign-up setting** (new, not independently reviewed) adds one column with a default,
`tenants.sign_up` (`open`; migration `0022_sign_up` on PostgreSQL and SQLite, `0019_sign_up` on
MySQL). Stores read an empty value, or a MongoDB document without the field, as `open`. The
cached tenant record is kind `tenant:5`. An instance on the previous version ignores the
setting and keeps sign-up open, so a tenant should close sign-up only after every instance
runs this version.

**Roles for machine clients** add one table, `application_roles`, with the foreign keys and
cascades of `user_roles` (migration `0015_application_roles` on PostgreSQL and SQLite,
`0012_application_roles` on MySQL). On MongoDB each application document has a `roles` list
of `{role_id, created_at}`, indexed by `roles.role_id`; a document written before has no
list and reads as no roles. The cached application record does not hold roles.

**Groups** (new, not independently reviewed) add three tables: `user_groups`, `user_group_roles`
and `user_group_members` (migration `0019_groups` on PostgreSQL and SQLite, `0016_groups` on
MySQL). They are not called `groups` because that is a reserved word in MySQL. `updated_at`, and
so the `ETag`, covers the name and description only, not the roles and members.

`ListEffectiveUserRoles` returns each role of a user once, with its permissions, whether it is
assigned directly, and the user's groups that have it. `rolesOf` (tokens, introspection, Chabi's
own API, the profile and the MFA rule) and `EffectivePermissions` both use it. The SQL stores read
the direct and the group roles in one query, and the permissions in a second. An instance on the
previous version does not read the tables, so it leaves group roles out of everything it answers.
Nothing about groups is cached.

**These reads are not one snapshot, on any database.** If an administrator changes something in
between, one answer can mix the state before and after: a user who is taken out of a group just
before one of its roles gets another permission can still be given that permission. A token made
from such an answer keeps it until it expires. The next refresh reads everything again. The SQL
stores have one such gap, between their two queries, and MongoDB has up to three.

**Tokens bound to a key** (new, not independently reviewed) add two columns with defaults,
`applications.require_dpop` (false) and `refresh_tokens.dpop_jkt` (empty: not bound), and the
table `dpop_proofs` (migration `0018_dpop` on PostgreSQL and SQLite, `0015_dpop` on MySQL). It
holds the proofs that were used, and the OPAQUE sign-ups (experimental, off by default) that were
finished:

| Column | Content |
|---|---|
| `id` (primary key) | SHA-256 of the key's thumbprint and the proof's `jti`. The thumbprint is part of it, so one client cannot use up another's `jti`. For an OPAQUE sign-up, SHA-256 of a fixed word and the record ID, which can never be the ID of a proof |
| `expires_at` | 70 seconds after the proof was recorded: its longest age plus the clock tolerance. For an OPAQUE sign-up, when its `registration_id` expires |

It has no foreign keys. Cleanup keeps a record for a day after it expires. On MongoDB,
`dpop_proofs` is a collection with an index on `expires_at`, and the two fields read as false and
empty when missing. Proofs are never
cached.

**User fields** (new, not independently reviewed) add the table `user_fields`, with a tenant's
declarations, and two columns: `users.fields`, a JSON object of values by the ID of the declaration,
and `applications.token_fields`, a JSON list of such IDs (migration `0020_user_fields` on PostgreSQL
and SQLite, `0017_user_fields` on MySQL, where `users.fields` can be `NULL`, which means none).

- **Every read ignores an ID whose declaration is gone.** So deleting a field needs no pass over the
  users: `updateUser`, which serves the user's own profile update and an administrator's update, drops the
  old value. Other writes of the user, such as a new password, keep it. A new field of the same
  name has another ID and starts empty.
- **Declarations are always read from the main store,** and before a user is created or updated, so there
  a read that fails cannot follow the write. An unlock reads them after it.
- **A value is stored in one canonical form** and checked against its field's type when it is read.
  See [damaged values](../user-fields.md#damaged-stored-values).
- **The cached application record is kind `application:6`,** as it has `token_fields`. An instance on
  the previous version uses another kind, so neither reads or clears the other's copies: during a rolling
  upgrade, a change can take up to `CHABI_CACHE_TTL` to reach instances on the other version.

An instance on the previous version does not see the columns and does not change them.

**Invitations** (new, not independently reviewed) add the table `invitations` (migration
`0021_invitations` on PostgreSQL and SQLite, `0018_invitations` on MySQL). An instance on the previous
version does not notice it.

- **One open invitation for each address.** `open_key` is the address while the invitation is pending, and
  its own ID once it is closed. An ID has no `@`, so `UNIQUE (tenant_id, open_key)` is enough, without a
  partial index.
- **`expired` is not stored.** It is worked out from `expires_at`. An expired invitation keeps its
  `open_key` until it is replaced, revoked or deleted.
- **`user_id` and `invited_by` are no foreign keys,** and the roles and groups are lists of IDs, because the
  record outlives all of them. It goes with its tenant.
- **Clean-up.** `PurgeInvitations` runs with the hourly clean-up. It deletes what is past `delete_at`, 30
  days after closing or expiry, and clears `fields` of what has expired. Reads leave these out before that.

### Atomic operations

The database decides these in a single update, so two instances can never both win. This
is how the SQL stores do it:

| Method | How |
|---|---|
| `ConsumeRefreshToken` | `UPDATE … SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`. If no row changes and the token exists, it was already used |
| `ConsumeAuthorizationCode` | The same, using `code_hash` |
| `UseDPoPProof` | A plain `INSERT`. The primary key lets one of several calls with one ID succeed; the others return `ErrConflict`, also for an expired record |
| `ConsumeVerificationToken` | Also checks the purpose and expiry in the `WHERE` clause |
| `IncrementFailedLogins` | `UPDATE … SET failed_logins = failed_logins + 1 … RETURNING failed_logins` |
| `RevokeSession` | `SET revoked_at = COALESCE(revoked_at, ?)`, which keeps the first time |
| `CreateMFA` | The primary key allows one record for each user, and the user must be in the tenant |
| `UpdateMFA`, `DeleteMFA` | The `WHERE` clause needs the same user, tenant, ID and version. An update adds 1 to the version. If no row matches, they return `ErrConflict` |
| `CreateSSOSession` | `INSERT … SELECT` from the user joined with the application, so it inserts nothing unless both are in the tenant |
| `TouchSSOSession` | Needs the ID, tenant and token hash, and `ended_at IS NULL`. `last_used_at = CASE WHEN last_used_at > ? THEN last_used_at ELSE ? END`, so it never moves back |
| `RenewSSOSession` | Needs the ID, tenant, user, sign-in app and old token hash, and `ended_at IS NULL`. Of two renewals at once, only one matches |
| `EndSSOSessions`, `RevokeSSOSessions` | `ended_at IS NULL` or `revoked_at IS NULL` keeps the first time. The filter must set exactly one of ID, user or the whole tenant. Revoking matches only sessions with a link. Callers end the shared sign-ins first |
| `DetachSession` | Needs all four IDs, a session that is not revoked or expired, and a non-empty link. The caller checks the shared sign-in before and after |
| `ConsumeOPAQUELogin` | `UPDATE … SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`. A used or expired sign-in is not found |
| `SetOPAQUERecord` | One transaction: set the user's `password_hash` to the marker, then replace their record |
| `CreateGroup`, `AssignGroupRole`, `AddGroupMember` | One transaction: lock the row that the limit belongs to (the tenant, the group, the user), count, then insert. The lock is `UPDATE … SET updated_at = updated_at`, which changes nothing and which all three databases have. It is the first statement, because on MySQL a read before it would fix an older snapshot for the count. An entry that is there already is a success, also at the limit |
| `CreateInvitation` | One transaction: close the pending invitation for the address as revoked, then insert. On a conflict it starts again, at most 3 times, then returns `ErrConflict` |
| `ResendInvitation`, `RevokeInvitation` | One `UPDATE … WHERE … AND status = 'pending'`. A resend also needs the old token hash, so of two at once only one matches |
| `AcceptInvitation` | One transaction. First `UPDATE … SET status = 'accepted' … WHERE id = ? AND tenant_id = ? AND email = ? AND token_hash = ? AND status = 'pending' AND expires_at > ?`, whose row lock makes others wait. Then the user, their roles and groups, and the OPAQUE record. Deleted roles and groups are skipped; if one is deleted meanwhile, it starts again |
| `ClaimWebhookEvents`, `ClaimWebhookDeliveries` | Read the candidates, then `UPDATE … SET lease_token = ?, lease_until = ? WHERE id = ? AND lease_until < ?` for each, and for a delivery also that it is pending and due. A row that another worker took no longer matches |
| `FanOutWebhookEvent` | One transaction: delete the outbox row that holds the token, then insert the deliveries, skipping an ID that is there |
| `FinishWebhookAttempt` | Needs the token and `state = 'pending'`, and clears the lease |
| `RecordWebhookResult` | `consecutive_failures = consecutive_failures + 1`, then an update that disables the endpoint only if it is active and qualifies. Only one caller's update matches |

After a consume method's `UPDATE`, it reads the row with a separate query. MongoDB uses
one conditional update of one record, and the memory store uses a lock, for the same
result.

**The locks of groups are short, but on MySQL more requests wait for them.** There, inserting a row
with a foreign key needs a shared lock on the row it points to. So while `CreateGroup` holds the
tenant's row, every insert that names this tenant waits: users, sessions and audit events among
them, and with them sign-ins. In the same way, `AssignGroupRole` holds the group's row and
`AddGroupMember` the user's. The lock ends with the transaction, after a count and an insert. On
PostgreSQL such inserts do not wait, because the update changes no key column. SQLite has one
writer at a time in any case.

In the SQL stores, `SetRolePermissions` uses a transaction, and so do the three writes of groups
above and writing an audit event with its outbox row when webhooks are on. So do migrations, as far
as each [database allows](#database-differences). **Most use cases that write more than once do
not.** For example, if creating a tenant fails partway through, the tenant can exist without its
admin permission, role or the link between them.

### Database differences

These are the SQL databases. [MongoDB](#mongodb) has its own section.

| | PostgreSQL | MySQL | SQLite |
|---|---|---|---|
| Placeholders | `?` is changed to `$1`, `$2`, … | `?` | `?` |
| Migration files | `migrations/` | `migrations_mysql/` | `migrations/` |
| Migration lock | `pg_advisory_xact_lock` | `GET_LOCK` on one connection, with a name for each database | Write transactions start with `BEGIN IMMEDIATE` (`_txlock=immediate`) |
| If a migration fails | Everything is rolled back | Finished schema changes stay. The next run starts that file again, so every statement in it must be safe to repeat. Errors 1060 and 1061 (column or index already exists) are skipped, so each `ALTER TABLE` makes only one change | Everything is rolled back |
| Failed sign-in count | `UPDATE … RETURNING` | `LAST_INSERT_ID(expr)`, read from the same update | `UPDATE … RETURNING` |
| Text comparison | Exact | Exact, because every table uses `utf8mb4_0900_bin` | Exact |
| Deadlocks (`40P01` on PostgreSQL, 1213 on MySQL) | As on MySQL, except that the failed sign-in count is not tried again | A single write, or the whole transaction it is part of, is tried up to 5 times, with short random waits. Then the request fails. Migrations are not tried again | Only one writer at a time |
| Connection settings | With `CHABI_DB_PGBOUNCER=true`, `default_query_exec_mode=exec` unless the DSN sets a mode | Always `clientFoundRows=true`, `interpolateParams=false`, `multiStatements=false` and `sql_mode='TRADITIONAL'` | Foreign keys on, 5 s busy timeout, WAL mode. **Skipped if the DSN contains `_pragma=`** |

**MySQL must count matched rows, not changed rows** (`clientFoundRows`). Otherwise, an
update that changes nothing would look as if its row did not exist.

`sqlstore` detects duplicate and missing rows without importing a database driver.

### MongoDB

`store/mongodb` is a module with its own store, because MongoDB does not work through
`database/sql`. Each table becomes a collection, with three differences: each user
contains their role assignments and MFA record, each role contains its permission IDs,
and there is no `schema_migrations`. An application with roles also contains its role
assignments, a group its roles, and a user the groups they are in. The schema is a list of indexes
in `schema.go`.

MongoDB has no foreign keys, so **the order of the steps stops a record from outliving its
parent**. A parent can be a user, application or session:

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant S as Sign-in
    participant M as MongoDB
    participant X as Delete the user
    S->>M: Are the user and application open? Yes
    X->>M: Mark the user as closed
    S->>M: Save the session
    X->>M: Find, close and delete the user's sessions
    S->>M: Is the user still open? (linearizable read)
    M-->>S: No
    S->>M: Remove the session, and fail the sign-in
    X->>M: Delete the user
```

- **If the second check comes before the parent is closed,** the new record was already
  saved, so the delete finds it. Otherwise, the check fails and the new record is removed,
  even if the request was cancelled.
- **The second check is linearizable:** the server confirms that it is still the primary
  before answering. An old primary might not know that the parent was closed.
- **The first check lets deletes finish.** Without it, constant requests could keep adding
  records to a closed parent, and the delete might never reach the last one.
- **A parent must match the new record.** A session's user and application must be in its
  tenant. A code must have the same tenant, user and application as its session.

**A delete** closes the user or application, deletes its shared sign-ins, then works
through its sessions in batches of up to 100. It closes each batch, then deletes those sessions, refresh tokens and codes in
one transaction. The application is deleted last. For a user, one last transaction
deletes the user, their verification tokens and their legacy credential. Hourly cleanup
deletes expired sessions in the same batches. Deleting the record again continues a delete
that stopped partway.

**Shared sign-ins** are in their own collection, `sso_sessions`, with the same indexes as
SQL. Creating one checks that the user and sign-in app are open, as above.
`CheckSSOSession` is a linearizable read, so an old primary cannot miss an end that
finished earlier. Ending and revoking work in groups of 100 until nothing matches. Cleanup
reads expired shared sign-ins in `_id` order, leaves out those with linked sessions, and
deletes the rest only if they have still expired, so a renewal in between keeps the record.

**Security keys** (new) are in a `webauthn_credentials` collection, and their challenges in
`webauthn_challenges`, indexed on `expires_at`. The unique index on `(rp_id, credential_id)`
is the one rule that cannot be partial. A key is a child of the user's MFA record, so it is
inserted with `insertChild` (check the MFA record is open, insert, check again with a
linearizable read, and undo on failure). Turning MFA off unsets `mfa` first, then deletes the
keys, and ignores a failure of that delete: the leftover key never counts, and registering
the same authenticator again replaces it. Applications have the two new fields in their
document, and an older application without them has no relying party.

**Passkeys** (new) are in a `passkeys` collection, with a unique index on
`(rp_id, credential_id)` and an index on `(tenant_id, user_id)`. A passkey is a child of its
user, so it is inserted with `insertChild`. On MongoDB the indexes are the whole schema, so
after upgrading to a version with passkeys run `chabi migrate` (or leave
`CHABI_AUTO_MIGRATE` on): with `false`, Chabi does not start while these indexes are missing.

**Social sign-in** (new) uses three collections: `identity_providers` (unique on
`(tenant_id, provider)`), `external_identities` (unique on `(tenant_id, provider, subject)`
and on `(tenant_id, user_id, provider)`) and `external_logins`, indexed on `expires_at`. A
link is a child of its user, so it is inserted with `insertChild`. A login is a plain insert,
and `ConsumeExternalLogin` is one conditional update. Cleanup deletes expired logins. Generic
providers add fields and no index; a document without the fields reads as a built-in provider
or link.

**Groups** (new) are in a `user_groups` collection. Each document has a `roles` list of
`{role_id, created_at}`, and each user document a `groups` list of `{group_id, created_at}`; a
missing list means none. The new indexes are unique on `(tenant_id, name)` and `(tenant_id, slot)`,
on `roles.role_id`, and on `(tenant_id, groups.group_id, created_at, _id)` of `users`.

- **500 groups for each tenant.** Each group takes a free `slot`, a number from 0 to 499. The unique
  index lets only one group have it, so there is no 501st, and no counter that could drift. A create
  that finds its slot taken tries another. Slots are never shown.
- **50 roles for each group, 50 groups for each user.** One conditional update adds the entry only
  if the list has no 50th entry and does not have this one yet.
- **Leftovers.** A deleted group or role can stay named in a user or group document. Reads ignore
  such an entry, and it does not count towards a limit: when a list looks full, the leftovers are
  removed and the write is tried again.
- **The merged roles take up to four reads:** the user, their groups, the roles and the permissions,
  one after the other. As on SQL, they are not one snapshot.

**User fields** (new) are in a `user_fields` collection, unique on `(tenant_id, name)`, which is its
only new index. The values are a `fields` object in the user document and the list is a `token_fields`
array in the application document; a document without them reads as none.

**Invitations** (new) are in an `invitations` collection with five new indexes: unique on `token_hash` and
on `(tenant_id, open_key)`, and on `(tenant_id, created_at, _id)`, `delete_at` and `(status, expires_at)`.
Accepting one writes two documents without a transaction, so a **claim** in the invitation holds them
together:

1. Claim the invitation for one minute, with a claim token and the ID of the new user. While the claim is
   live, every other change returns `ErrInvitationBusy` (`invitation_in_progress`).
2. Insert the user as one document, with the roles, groups, values and OPAQUE record.
3. Close the invitation, only if it still has this claim.

- **An acceptance stops work after 20 seconds,** long before its claim runs out. So a claim can be lost only
  if servers' clocks differ by more than about 40 seconds, or a process was suspended.
- **Recovery finishes, it does not delete.** Whoever changes the invitation after a claim ran out settles
  it first. If a user of any earlier claim exists (`claimed_user_ids`), the acceptance did happen, and the
  invitation is closed as accepted with that user. Otherwise the claim is dropped. A second acceptance that
  finds such a user returns their ID in `RecoveredUserID`, so that the service can write the audit events. A
  revoke, a resend, a new invitation or the clean-up only logs a warning.
- **An acceptance that lost its claim removes its own user,** unless somebody has closed the invitation with
  that user or the invitation is gone. It first takes the ID out of `claimed_user_ids`, which closing needs,
  so only one of the two can happen. If it stops before the removal, the account stays.

**Webhooks** (new) use three collections: `webhook_endpoints`, `webhook_outbox` and
`webhook_deliveries`, with indexes for the same reads as SQL. As there are new indexes, run
`chabi migrate` after upgrading if `CHABI_AUTO_MIGRATE` is `false`. An endpoint of a tenant is
inserted with a check that the tenant exists, and a delivery is a child of its endpoint, with the
parent check above. **Three things are not atomic here:**

- An audit event and its outbox row are two inserts. If Chabi stops between them, the event is in the
  trail but gives no webhook.
- A fan-out inserts the deliveries, then deletes the outbox row. If it stops in between, the next
  worker does it again, and the IDs stop a second delivery.
- Deleting an endpoint closes it, deletes its deliveries, then deletes it. A delivery that is being
  sent at that moment still arrives.

A fan-out takes three round trips for each delivery, one of them a linearizable read, and makes one
delivery after the other. One instance can therefore fan out fewer events a second than on SQL. This was not
measured.

**OPAQUE records** are an `opaque` field of the user document, so a record can never
outlive its user, and `SetOPAQUERecord` sets it and `password_hash` in one update. Sign-ins
in progress are in their own collection, `opaque_logins`, indexed on `expires_at`. They
are plain inserts: they have no parent that a delete must wait for.

**Known devices** are in their own collection, `devices`, indexed on `token_hash` (unique)
and `(tenant_id, user_id)`; `sessions.device_id` is indexed too. A device is a child of its
user, and a session on a device is also a child of the device, so creating either uses the
parent check above. Removing a device closes it, revokes its sessions, then deletes it.
Deleting a user deletes their devices.

**Only deletes use transactions,** and only after closing the records that other requests
might change. If a request is cancelled, MongoDB can keep its transaction, and the locks it
holds, for up to a minute. In tests, that blocked the same user's next sign-ins. So once a
delete's transaction starts, it continues even if its request is cancelled, for up to 30
seconds.

**Ending all of a user's sessions** updates each session separately, and checks it again
just before each update. The driver can safely retry these updates when the primary
changes, but together they are not all or nothing.

| Setting | Value |
|---|---|
| Writes | Saved to the journal of most members (`w: majority`, `j: true`) |
| Reads | From the primary, and only data that most members have. The second check is linearizable. Transactions use snapshots |
| Retries | The driver retries reads and writes |
| Time limits | 15 seconds for each operation, unless the DSN sets `timeoutMS` or the caller has its own limit. A delete or cleanup can take 5 minutes, and creating indexes an hour. With the Redis cache on, deleting an application can take 10 seconds |

The DSN can change only the first of these time limits. **Text that is not valid UTF-8 is
refused** with an error, not changed. See the
[differences that affect users](../deployment.md#what-works-differently).

### Adding another store

Implement every method in `store.Store`, then pass `storetest.Run`. **The operations
above must stay atomic across instances**, records must not outlive their parents, and the
tenant checks must remain. A store that needs a third-party driver belongs in its own
module, and joins the server as an `Extension` with a `Database`.

### Memory cache

`cached.Memory` (`CHABI_MEMORY_CACHE_TTL`, off by default) serves the same two lookups
from the memory of one instance, as encoded bytes, so each caller decodes its own copy.
A write through it removes the copy when it ends, whatever its result, and raises a
counter. A load during which the counter changed is not kept, so it cannot bring back an
old record. There is one counter for all records, so a write to any application or tenant
also discards the loads of other records that overlap it; the next lookup reads again.
Instances do not tell each other about writes: a copy expires by itself. See
[what this means](../deployment.md#memory-cache).

A tenant's administrator decides how large an application is, so the cache is bounded in
bytes as well as in records: at most 10,000 records and 64 MiB of encoded records and keys,
and no record over 64 KiB. A key is a copy of the ID, because the caller's string can be a
slice of a large request body.
The entries are also listed by expiry time. Every lookup and fill first frees the expired
ones, whatever their key, and a full cache then drops the one that expires soonest.

### Shared cache

`cached.Store` adds an optional cache to any store. **Only the application found by its
client ID and the tenant found by its ID are cached,** and only `Lookup` reads those
copies. `cached.Store`'s other methods always read the database. The service uses
`Lookup` to identify the calling application and check its tenant, and never saves a
record it got this way. A cache must never decide whether a token or code is used, or
count failed sign-ins.

Each cached record also has a **fence**, a value that changes with every write. It stops
a slow reader from caching a record that has since changed:

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant R as Reader
    participant C as Redis
    participant W as Writer
    participant D as Database
    R->>C: Read: no copy, and fence f1
    R->>D: Load the old record
    W->>C: Begin: delete the copy, set the fence to "writing"
    W->>D: Save the change
    W->>C: End: set the fence to f2 (write-through also adds the new copy)
    R->>C: Cache the old record, if the fence is still f1
    C-->>R: The fence is now f2, so nothing is cached
```

Each Redis step is one Lua script or one `MGET`, so it is atomic.

| Case | What happens |
|---|---|
| **Two writes overlap** | Neither leaves a copy, because the database may apply them in either order. The record is not cached for 30 seconds |
| **A write may or may not have been saved,** for example after a timeout | If Redis was told about the write, the record is not cached until the fence expires, 30 seconds after the write began. Otherwise, see the next row |
| **Redis could not be told about a write** | Chabi tries every 500 ms to remove the copy, until it can or any old copy has expired |
| **Redis fails and comes back** | Each instance that noticed ignores copies made before Redis next answered it |
| **Redis is full** | The scripts delete first, which Redis still allows. The rest of the script can then run |
| **Many requests need an uncached record** | Each instance runs one load at a time for it. A request shares only a load that starts after the request arrives, so it never misses a change that has already finished |
| **An instance runs a different version** | Key names include the record's version. A test fails if a record's fields change but its version does not |

Loads have a 5-second limit and writes 10 seconds, so both finish before a 30-second
fence expires. Each copy is encrypted with AES-256-GCM, tied to its key name, and carries
the times it was loaded and expires. Chabi checks these itself and does not rely on
Redis to remove old copies.

`cache.Guard` wraps the Redis client. It limits each call to 250 ms, stops after three
failures in a row, and checks again every 2 seconds. **Removing a copy is always tried,**
even while other calls are stopped or after the client has disconnected, because other
instances may still be using that copy. A success counts as recovery only if its call
began after the latest failure.

## 8. Checking tokens with guard

`guard` keeps Chabi's public keys in memory:

```mermaid
flowchart TB
    A{"Key cached, and the cache<br/>younger than CacheTTL?"}:::ask
    A -->|yes| H["Use the cached key"]:::part
    A -->|no| B{"Is a refresh running?"}:::ask
    B -->|yes| W{"Is the key cached,<br/>but old?"}:::ask
    B -->|no| C{"No keys yet, or 30 s<br/>since the last attempt?"}:::ask
    C -->|no| L["Use the old key,<br/>or reject the token"]:::part
    C -->|yes| E["Start one refresh<br/>in the background"]:::part --> W
    W -->|yes| S["Wait up to 1 s from<br/>the start of the refresh"]:::part
    W -->|no| F["Wait for the refresh,<br/>or until the request<br/>is cancelled"]:::part
    S --> R["Use the new keys if they<br/>arrived, or else the old key"]:::part
    F --> N["Use the key if it was<br/>found, or reject the token"]:::part

    classDef part fill:#DBEAFE,stroke:#2563EB,stroke-width:2px,color:#14171C
    classDef ask fill:#FFEDD5,stroke:#C2410C,stroke-width:2px,color:#14171C
```

By default, the cache lasts 5 minutes. Three rules keep a slow or failing Chabi from
slowing down the services that use `guard`:

- **Requests share one refresh, and the lock is not held while it runs.** A request whose
  key is cached and fresh never waits for it.
- **Once there are keys, refreshes are at least 30 seconds apart, even after a failure.**
  This also stops tokens with made-up key IDs from causing constant requests. If a
  refresh fails, a new key can take up to 30 seconds longer to be accepted.
- **Cancelling a request does not cancel the refresh, so each refresh has its own time
  limit.** This is the `HTTPClient` timeout, or 5 seconds if it has none.

Until the first fetch succeeds, there are no keys, so every token is rejected. During
that time, the next request tries again as soon as a fetch fails.

**Bound tokens** (DPoP; new, not independently reviewed). `VerifyRequest`, which `Middleware` and
the Gin adapter use, also checks the proof of a token with `cnf`. `Verify` sees no request and
refuses such a token. A `cnf` that names no key is refused too, never taken for a bearer token.
`guard` keeps no record of proofs: that is up to `Config.DPoPReplay`. See
[accepting tokens bound to a key](../integration.md#accepting-tokens-bound-to-a-key).

## 9. State and concurrency

Everything that Chabi keeps in memory:

| State | Where | Protected by | With several instances | After a restart |
|---|---|---|---|---|
| Rate limits | `ratelimit.Limiter`, and Redis if set up | Mutex, and one atomic script in Redis | Separate on each instance, unless Redis shares them. All three APIs on an instance share its limit | Local limits reset. Shared limits stay in Redis |
| Redis status, and copies still to be removed | `cache.Guard`, `cached.Store` | Mutex | Separate on each instance | Lost. Copies expire by themselves |
| Cached applications and tenants, if the memory cache is on | `cached.Memory` | Mutex. At most 10,000 records and 64 MiB | Separate: another instance's change is seen when the copy expires | Read again |
| Allowed browser origins | `httpapi.originCache` | Mutex | Reloaded when needed: right after a change on this instance, or after 30 s | Reloaded |
| Signing keys | `security.KeyRing` | Never changes after startup | **Must be the same everywhere** | Reloaded |
| HTTP metrics | `httpapi.metrics` | Mutex | Separate, so collect from each one | Reset |
| Google's signing keys, and the discovery documents and keys of generic providers, for social sign-in | `social.Client` | Mutex | Separate: each instance fetches its own | Fetched again |
| Legacy challenges and login tokens (2 min) | `service.legacyState` | Mutex | **Must return to the same instance** | Lost |
| Emails being sent | Background goroutines | – | Separate | Lost |
| Dummy password hash | `Service.dummyHash` | Never changes after startup | Separate, with no effect | Created again |

The in-memory store, for development, also loses all its data.

The rate limiter adds tokens over time, up to the burst size. At most once a minute, it
removes addresses that have been idle long enough to have a full allowance again. This
limits memory by how many addresses were active recently, not by a fixed number.

With Redis, a request must pass its instance's own limit and then the shared one. This
keeps a flood from one address away from Redis. If Redis cannot answer, the local result
is used. Redis's clock times the shared limit, so the servers' clocks do not affect it.

Two reads or writes in different transactions can be affected by a change in between.
For example, a session revoked **during** a refresh can still result in one new access
token. It fails Chabi's own checks, but services that check tokens locally accept it
until it expires. The new refresh token does not work, because the session is revoked.

## 10. Limits and defaults

[Configuration](../configuration.md) lists every setting. These affect the design most:

| What | Default |
|---|---|
| Access token lifetime | 15 min (1 min to 24 h). Can be set for each app |
| Refresh token and session lifetime | 30 days. Can be set for each app, and each refresh extends it |
| Authorization code lifetime | 60 s (fixed) |
| RSA key size | 3072 bits (minimum 2048) |
| Password hashing | PBKDF2-HMAC-SHA256, 600,000 iterations (minimum 100,000) |
| Password length | 8 characters to 256 bytes (the minimum can be raised) |
| Account lock | 15 min after 5 wrong passwords |
| MFA lock | 15 min after 5 wrong codes, doubling after every 5 more, up to 24 h |
| Tenant policy | Each tenant can be stricter: a minimum password of up to 128 characters, a lock after as few as 3 wrong passwords or codes, and a first lock of up to 24 h (or the server's value, where that is already stricter) |
| `enrollment_token` lifetime | 10 min (fixed) |
| `mfa_token` lifetime, and time to finish MFA setup | 5 min and 10 min (fixed) |
| OPAQUE: time between the two sign-in requests, and the two registration requests | 2 min and 5 min (fixed) |
| Security keys: challenge lifetime, and the `timeout` in the options | 5 min and 300,000 ms (fixed) |
| Security keys: keys for each user, origins for each application, size of a credential | 10, 20 and 64 KiB |
| Passkeys: passkeys for each user, and challenge lifetime | 10 and 5 min (fixed) |
| OPAQUE: how recent a sign-in must be to switch, or, for a user with a record, to change the password or MFA | 5 min (fixed) |
| Social sign-in: lifetime of a state, calls to a provider, size of a provider's answer | 10 min, 10 s and 1 MiB (fixed) |
| Social sign-in: Google's ID token age, clock difference, key cache, refetch interval | 5 min, 1 min, 1 h and 1 min (fixed) |
| Social sign-in: domains for each Google configuration | 20 |
| Generic providers: providers in a tenant when one is created, scopes with `openid` | 20 (not strict) and 20 |
| Generic providers: name, issuer, endpoint, scope, claim name, display name | 3 to 32, 255, 2048, 64, 64 bytes, and 64 characters |
| Generic providers: cached issuers on each instance, keys in a set, size of an RSA key | 256, 32, and 2048 to 8192 bits (fixed) |
| Generic providers: token age, clock difference, document and key cache, refetch interval | 5 min, 1 min, 1 h and 1 min (fixed) |
| Recovery codes | 10 for each user (fixed) |
| Known devices | Off; each application can turn them on (`track_devices`). 50 for each user (fixed); a new one past that replaces the least recently seen. Names up to 64 characters |
| DPoP proof (new, not independently reviewed) | At most 60 s old and 10 s ahead, 4096 bytes, `jti` of 1 to 128 characters (fixed). Each application can require one (`require_dpop`, off) |
| Remembering a device for MFA | Off; each tenant can set 1 to 30 days |
| Groups (new, not independently reviewed) | 500 for each tenant, 50 roles for each group, 50 groups for each user (fixed). The store holds these, also when requests race |
| User fields (new, not independently reviewed) | About 30 for each tenant: creates at the same moment can exceed it by a few. 50 options, a label of 80 and a string of 500 characters, 10 fields in the tokens of an application, and 2048 bytes of JSON each for the values of one user that the user sets (`edit: user`) and for those that administrators set (fixed) |
| Invitations (new, not independently reviewed) | 7 days unless the administrator says otherwise, from 1 hour to 30 days. 50 roles and 50 groups for each, and 2048 bytes of JSON each for the values of fields that users edit and of the others. Deleted 30 days after closing or expiry (fixed) |
| Invitations on MongoDB: claim, and work after claiming | 1 min and 20 s (fixed) |
| Webhooks: endpoints for each tenant, and for the server | About 10 each (fixed): two creates at the same moment can both pass the check |
| Webhooks: filters for each endpoint, length of one, URL, description | 50, 100 characters, 2048 bytes and 200 bytes (fixed) |
| Webhooks: body, connect time, attempt, lease | 256 KiB, 5 s, 10 s, 1 min (fixed) |
| Webhooks: events in a dispatch pass, sends in flight, and of one tenant | 20, 20 and 5 for each instance (fixed). The server-wide endpoints count as one tenant |
| Webhooks: a claim, or the read of an endpoint | 20 s each (fixed) |
| Webhooks: attempts | 10, over about 23 h (fixed) |
| Webhooks: endpoint disabled | After 5 or more failures in a row, the first at least 24 h ago (fixed) |
| Webhooks: how long the old secret also signs | 24 h (fixed) |
| Webhooks: how long rows are kept | About 7 days for an event not dispatched, a pending delivery or a delivered one, about 30 for a failed one (fixed). The hourly clean-up removes what expired more than a day ago |
| Rate limit for each address | 60 a minute, with bursts of up to 20 |
| Cached copies, if Redis is on | `cache-aside`, used for up to 30 s (1 s to 5 min) |
| Memory cache, if `CHABI_MEMORY_CACHE_TTL` is set | Off; 1 s to 1 min. At most 10,000 records and 64 MiB, and 64 KiB for each record (fixed) |
| Redis calls | Up to 250 ms. After 3 failures in a row, checked every 2 s (fixed) |
| Request size | 1 MiB for HTTP and gRPC; 64 KiB limit for HTTP and gRPC headers |
| GraphQL | 16 KiB query, depth 16, 2,000 fields, 4 resolvers at once (fixed) |
| HTTP timeouts | Headers 5 s (fixed), read 15 s, write 30 s, idle 120 s |
| Database connections | 20 open, 5 idle, for up to 30 min each |
| Results per page | 20 (maximum 100) |
| How long the keys endpoint can be cached | 5 min (`Cache-Control: public, max-age=300`) |

## 11. Audit events

| Area | Events |
|---|---|
| Accounts | `user.registered`, `user.register.duplicate`, `user.created`, `user.updated`, `user.deleted` |
| Sign-in | `user.login.succeeded`, `user.login.failed`, `user.locked`, `user.unlocked`, `user.logout` |
| Passwords and email | `user.password.changed`, `user.password.reset_requested`, `user.password.reset`, `user.email.verified`, `user.opaque.registered` (a switch to a new OPAQUE record) |
| MFA | `user.mfa.enabled`, `user.mfa.disabled`, `user.mfa.reset` (by an administrator), `user.mfa.failed`, **`user.mfa.locked`**, `user.mfa.recovery_code_used`, `user.mfa.recovery_codes_replaced`, `user.mfa.webauthn_added`, `user.mfa.webauthn_removed`, **`user.mfa.webauthn_clone_suspected`** |
| Passkeys | `user.passkey.added`, `user.passkey.removed`, `user.passkey.login_failed` (with a fixed `reason`), **`user.passkey.clone_suspected`** |
| Devices | `user.device.new`, `user.device.evicted`, `user.device.remembered`, **`user.mfa.skipped`**, `user.devices.forgotten`, `user.device.renamed`, `user.device.removed` |
| Social sign-in | `user.external.signed_up`, `user.external.linked`, `user.external.unlinked` (with a `reason` when a password reset removed the link), **`user.external.failed`** (with a `reason`), `identity_provider.updated` (with the `issuer` of a generic provider), `identity_provider.deleted`. They never hold a client secret, code, `state` or provider token |
| Tokens and sessions | `token.refreshed`, **`token.reuse_detected`**, `token.code_exchanged`, **`code.reuse_detected`**, `token.client_credentials`, `token.refused` (a token would have been over 16 KiB; `reason` and `client_id` only), `session.revoked`, `token.revoked` (a token revocation ended a session; the actor is the application) |
| Single sign-on (not ready to use) | `sso.started`, `sso.used`, `sso.renewed`, `sso.ended` (with a `reason`; `incomplete=true` if a step failed), `session.sso_detached`, `application.sso.updated`, `tenant.sso_application.changed`. They hold IDs, counts, fixed words and the `client_id`, never an `sso_token` |
| Roles and permissions | `role.created`, `role.updated`, `role.deleted`, `role.permissions_set`, `permission.created`, `permission.deleted`, `user.role.assigned`, `user.role.unassigned`, `application.role.assigned`, `application.role.unassigned`. Four of them mark administrator grants with `grants_admin`; see below |
| Groups (new) | `group.created`, `group.updated`, `group.deleted` (all with the `name`), `group.role.assigned` (`role_id`, `member_count`, `grants_admin`), `group.role.unassigned` (`role_id`), `group.member.added` (`user_id`, `grants_admin`), `group.member.removed` (`user_id`). The target is the group |
| Tenants and apps | `tenant.created`, `tenant.updated`, `tenant.policy.updated` (with the old values as `…_was`), `application.created`, `application.updated`, `application.deleted`, `application.secret_rotated` |
| User fields (new) | `user_field.created`, `user_field.updated`, `user_field.deleted` (all with the `name`; an update also has `changed`, and `edit` or `visible_to_user` when users may now edit or see the field). The target is the field. `user.registered`, `user.created` and `user.updated` have the names of the changed fields in `fields`, and `application.created` and `application.updated` those of a changed list in `token_fields`. Never a value, a label or an option |
| Invitations (new) | `invitation.created` and `invitation.resent` (`mailed`, `grants_admin`, the IDs in `roles` and `groups`, the names of `fields`; a create also `replaced`), `invitation.revoked`, `invitation.accepted` (`user_id`, `email_verified`, `grants_admin`, `skipped_roles`, `skipped_groups`, `recovered`), **`invitation.refused`** (`reason` = `sender_not_admin`). The target is the invitation. `user.registered` has `flow` = `invitation`. Never an address, a name, a value or a token |
| Webhooks | `webhook.created`, `webhook.updated`, `webhook.deleted`, `webhook.secret_rotated`, `webhook.disabled` (by Chabi, after failures only). They hold the host of the URL. Changes to a server-wide endpoint are in the log at `info` instead. `webhook.test` is only sent to an endpoint, and is not in the trail |

**The bold events can mean that a token, code or password was stolen.** `user.mfa.locked`
needs the right password first, so it can mean that someone else knows it.
`user.mfa.skipped` also needs the right password (or a social sign-in), together with a
remembered device's token. Mistakes and
retries can also cause these events. Not every failed attempt creates an event. For example, a
wrong PKCE verifier does not.

**DPoP** (new, not independently reviewed) adds no event type. `user.login.succeeded`,
`token.code_exchanged`, `token.refreshed` and `token.client_credentials` have the key's
thumbprint in `dpop_jkt` when the tokens are bound. A refused proof is logged, not audited, so
that a stranger cannot fill the trail. The exception is a proof refused after the sign-in steps
have passed, which is mostly a replayed one: it is `user.login.failed` with the reason
`dpop_proof`.

**Administrator grants.** `role.created`, `role.permissions_set`, `user.role.assigned` and
`application.role.assigned` have `grants_admin` set to `true` when the role holds
`chabi:admin`, whatever its name is; otherwise the key is absent. `role.permissions_set` has it
each time the role holds the permission after the change, also if it did before, and also when
the list of names was cut before it. An application never gets the permission itself in a
token. If the role cannot be read, the assignment is refused.

`group.role.assigned` has it when the role holds the permission, and `group.member.added` when any
role of the group does. Both read this, and `member_count`, just before the write; if that read
fails, the grant is refused. Repeating a grant records it again. The members of a group also become
administrators when a role that the group has gets the permission, which is recorded as
`role.permissions_set`.

**Two grants at the same moment can hide each other.** If a group gets an administrator role between
the read and the write of `AddGroupMember`, `group.member.added` has no `grants_admin`, although the
user is an administrator from then on. `group.role.assigned` has it, but its `member_count` may not
count that user.

Events written by 0.3.0 or earlier never have `grants_admin`.

An event includes its time, tenant, type and caller. It can also include the affected
item, IP address, user agent, request ID and extra details. Cancelling a request does
not cancel its audit write, but Chabi gives the write at most 20 seconds (`auditTimeout`). If it
fails or runs out of time, Chabi logs the event's type, its tenant and the error, not the
whole event, and continues.

**Export** (new, not independently reviewed). `Service.ExportAuditEvents` reads the trail in
the exact reverse of the list's order: `created_at` ascending, ties by ID descending. It
does not count matches.

- **The cursor** is the position of the last event returned, bound to the tenant and the
  `type` and `actor_id` filters, but not to `from` and `to`. The stores use the later of
  `from` and the cursor's time as the lower bound of the read, so with a cursor `from`
  cannot go back before it.
- **The settle window.** Events of the last 10 seconds are never returned, whatever `to`
  says. Clock differences between instances and the time a write takes count together
  against it. An event that arrives later than that, behind a cursor already passed, is
  missed by that cursor.
- **Known limit:** the MySQL index on `(tenant_id, created_at)` orders ties by ID ascending,
  so MySQL sorts all the events left in the range on every page. An index with the ID
  descending would avoid it; there is none today. The read needed no migration.
- **One format.** `NewAuditLine` is the only place that turns an event into a webhook's `event` or a line of
  the REST export. GraphQL and gRPC return their usual audit event type.

## 12. Tests

| Test | What it covers |
|---|---|
| Unit and component | Packages, with the real service and memory store where possible |
| `storetest` | The same storage rules for memory, SQLite, MySQL, MongoDB, PostgreSQL, and PostgreSQL through PgBouncer. Also for the memory store with the Redis cache in both modes, and with the memory cache |
| `cachetest` | The same cache and shared rate limit rules for Redis and the in-memory test cache |
| Fuzz | The JWT parser and stored password hash parser |
| OPAQUE module (`opaque`) | RFC 9807's test vectors for ristretto255-SHA512, the pinned suite, key derivation, fake records, malformed messages |
| WebAuthn module (`webauthn`) | Registration and sign-in with a software authenticator (`softkey`, not for production) with ES256 and EdDSA keys, and the `none` and `packed` statement formats; refusal of a wrong origin, RP ID hash, challenge, signature, missing user presence, wrong type, cross-origin and unsupported algorithms; Android and localhost origins |
| Social sign-in (`internal/social`) | Google's ID token rules and GitHub's email rule, each refused when broken; the verifier; the timeout, redirect and size limits; the production endpoints. For generic providers: the URL and address rules, discovery, the cache, and the ID token rules. Fake providers (`socialtest`) sign real tokens; the real providers are never called |
| Webhooks (`internal/webhook`, `internal/service`, `internal/server`) | The rules for URLs and addresses, the signature, redirects, time and size limits, against a local receiver (`webhooktest`); the claims, retries, disabling and rotation with a test clock; the slots of each tenant while an endpoint hangs; the loops and their shutdown. `cmd/chabi` runs the whole server, and two instances that share a database |
| User fields (`internal/service`, `internal/httpapi`, the two transports) | The rules for declarations and values, the size of tokens, damaged values, and that [no answer shows a user a hidden value](../testing.md#when-a-hidden-field-could-reach-a-user). `cmd/chabi` checks that no value is in a webhook, the audit trail or the log |
| Invitations (`storetest`, `internal/service`, the three transports) | One open invitation for each address, one account from several acceptances at once, one answer for every bad token, the sender rule, verified addresses, no change of an existing account, no token or value in the audit trail or the log. On MongoDB also acceptances that stop halfway |
| End to end (`tests/e2e`) | The built server through REST, GraphQL and gRPC, including two instances sharing PostgreSQL, MySQL or MongoDB, with and without Redis, and while Redis stops and restarts |
| Smoke (`tests/cmd/smoke`) | A running Chabi server |
| Examples and full stack | Real clients, including a browser |

Running everything needs PostgreSQL, PgBouncer, MySQL, MongoDB, Redis and other tools. The
[testing guide](../testing.md) explains each test and where it runs.
