# Authentication

How users sign in, what tokens Chabi issues, and how those tokens live and die.

## The pieces

| Thing | What it is | Lifetime (default) | Where it lives |
|---|---|---|---|
| **Access token** | Signed JWT (RS512 by default). Proves who the user is to your APIs. | 15 minutes | Client memory. Not stored by Chabi. |
| **Refresh token** | Opaque random string (`chr_…`). Exchanged for new tokens. Single use. | 30 days, sliding | Client secure storage. Chabi stores its SHA-256. |
| **Session** | One sign-in on one device. Owns a chain of refresh tokens. | Until revoked or unused for the refresh lifetime | Chabi's database. |
| **Device token** | Opaque random string (`chd_…`) naming a [known device](#known-devices). Returned once, by the first sign-in on the device. | Until the device is removed | Client secure storage. Chabi stores its SHA-256. |

Both lifetimes are configurable globally and per application.

## Two ways to sign a user in

Chabi is API only. It serves no pages, sets no cookies and never redirects a browser:
every user interface belongs to your application, and Chabi is the API behind it.

| | Direct login | Authorization code flow with PKCE |
|---|---|---|
| Who collects the credentials | Your application | Your application |
| Calls | `POST /api/v1/auth/login` | `POST /api/v1/oauth/authorize`, then `POST /api/v1/oauth/token` |
| Best for | A backend that holds a client secret | Single-page, mobile and desktop apps, which cannot keep a secret; anything that needs an ID token |
| Needs a client secret | Yes, for confidential applications | No. PKCE protects public clients. |
| ID token (OpenID Connect) | No | Yes, with the `openid` scope |

Both end the same way: a session, an access token and a rotating refresh token. Either can
start with [Google, GitHub or another provider](#sign-in-with-google-or-github) instead of a
password.

## Direct login

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User
    participant A as Your application
    participant K as Chabi
    U->>A: email + password
    A->>K: POST /api/v1/auth/login (client credentials + email, password)
    K->>K: rate limit · find user · check lock<br/>verify PBKDF2 hash · check status
    K->>K: create session · sign access token · store hash of refresh token
    K-->>A: access_token, refresh_token, expires_in, session_id, user
    A-->>U: signed in
```

Possible outcomes:

| Status | Code | Meaning |
|---|---|---|
| 200 | — | Signed in. |
| 401 | `invalid_credentials` | Unknown email **or** wrong password. Deliberately indistinguishable. |
| 401 | `mfa_required` | The password is right, but the user has [multi-factor authentication](#multi-factor-authentication). No session is opened yet. |
| 401 | `mfa_enrollment_required` | The password is right, but the tenant requires MFA and the user has none. No session is opened. See [enrolment at sign-in](#enrolment-at-sign-in). |
| 401 | `invalid_client` | The application's own credentials are wrong. |
| 401 | `invalid_dpop_proof` | The [DPoP proof](#sender-constrained-tokens-dpop) is bad, or the application requires one and none was sent. |
| 403 | `account_disabled` | Only reported when the password was correct. |
| 403 | `email_not_verified` | Only when `CHABI_REQUIRE_EMAIL_VERIFICATION=true`. |
| 423 | `account_locked` | Too many failures. `Retry-After` says how long. |
| 429 | `rate_limited` | Too many requests from this IP. |

## The access token

```json
{
  "iss": "https://id.example.com",
  "sub": "8fa106f0-1b27-4ebe-9639-f355623b9aab",
  "aud": "app_b9988140e4a0445aac735d14a89333f0",
  "exp": 1795445913, "nbf": 1795445013, "iat": 1795445013,
  "jti": "5d0f…",
  "sid": "c2a1…",
  "tid": "7ea34700-cde9-493a-99fb-a9e9ba09b2c8",
  "client_id": "app_b9988140e4a0445aac735d14a89333f0",
  "email": "ada@example.com",
  "roles": ["editor"],
  "permissions": ["orders:read", "orders:write"],
  "auth_time": 1795444980,
  "amr": ["pwd", "otp", "mfa"]
}
```

| Claim | Use |
|---|---|
| `iss` | Must equal your Chabi's `CHABI_ISSUER`. **Verify it.** |
| `aud` | The `client_id` the user signed in through. **Verify it equals yours.** |
| `exp`, `nbf` | Validity window. **Verify.** |
| `sub` | User ID. Stable; use it as your foreign key. Do not key on `email`. |
| `sid` | Session ID. |
| `tid` | Tenant ID. |
| `roles`, `permissions` | A snapshot taken when the token was issued. |
| `fields` | New, not independently reviewed. The values of the [user fields](user-fields.md#values-in-tokens-and-userinfo) that the application lists, when the token was issued. Absent when there are none. The user claims the value of a field with `edit: user`: **do not give rights because of it.** |
| `auth_time`, `amr` | When and how the user signed in. A refresh does not change them. `amr` is absent when Chabi has nothing to say, for example for a Google or GitHub sign-in without a second step, or a session opened before this was recorded. See [`amr` and `auth_time`](#how-the-user-signed-in-amr-and-auth_time). |
| `cnf` | Only in a token bound to a client's key: `{"jkt": "…"}`. **Do not accept such a token as a bearer token.** See [sender-constrained tokens](#sender-constrained-tokens-dpop). |

The header carries `alg` (`RS512` unless
[`CHABI_ACCESS_TOKEN_ALG`](configuration.md#signing-algorithms) says otherwise) and a
`kid` naming the signing key. Public keys are at `GET /.well-known/jwks.json`. Each key
is listed once per algorithm, under a different `kid` each time.

## Refresh

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant A as Your application
    participant K as Chabi
    A->>K: POST /api/v1/auth/refresh (refresh_token R1)
    K->>K: atomically mark R1 used
    alt R1 was unused, session alive
        K-->>A: new access token + new refresh token R2
        Note over A: store R2, discard R1
    else R1 was already used
        K->>K: revoke the whole session
        K-->>A: 401 refresh_token_reused
    end
```

**Rotation.** Every refresh returns a new refresh token and retires the old one. Roles
and permissions are re-read, so the new access token reflects any changes.

**Reuse detection.** If a retired refresh token shows up again, either an attacker
stole it or the legitimate client did — Chabi cannot tell which, so it revokes the
session and both parties must sign in again. The event is recorded as
`token.reuse_detected` in the audit trail.

A consequence for client code: **never send the same refresh token twice.** If a
refresh request times out, do not blindly retry it; treat the session as possibly
lost and fall back to sign-in when the retry fails. Serialise refreshes in clients
that fire requests in parallel.

**Sliding expiry.** Each refresh pushes the session's expiry out by the refresh
lifetime. A session that goes unused for that long expires.

## Sign out

`POST /api/v1/auth/logout` revokes the session — with the refresh token and
application credentials, or with just an access token. (With a refresh token it needs no
[DPoP proof](#sender-constrained-tokens-dpop), and neither does the revocation below; a bound
access token needs its proof as usual.) After that:

- The refresh token is dead.
- Chabi's own API (`/users/me`, management endpoints) rejects the session's access
  tokens immediately.
- Introspection reports them inactive immediately.
- **Offline verification still accepts them until `exp`.** This is inherent to
  self-contained tokens; it is why access tokens are short-lived. Where that window
  is unacceptable, use introspection (below).

### Revoking a token

`POST /api/v1/oauth/revoke` is a second way to end a session, for OAuth client libraries
that read `revocation_endpoint` from the metadata. It uses the request and answer formats
of RFC 7009: a form-encoded body, `200` with an empty body on success, and errors as
`{"error", "error_description"}` instead of Chabi's envelope. The same operation is
`revokeToken` in [GraphQL](graphql.md) and `OAuthService.Revoke` in [gRPC](grpc.md).

```sh
curl -X POST https://id.example.com/api/v1/oauth/revoke \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d "token=$REFRESH_TOKEN" -d "token_type_hint=refresh_token"
```

A confidential application sends its secret (HTTP Basic, or `client_id` and
`client_secret` in the form); a public application sends `client_id` only. An application
that cannot be identified gets `401 invalid_client`, whatever the reason. The form is read
from the body only, never from the query string.

What it does, and what it does not:

- **Revoking a refresh token or an unexpired access token ends the whole session**,
  refresh token and all. It does not revoke one access token and leave the session
  alive. What follows is the list above: Chabi's API and introspection refuse the
  session's access tokens at once, and offline verification accepts them until `exp`.
- **An expired access token revokes nothing**, and the answer is still `200`. To sign out
  reliably, revoke the refresh token. A used or expired refresh token of the session still
  ends it, as with `logout`.
- **A session that the tenant's [MFA rule](#what-turning-a-rule-on-does) stopped can still
  be revoked**, with its refresh token or an unexpired access token. It then stays ended when
  the rule is turned off or no longer covers the user.
- **Only that application's session ends, as with `logout`.** If it came from a shared sign-in
  ([single sign-on](#single-sign-on-not-ready), not ready to use), the shared sign-in and the
  other applications' sessions go on, and the application can be opened again without a password.
- **An `sso_token` sent here ends nothing.** It is answered like any unknown token, with `200`.
  To end a shared sign-in, use `POST /api/v1/sso/logout`.
- **A token of another application is answered with `200` and left alone**, like a token
  Chabi does not know. RFC 7009 describes refusing that request; Chabi does not, so that
  the route cannot be used to find out which tokens exist. So `200` means "nothing more to
  do", not "a session was ended".
- **A client-credentials token cannot be revoked.** It has no session. The application it
  was issued to gets `400 unsupported_token_type`; the token expires on its own.
- `token_type_hint` only orders the lookup: `access_token` looks for an access token
  first, and every other value is ignored. A wrong hint never changes the outcome.
- A request over the rate limit gets Chabi's envelope with `429`, not the error object
  above.

A revocation that ends a session is audited as `token.revoked`, with the application as
the actor.

Other things that revoke sessions: password reset (all of them), password change (all
but the current one), disabling a user (all), an administrator revoking one,
refresh-token reuse (that one) and [removing a device](#known-devices) (all on that
device).

## Verifying tokens in your application

Two ways, which you can mix per endpoint.

**Locally (default).** Fetch the JWKS once and cache it; for each request check the
signature, `exp`, `iss` and `aud`. No network call, and it keeps working if Chabi is
briefly unreachable. Refetch the JWKS when you see an unknown `kid` — that is what a
key rotation looks like — but not more than once every 30 seconds or so.

**By introspection.** `POST /api/v1/auth/introspect` with a confidential application's
credentials returns the token's state *now*: `active: false` if the session was revoked,
the user disabled, the tenant suspended, or the session no longer meets the tenant's
[MFA rule](#what-turning-a-rule-on-does), and otherwise the user's current roles and
permissions, with the session's `amr` and `auth_time`. For a client-credentials token it
reports the roles and permissions that the token carries and the application still holds,
and `scope`, those permissions joined by spaces (absent when there are none). See
[machine clients](authorization.md#machine-clients).

The same check is served twice in REST, with the same answer:

| Route | Request | Answer |
|---|---|---|
| `POST /api/v1/auth/introspect` | JSON | Chabi's envelope, the object in `data` |
| `POST /api/v1/oauth/introspect` | Form-encoded, `token` in the body | The object itself, no envelope |

The second uses the request and answer formats of RFC 7662, for resource-server
libraries that read `introspection_endpoint` from the metadata:

```sh
curl -X POST https://id.example.com/api/v1/oauth/introspect \
  -u "$CLIENT_ID:$CLIENT_SECRET" -d "token=$ACCESS_TOKEN"
```

```json
{"active":true,"sub":"…","tid":"…","client_id":"…","sid":"…","email":"…",
 "roles":["…"],"permissions":["…"],"iss":"…","exp":1767000000,"iat":1766999100,
 "aud":["…"],"nbf":1766999100,"jti":"…","token_type":"Bearer",
 "amr":["pwd"],"auth_time":1766999100}
```

An active answer now also carries `aud` (always an array), `nbf`, `jti` and `token_type`
(`Bearer`, or `DPoP` with `cnf` for a token [bound to a key](#sender-constrained-tokens-dpop)),
and for a user's token [`amr` and `auth_time`](#how-the-user-signed-in-amr-and-auth_time),
on both routes and in GraphQL and gRPC. Anything that is not an active access token is
answered with exactly `{"active":false}`.

**`active` does not mean that a proof was checked.** Introspection answers `active: true` for a
bound token and does not ask for its proof. The service that received the token has to
[check it](integration.md#accepting-tokens-bound-to-a-key).

Limits of the plain route:

- **Access tokens only.** A refresh token is answered with `{"active":false}`; asking
  about one does not spend it.
- **A `scope` member only for a client-credentials token** that still has permissions.
  User tokens have no `scope` member. There is no `username`. `tid`,
  `sid`, `email`, `roles` and `permissions` are Chabi's own members.
- **Application credentials only.** The caller is a confidential application, for tokens
  of its own tenant; a bearer token is not accepted to authorize the call. A public
  application, a wrong secret or no credentials is `401 invalid_client`.
- `token_type_hint` is accepted and ignored.
- Both routes share the per-address rate limit of the sign-in routes, and a request over
  it gets Chabi's envelope with `429`. A resource server that introspects every request
  from one address will reach that limit.

| | Local | Introspection |
|---|---|---|
| Latency | None | One round trip |
| Sees logout and disabled users | At expiry | Immediately |
| Sees role changes | At next refresh | Immediately |
| Survives a Chabi outage | Yes | No |

Use introspection for the operations where acting on a just-revoked session would
really hurt.

A token with a `cnf` claim is bound to a client's key, and neither way above checks the
key. See [accepting tokens bound to a key](integration.md#accepting-tokens-bound-to-a-key).

## Sender-constrained tokens (DPoP)

**New, not independently reviewed.** A bearer token works for whoever holds it. With DPoP, a
client holds a private key and signs a short statement, a *proof*, for each request. Chabi
binds the tokens it issues to that key, and a copied access token is then refused by Chabi's
own API, and by every service that checks the binding, without a new proof by the same key.

DPoP proofs (RFC 9449) are implemented and tested: ES256 proofs, bound access tokens, bound
refresh tokens for public applications, single use of a proof at Chabi, and an application
setting that requires proofs. Read [the limits](security.md#sender-constrained-tokens-dpop)
first. The most important one: **a service that ignores `cnf` accepts a bound token as a
bearer token.**

DPoP is optional. A client that sends no proof, to an application that does not require one,
gets bearer tokens as before. The [SDKs](integration.md#sdks-not-published-yet) and the
examples do not make proofs, so a client makes them itself.

### Making a proof

Create one P-256 key pair for the client and keep the private key where it cannot be copied.
For each request, sign a JWT with it:

```json
{"typ": "dpop+jwt", "alg": "ES256",
 "jwk": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"}}
```

```json
{"jti": "a new random value", "htm": "POST",
 "htu": "https://id.example.com/api/v1/auth/login", "iat": 1767000000}
```

| Member | Value |
|---|---|
| `jwk` | The **public** key. A proof whose `jwk` has the private member `d` is refused. |
| `jti` | 1 to 128 characters, new for every proof. |
| `htm` | The request's method, in capitals. A `HEAD` request needs `HEAD`. |
| `htu` | The request's URL: `CHABI_ISSUER` followed by the path, exactly as sent, escapes included. A query is ignored. |
| `iat` | Now, in Unix seconds. At most 60 seconds old and 10 seconds ahead of Chabi's clock. |
| `ath` | Only with an access token: the token's SHA-256, in base64url without padding. |

Only ES256 is accepted, and a proof may be at most 4096 bytes. Chabi reads the address from
its own setting, never from the `Host` header. So `htu` is the public address even when the
client reaches Chabi on an internal one.

In Go, `src/jwt` makes proofs:

```go
key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // crypto/rand; once per client
// ...
proof, err := jwt.SignDPoP(key, jwt.DPoPClaims{
	ID:       rand.Text(), // new for every request
	Method:   "POST",
	URL:      "https://id.example.com/api/v1/auth/login",
	IssuedAt: time.Now().Unix(),
	// With an access token: AccessTokenHash: jwt.AccessTokenHash(accessToken),
})
```

Each transport carries exactly one proof in a request:

| | Where the proof goes | `htm` | `htu` |
|---|---|---|---|
| REST | `DPoP` header | The request's method | Issuer + path |
| [GraphQL](graphql.md#dpop-proofs) | `DPoP` header | `POST` | Issuer + `/graphql` |
| [gRPC](grpc.md#dpop-proofs) | `dpop` metadata | `POST` | Issuer + full method name |

### Getting bound tokens

Send a proof with any request that returns tokens:

```sh
curl -X POST https://id.example.com/api/v1/auth/login \
  -H "DPoP: $PROOF" -H 'Content-Type: application/json' \
  -d '{"client_id":"app_…","email":"ada@example.com","password":"…"}'
# {"data":{"access_token":"eyJ…","token_type":"DPoP","expires_in":900,"refresh_token":"chr_…", …}, …}
```

`token_type` is `DPoP`, and the access token names the key by its RFC 7638 SHA-256
thumbprint: `"cnf": {"jkt": "…"}`. This works for the password sign-in, for the request that
finishes any other sign-in (MFA, security key, passkey, OPAQUE, Google or GitHub), for
`/api/v1/auth/refresh`, and for every grant of `/api/v1/oauth/token`, client credentials
included. `POST /api/v1/oauth/authorize` returns a code, not tokens, so it needs no proof.

A request that carries a proof never gets a bearer token. If the proof is bad, the request is
refused.

### Using a bound token

Send it under the scheme `DPoP`, with a new proof that has `ath`:

```sh
curl https://id.example.com/api/v1/users/me \
  -H "Authorization: DPoP $ACCESS_TOKEN" -H "DPoP: $PROOF"
```

- A bound token under `Bearer`, or without a proof, is `invalid_dpop_proof`.
- A bearer token under `DPoP` is `invalid_token`. Under `Bearer` it works as before, and a
  `DPoP` header next to it is ignored.

Your own services have to check the binding themselves: see the
[integration guide](integration.md#accepting-tokens-bound-to-a-key).

### Refreshing bound tokens

- **Public application.** The refresh token is bound to the key too. Every refresh needs a
  proof by the same key, and the binding is never dropped. A client that loses its key has to
  sign in again. A session that began without a proof becomes bound at the first refresh that
  carries one.
- **Confidential application.** The refresh token is not bound to a key, because it already
  needs the client secret. Each refresh may use another key. A refresh without a proof returns
  a bearer token, unless the application requires proofs.

### Every retry needs a new proof

**A proof works for one request.** Make a new one, with a new `jti`, for every retry, also
after a timeout or a `5xx`: you cannot tell whether Chabi used the first one. A proof is also
used up when Chabi accepts the caller and then answers `403`, `404` or `409`.

A new proof does not make every retry safe. The rule for refresh tokens still holds:
[never send the same one twice](#refresh).

### Requiring proofs

Set `require_dpop` on an application, as the root administrator or a tenant administrator.
It is off by default. (`requireDpop` in GraphQL, `require_dpop` in gRPC.)

```sh
curl -X PATCH https://id.example.com/api/v1/tenants/$TENANT_ID/applications/$APP_ID \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"require_dpop": true}'
```

The application then gets no access token without a valid proof.

- **The password step needs a proof too,** also for a user who is then asked for a second
  step with `mfa_required`. The second step needs its own proof.
- **Turning it on ends nothing.** Bearer access tokens issued before work until they expire.
  The next refresh of each session needs a proof.
- **Turn it on only after every instance runs a version with DPoP,** and after every client of
  the application sends proofs. See
  [upgrades](deployment.md#upgrades-and-migrations).

### When a proof is refused

The code is `invalid_dpop_proof`, and `error.details.reason` says why. The
[token endpoint](api.md#dpop-proofs), [GraphQL](graphql.md#dpop-proofs) and
[gRPC](grpc.md#dpop-proofs) carry the reason in their own form.

| `reason` | What to do |
|---|---|
| `missing` | The token is bound, or the application requires proofs, and there was no proof, or the bound token came under `Bearer`. Send a proof, and the token under `DPoP`. |
| `malformed` | Not a readable proof, more than one, an empty header, or a missing or overlong `jti`. |
| `algorithm` | `typ` is not `dpop+jwt`, or `alg` is not `ES256`. |
| `key` | `jwk` is not a public P-256 key. |
| `signature` | The signature does not verify. It is 64 bytes, `r` then `s`, not DER. |
| `method` | `htm` is not the request's method. |
| `url` | `htu` is not the address Chabi expects. If it is the address you called, check the [proxy and `CHABI_ISSUER`](deployment.md#reverse-proxy-and-tls). |
| `time` | `iat` is outside the window. The client's clock is probably wrong. |
| `token` | `ath` is missing or belongs to another access token. |
| `replayed` | The proof was used before. Make a new one. |
| `key_mismatch` | The proof is good, but by another key than the token's. |

**A wrong clock.** Every HTTP answer has a `Date` header. A client can compare it with its own
clock and correct `iat`. A web page on another origin cannot read that header, and gRPC has
none.

**What a refusal uses up.** A missing or invalid proof uses up nothing: the refresh token, the
authorization code or the `mfa_token` still works with a good proof. A *replayed* proof is
different when it comes with the request that finishes a sign-in (MFA, security key, passkey,
OPAQUE, Google or GitHub). It is found only after the step has passed, so the step is used up
and the user starts again. An application that makes a new proof for each request never sees
this.

## Email verification

Registration sends an email with a `chv_…` token (valid 24 hours, single use).
Your frontend collects it — usually from a link you configure with
`CHABI_EMAIL_VERIFICATION_URL=https://app.example.com/verify?token={token}` — and
posts it to `/api/v1/auth/email-verification/confirm`.

By default an unverified user can still sign in; set
`CHABI_REQUIRE_EMAIL_VERIFICATION=true` to refuse them. Re-send with
`/api/v1/auth/email-verification/request`, which answers `202` whether or not the
address exists.

## Password reset

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User
    participant A as Your application
    participant K as Chabi
    U->>A: "I forgot my password" (email)
    A->>K: POST /api/v1/auth/password/forgot
    K-->>A: 202 (always)
    K--)U: email with chp_… token (1 hour, single use)
    U->>A: token + new password
    A->>K: POST /api/v1/auth/password/reset
    K->>K: remove passkeys and linked accounts · set password · revoke all sessions · clear lockout
    K-->>A: 204
```

A password that fails validation does not consume the token, so the user can correct
it and try again.

**A reset is how a user takes an account back,** so whatever else could sign in is removed. The
same holds for a [reset with OPAQUE](#opaque-sign-in-experimental) (experimental). It:

- ends every session and shared sign-in (single sign-on, not ready), and clears the count of
  wrong passwords;
- removes every [passkey](#passkey-sign-in);
- **removes every [linked provider account](#linking-and-unlinking):** Google, GitHub and
  generic providers, also while social sign-in is off. Until the user has signed in with the
  new password and linked the account again, signing in with it answers
  `403 sign_up_closed` if the tenant has [closed sign-up](#closing-sign-up), and
  `403 external_account_not_linked` otherwise. Tell your users so on the reset screen;
- forgets the devices remembered for MFA.

The reset email mentions the passkeys and the linked accounts to a user who has any. **MFA
stays on.** If someone else turned it on, for example after making the account in advance,
the user is asked for a code they do not have: an administrator must
[turn it off](#if-a-user-loses-their-codes).

## Brute-force protection

Two independent layers:

- **Per IP:** a token bucket on all `/api/v1/auth/*`, `/api/v1/oauth/*` and `/api/v1/sso/*`
  (single sign-on, not ready to use) requests,
  and on `/api/v1/users/me/password`, `/api/v1/users/me/mfa/*`,
  `/api/v1/users/me/opaque/*`, `/api/v1/users/me/passkeys` (and below) and
  `/api/v1/users/me/external-identities/*`, where users change
  their password and MFA settings or link accounts (`CHABI_RATE_LIMIT_PER_MINUTE`,
  `CHABI_RATE_LIMIT_BURST`). Stops one source from trying many accounts.
- **Per account:** after `CHABI_MAX_FAILED_LOGINS` consecutive wrong passwords the
  account is locked for `CHABI_LOCKOUT_DURATION`, or sooner and for longer if the
  tenant's [policy](#tenant-policy) says so. Stops many sources from trying one
  account. Wrong passwords count when signing in, changing the password and changing
  MFA settings. The right password or an administrator's unlock resets the count. With
  [OPAQUE sign-in](#opaque-sign-in-experimental), every sign-in start, reset start and
  switch start counts, and a right proof or a finished reset or switch resets the count.
  A [social sign-in](#sign-in-with-google-or-github) does not reset it.

Wrong MFA codes have [their own count](#wrong-codes).

The lockout trade-off is discussed in [security.md](security.md#known-trade-offs).

## Multi-factor authentication

Users can turn on two-step sign-in, also called multi-factor authentication (MFA). After
the password, they enter a six-digit code from an authenticator app (TOTP, RFC 6238), or
one of their recovery codes. **Chabi opens no session, and issues no token or
authorization code, until the second step succeeds.**

It needs [`CHABI_MFA_KEY`](configuration.md#multi-factor-authentication). Each user
chooses whether to use it, unless their tenant requires it: see
[tenant policy](#tenant-policy), where users without MFA set it up at sign-in.

### Turning it on

Each call uses the user's access token:

```sh
# 1. Check the password and get a secret. Show otpauth_uri as a QR code. Create the
#    QR code in your own app: the address contains the secret.
curl -s -X POST $CHABI/api/v1/users/me/mfa/totp -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"password":"correct horse battery"}'
# {"data":{"secret":"JBSW…","otpauth_uri":"otpauth://totp/Acme:ada@example.com?…","expires_in":600}, …}

# 2. Within 10 minutes, send a code from the app. MFA is now on.
curl -s -X POST $CHABI/api/v1/users/me/mfa/totp/confirm -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"mfa_code":"123456"}'
# {"data":{"recovery_codes":["ABCD-EFGH-IJKL-MNOP", … ten in all]}, …}
```

**The secret and the recovery codes are shown only once,** so ask the user to save the
codes. Turning MFA on ends the user's other sessions. Their access tokens still pass
offline checks until they expire.

| Task | Call | Needs |
|---|---|---|
| See whether MFA is on, and how many recovery codes are left | `GET /api/v1/users/me/mfa` | – |
| Replace the recovery codes | `POST /api/v1/users/me/mfa/recovery-codes` | Password and a code |
| Turn MFA off | `POST /api/v1/users/me/mfa/disable` | Password and a code |

Users get an email when MFA is turned on or off.

### Signing in

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User
    participant A as Your application
    participant K as Chabi
    U->>A: email + password
    A->>K: POST /api/v1/auth/login
    K-->>A: 401 mfa_required (mfa_token, expires_in)
    A->>U: ask for a code
    U->>A: code
    A->>K: POST /api/v1/auth/login/mfa (mfa_token, mfa_code)
    K->>K: check the token · count the guess<br/>check the code and use it up
    K-->>A: access_token, refresh_token, user
```

The `mfa_token` is in `error.details`:

```json
{
  "error": {
    "code": "mfa_required",
    "message": "a second step is required; send the mfa_token with a code",
    "details": { "mfa_token": "…", "expires_in": "300" }
  }
}
```

Send it with the code, and **the same application's** credentials:

```sh
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/login/mfa \
  -H 'Content-Type: application/json' -d '{"mfa_token":"…","mfa_code":"123456"}'
```

For the [authorization code flow](#authorization-code-flow-with-pkce), send the same
request to `POST /api/v1/oauth/authorize` again, but with `mfa_token` and `mfa_code` in
place of `email` and `password`. Chabi checks the whole request again. A request that
mixes the two answers `400 invalid_request`.

| Status | Code | What to do |
|---|---|---|
| 401 | `invalid_mfa_code` | Ask for another code. The same `mfa_token` still works until it expires. |
| 401 | `invalid_mfa_token` | Start again with the password. The token expired, was already used, belongs to another application, or the user's password, status or MFA changed. |
| 423 | `account_locked` | Too many wrong codes. `Retry-After` says how long to wait. |
| 409 | `mfa_busy` | Other requests kept changing the user's MFA record. Try again. |
| 403 | `mfa_unavailable` | Chabi has no `CHABI_MFA_KEY`. |

**Keep the `mfa_token` private and do not store it.** It shows that the password was
right, but cannot sign anyone in without an unused code. It lasts 5 minutes, and Chabi
does not store it. It works once: after a second step succeeds with it, it answers
`invalid_mfa_token`. Finishing a sign-in also ends the user's other pending tokens issued
up to then (with clocks that differ between servers, also some issued a moment later), for
example on another device that is waiting at the code step.

- **App codes** are six digits. Chabi accepts the current 30-second code and the ones
  just before and after it, so the servers' clocks must be accurate. Once a code is used,
  neither it nor any earlier one works again.
- **Recovery codes** are 16 characters. Case, spaces and dashes do not matter, and each
  works once.

Refreshing a session does not ask for another code. If the tenant
[requires MFA](#tenant-policy), refresh refuses a session that was opened without it.

### Wrong codes

Chabi counts each guess **before** it checks the code, so sending many at once does not
give an attacker extra guesses. All instances share this count in the database, and it is
separate from the one for wrong passwords.

- After every `CHABI_MAX_FAILED_LOGINS` wrong codes, MFA is locked for that user. The
  first lock lasts `CHABI_LOCKOUT_DURATION`. Each one after that lasts twice as long, up
  to 24 hours (or `CHABI_LOCKOUT_DURATION`, if that is longer). A tenant's
  [policy](#tenant-policy) can make the threshold lower and the lock longer.
- The count does not reset when a lock ends. A right code or an administrator's unlock
  clears it. The password and a password reset do not.

### If a user loses their codes

An administrator can turn the user's MFA off. **Check who is asking first:** until the
user turns it on again, only the password is needed to sign in. Open sessions stay open.
If the tenant [requires MFA](#tenant-policy) of the user, the next sign-in asks for a new
set-up ([enrolment at sign-in](#enrolment-at-sign-in)), which whoever knows the password
can complete.

```sh
curl -s -X DELETE $CHABI/api/v1/tenants/$TENANT_ID/users/$USER_ID/mfa \
  -H "Authorization: Bearer $ADMIN_KEY"
```

Tenant administrators can do this for users in their own tenant, including other
administrators. A password reset does not turn MFA off.

The [security model](security.md#multi-factor-authentication) lists what MFA protects
against, and its limits.

## Tenant policy

A tenant can make sign-in stricter for its own users than the server's settings: require a
second step (MFA), ask for longer passwords, and lock accounts sooner or for longer. It can
also [close sign-up](#closing-sign-up), so that nobody creates an account by themselves. Root
and the tenant's administrators read and change the policy over REST, GraphQL and gRPC:

```sh
curl -s $CHABI/api/v1/tenants/$TENANT_ID/policy -H "Authorization: Bearer $ADMIN_TOKEN"
# {"data":{"mfa_required":"off","password_min_length":0,"max_failed_logins":0,"lockout_seconds":0,"sign_up":"open",
#          "effective":{"mfa_required":"off","password_min_length":8,"max_failed_logins":5,"lockout_seconds":900,"sign_up":"open"},
#          "limits":{"password_min_length":{"min":8,"max":128},"max_failed_logins":{"min":3,"max":5},
#                    "lockout_seconds":{"min":900,"max":86400}}}, …}

curl -s -X PATCH $CHABI/api/v1/tenants/$TENANT_ID/policy -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"mfa_required":"all","password_min_length":12}'
```

| Setting | Values | Default | Meaning |
|---|---|---|---|
| `mfa_required` | `off`, `admins`, `all` | `off` | Who must sign in with a second step. `admins` means the users who hold `chabi:admin` at the time of each check. |
| `password_min_length` | 0, or from `CHABI_PASSWORD_MIN_LENGTH` to 128 | 0 | The shortest password the tenant's users can set. |
| `max_failed_logins` | 0, or from 3 to `CHABI_MAX_FAILED_LOGINS` | 0 | Wrong passwords in a row before the account is locked, and wrong MFA codes before MFA is locked. |
| `lockout_seconds` | 0, or from `CHABI_LOCKOUT_DURATION` (in seconds) to 86400 | 0 | How long an account lock lasts, and the first MFA lock (each MFA lock after it lasts twice as long, up to 24 hours or this value, if that is longer). |
| `sign_up` (new, not independently reviewed) | `open`, `invited` | `open` | Who can create an account by themselves: anyone, or nobody. See [closing sign-up](#closing-sign-up). |

**A tenant can be stricter than the server, never looser.** 0 means "follow the server".
A value outside its range answers `400 validation_failed`, naming the field. If the server
setting is itself outside the fixed bound (a server minimum above 128, a threshold below 3,
a lockout above 24 hours), the range follows the server. The answer has the stored values,
the `effective` ones and the `limits`. If the operator later makes the server stricter than
a stored value, the effective value follows the server, and the stored value is not
rewritten.

- **Only the fields you send change.** `If-Match` takes the tenant's own `ETag`: a
  policy carries its tenant's tag. Every change is audited as `tenant.policy.updated`, with
  the old and new values (`mfa_required_was` and so on).
- **`mfa_required` needs [`CHABI_MFA_KEY`](configuration.md#multi-factor-authentication).**
  Without it, `admins` and `all` answer `403 mfa_unavailable`, since nobody could set MFA
  up.
- **The tenant itself stays root only.** A tenant administrator can change the policy but
  cannot rename or suspend the tenant. `PATCH /api/v1/tenants/{tenant_id}` and
  `POST /api/v1/tenants` do not take the policy fields.
- **Chabi reads the policy from the main database** at each check, never from the
  [shared cache](configuration.md#redis), so a change applies at once on every instance.
- **The password minimum** applies to every password set from then on: registration, a
  user created by an administrator, a password change and a reset. A reset that is too
  short keeps its token, so the user can try again. Existing passwords keep working,
  because Chabi stores only hashes. The fixed checks (the email address, one repeated
  character, the breached-password list) do not change. OPAQUE passwords are not checked:
  the server never sees them.
- **The lockout values** apply from the next wrong attempt, to wrong passwords and wrong
  MFA codes, on every sign-in path. A lock that is already running keeps its end time, so
  making the values stricter never unlocks anyone.

**Turn a rule on only after every instance runs this version.** An instance on an earlier
version ignores the policy, so while one still serves requests, users can sign in there
without it.

### Closing sign-up

**New, not independently reviewed.** With `sign_up` set to `invited`, nobody can create an
account in the tenant by themselves:

```sh
curl -s -X PATCH $CHABI/api/v1/tenants/$TENANT_ID/policy -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"sign_up":"invited"}'
```

Each way to sign up then answers `403 sign_up_closed`, over REST, GraphQL and gRPC:

- registration (`POST /api/v1/auth/register`);
- [OPAQUE](#opaque-sign-in-experimental) sign-up, at the start and at the finish;
- a sign-in with [Google, GitHub or another provider](#sign-in-with-google-or-github) whose
  account is not linked to a user, whatever the provider's `allow_sign_up` says. The audit
  trail has `user.external.failed` with the reason `sign_up_closed`;
- registration in the [tutorial-compatibility API](legacy-tutorial-api.md), which is REST
  only and has its own error format.

What stays the same:

- **Administrators can still create users** (`POST /api/v1/tenants/{tenant_id}/users`).
- **Administrators can still [invite people](#invitations)** (new, not independently reviewed), and
  the person can accept.
- **Everyone who has an account still signs in,** also with a provider account that is already
  linked. A signed-in user can still link one.
- **The answer does not say who has an account.** It is the same for a new address and for one
  that has an account.

The setting applies from the next request on every instance. A sign-up that Chabi is already
handling at that moment may still finish. Setting `sign_up` back to `open` lets people sign up
again.

**Close sign-up only once every instance runs this version.** An instance on the previous
version does not know the setting, and people can still sign up there.

### Enrolment at sign-in

When `mfa_required` covers a user who has not set MFA up, the right password opens no
session. Chabi answers `401 mfa_enrollment_required` instead, and the user sets up an
authenticator app before signing in. Account status and email verification are checked
first, as for any sign-in.

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User
    participant A as Your application
    participant K as Chabi
    U->>A: email + password
    A->>K: POST /api/v1/auth/login
    K-->>A: 401 mfa_enrollment_required (enrollment_token, expires_in)
    A->>K: POST /api/v1/auth/login/mfa/enroll (enrollment_token)
    K-->>A: secret, otpauth_uri, expires_in
    A->>U: show the QR code, ask for the first code
    U->>A: code
    A->>K: POST /api/v1/auth/login/mfa (enrollment_token, mfa_code)
    K->>K: check the token and the code · turn MFA on<br/>end the user's other sessions · open the session
    K-->>A: access_token, refresh_token, user, recovery_codes
```

```sh
# 1. The first step answers 401, with the token in error.details:
# {"error":{"code":"mfa_enrollment_required","message":"…",
#           "details":{"enrollment_token":"…","expires_in":"600"}}}

# 2. With the same application's credentials, start setting up the authenticator app.
#    No user token is needed. Show otpauth_uri as a QR code.
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/login/mfa/enroll \
  -H 'Content-Type: application/json' -d '{"enrollment_token":"…"}'
# {"data":{"secret":"JBSW…","otpauth_uri":"otpauth://totp/…","expires_in":600}, …}

# 3. Send the app's first code with the same token. MFA is now on, and the user is signed in.
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/login/mfa \
  -H 'Content-Type: application/json' -d '{"enrollment_token":"…","mfa_code":"123456"}'
# {"data":{"access_token":"…","refresh_token":"…", …, "recovery_codes":["ABCD-EFGH-IJKL-MNOP", … ten in all]}, …}
```

**Show the recovery codes to the user once and ask them to save them.** They are in this
answer only. In the [authorization code flow](#authorization-code-flow-with-pkce), send the
authorization request again with `enrollment_token` and `mfa_code` in place of `email` and
`password`; the answer carries the `recovery_codes` next to the code.

- **Every first step can end this way:** a password,
  [OPAQUE](#opaque-sign-in-experimental) (experimental) and
  [Google, GitHub or a generic provider](#sign-in-with-google-or-github) (new, not
  independently reviewed). A [passkey](#passkey-sign-in) sign-in (new, not independently
  reviewed) meets the rule, and so does a
  [remembered device](#remembering-a-device-for-mfa) for a user who has MFA.
- **The `enrollment_token` lasts 10 minutes** and belongs to the application that got it.
  Chabi does not store it. Keep it private and do not store it either: whoever holds it can
  set up the user's authenticator. It stops working once the user's MFA is on (so it works
  once), and when the password changes or the user is disabled. It still works if the
  tenant turns the rule off in the meantime.
- **Calling `/login/mfa/enroll` again** replaces the secret that is waiting.
- **A wrong code** answers `401 invalid_mfa_code` and does not count towards a lock; the
  rate limit still applies. Try again with the same token.
- **Turning MFA on here does what [turning it on](#turning-it-on) does:** it ends the user's
  other sessions and shared sign-ins, and the user gets an email.
- **Single sign-on** (not ready) accepts an `enrollment_token` only after a password.
- **The tutorial-compatibility sign-in** has no second step, so it refuses users the rule
  covers, as it refuses users who have MFA (`invalid_credentials`).

| Status | Code | What to do |
|---|---|---|
| 401 | `invalid_enrollment_token` | Sign in again. The token expired, belongs to another application, the password changed, the user is no longer active, or MFA is on already. |
| 401 | `invalid_mfa_code` | Ask for another code. The same token still works until it expires. |
| 401 | `invalid_mfa_token` | An `enrollment_token` was sent as `mfa_token`. |
| 400 | `invalid_request` | Both tokens, or the `enrollment_token` with a security-key field, were sent. |
| 400 | `invalid_input` | The `enrollment_token` was sent with an OPAQUE field in an authorization request. |
| 409 | `mfa_not_started` | No setup is waiting, or it is older than 10 minutes. Call `/login/mfa/enroll` again. |
| 409 | `mfa_busy` | Another request with the same token turned MFA on or changed the setup first. |
| 403 | `mfa_unavailable` | Chabi has no `CHABI_MFA_KEY`. A user the rule covers cannot sign in. |

**The first set-up is trust on first use.** Until a covered user has set MFA up, whoever
knows their password (or controls their account at a linked provider) can set up their own
authenticator. The same holds after an administrator [turns a user's MFA
off](#if-a-user-loses-their-codes). The user is told by email. Turning on
`CHABI_REQUIRE_EMAIL_VERIFICATION` at least means the address was verified first.

### What turning a rule on does

| Change | Users and sessions |
|---|---|
| `mfa_required` to `all` | A session opened with a second step, a passkey or a remembered device keeps working. Every other session of the tenant is refused from its next check by Chabi on: refresh (`invalid_refresh_token`), code exchange (`invalid_grant`), Chabi's own API (`invalid_token`) and introspection (`active: false`). A user without MFA is asked to set it up at the next sign-in. |
| Sessions opened before this version | They recorded no sign-in method, so they count as "no second step" and are refused, even for users who did use MFA. The cost is one more sign-in. |
| `mfa_required` to `admins` | The same, for the users who hold `chabi:admin`, directly or [through a group](authorization.md#administrators-through-a-group). For a user given it later, also by joining such a group, the sessions that do not meet the rule are refused from their next check on, for as long as the user holds it. |
| `mfa_required` back to `off` | Nothing ends. Users keep the MFA they set up. |
| A longer `password_min_length` | Applies to passwords set from now on. |
| A lower `max_failed_logins` or a longer `lockout_seconds` | Applies to the next wrong attempt. A user already at or over the new threshold is locked by their next wrong attempt. A running lock keeps its end time. |

**Nothing is revoked by the change itself;** the checks refuse the sessions. Turning the
rule off again brings back sessions that have not expired or been revoked, with the same
refresh tokens. With `admins`, so does taking `chabi:admin` away from the user: if they lose
the role or leave the group, their refused sessions work again. To end sessions for good,
revoke them: `GET /api/v1/tenants/{tenant_id}/sessions?user_id=…&active=true&limit=100` lists
them, refused ones too, and `DELETE /api/v1/tenants/{tenant_id}/sessions/{id}` ends one. Read
[every page](api.md#pagination-and-filtering), as sessions on a page you do not read stay open.

A shared sign-in ([single sign-on](configuration.md#single-sign-on-not-ready), not
ready) opened without a second step is not used either: opening an application from it
answers `login_required`, with no session and no code, and the sign-in that follows asks
for the second step or for enrolment. It does not end, so turning the rule off, or taking
`chabi:admin` away under `admins`, brings it back too. Revoking sessions does not end it
either; `DELETE /api/v1/tenants/{tenant_id}/users/{id}/sso-sessions` does, with the sessions
opened from it. Disabling the user ends all of their sessions and shared sign-ins.

**Access tokens that your applications verify themselves** stay valid until they expire,
as with any revocation; use [introspection](#verifying-tokens-in-your-application) where
that matters.

While the rule covers a user, the user cannot turn MFA off (`403 mfa_required_by_policy`).
An administrator still can, for a user who lost their authenticator; the user then sets it
up again at the next sign-in. Sessions opened with a second step before that keep working.

### How the user signed in: `amr` and `auth_time`

Access tokens, ID tokens and [introspection](#verifying-tokens-in-your-application) say how
and when the user signed in, so your APIs can check for a second step themselves. **Chabi
puts these values in `amr`:**

| The user signed in with | `amr` |
|---|---|
| A password (checked by Chabi, or with OPAQUE) | `["pwd"]` |
| A password and an authenticator app code | `["pwd", "otp", "mfa"]` |
| A password and a recovery code | `["pwd", "mfa"]` |
| A password and a security key | `["pwd", "user", "mfa"]` |
| A passkey | `["user", "mfa"]` |
| A password on a remembered device | `["pwd"]` |
| Google, GitHub or a generic provider | no `amr` (with a code after it: `["otp", "mfa"]`) |

`mfa` means a second step was checked in that sign-in, or a passkey stood in for both. A
remembered device meets the tenant's rule but adds no `mfa`: the tenant allows that with
`mfa_remember_days`. Chabi does not check attestation, so `user` does not say what kind of
authenticator it was. Sessions opened before this version have no `amr`. A refresh keeps
the session's `amr` and `auth_time`. Client-credentials tokens carry neither. Introspection
reads both from the session, not the token. In Go, `jwt.Claims.AMR` and `AuthTime` hold
them.

`auth_time` is when the user signed in, in seconds since the Unix epoch (after the second
step, when there was one). A session opened from a shared sign-in has the shared sign-in's
time.

## Invitations

**New, not independently reviewed.** An administrator invites a person by email address. The
person opens the invitation, chooses a password, and gets an account with the roles, the
[groups](authorization.md#groups) and the values of [user fields](user-fields.md) that the
administrator chose. It works over REST, GraphQL and gRPC, also while the tenant has
[closed sign-up](#closing-sign-up).

1. The administrator creates the invitation, and Chabi mails its **token** to the person, as a
   link to your app.
2. Your app sends the token to Chabi and shows the person what the invitation is for.
3. The person chooses a password, and your app accepts the invitation. That creates the account.
4. The person signs in. Accepting does not do that, so [MFA rules](#tenant-policy) apply as at
   every sign-in.

### Inviting a person

Only an administrator of the tenant or the root admin key can do this:

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/invitations -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"grace@example.com","name":"Grace Hopper","role_ids":["'$ROLE_ID'"],
       "group_ids":["'$GROUP_ID'"],"fields":{"department":"Research"}}'
# {"data":{"invitation":{"id":"…","email":"grace@example.com","status":"pending","mailed":true,
#          "expires_at":"…", …}}, …}
```

| Member | Meaning |
|---|---|
| `email` | The address of the person. `409 email_taken` if it has an account in the tenant |
| `name` | Optional. The person can choose another one |
| `role_ids`, `group_ids` | Optional: the IDs of roles and groups of the tenant, at most 50 different ones of each |
| `fields` | Optional: values by the name of the field, also of fields that only administrators edit. At most 2048 bytes of JSON for the fields with `edit: user`, and 2048 bytes for those with `edit: admin` |
| `expires_in_seconds` | How long the invitation works: 3600 (an hour) to 2592000 (30 days). 604800 (7 days) if you leave it out |
| `send_email` | `true` if you leave it out. With `false`, [you send the token yourself](#sending-the-token-yourself) |

- **An address has one open invitation in a tenant.** Inviting it again revokes the earlier one, and
  the earlier token stops working. So if an answer is lost, invite again. There is no
  `Idempotency-Key`.
- **`mailed` does not say that the email arrived.** Chabi sends it in the background, once. If the
  mail server refuses it, only the log says so.
- **`CHABI_MAILER=log` writes the token to the log** and still counts as mailed. It is for
  development only.
- **If two administrators invite one address at the same moment,** one of them can get `409 conflict`.
  Nothing is mailed for that call.

### Sending the token yourself

With `"send_email": false`, Chabi mails nothing. The answer has the token, this one time:

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/invitations -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"email":"grace@example.com","send_email":false}'
# {"data":{"invitation":{"id":"…","mailed":false, …},"token":"chi_…"}, …}
```

**The address is then not verified,** because Chabi cannot know that the person can read its mail.
After the person accepts, Chabi sends the usual [verification email](#email-verification). With
`CHABI_REQUIRE_EMAIL_VERIFICATION=true`, they cannot sign in before they have confirmed the address.

If Chabi mailed the token, the address counts as verified. This is about the current token: a resend
decides it anew.

### The page that the link opens

Set [`CHABI_INVITATION_URL`](configuration.md#email) to a page of your app, such as
`https://app.example.com/invite?token={token}`. Without it, the email has the bare token. The page
asks what the invitation is for:

```sh
curl -s -X POST $CHABI/api/v1/auth/invitations/inspect -H 'Content-Type: application/json' \
  -d '{"client_id":"'$CLIENT_ID'","token":"'$INVITATION_TOKEN'"}'
# {"data":{"tenant_name":"Acme","email":"grace@example.com","name":"Grace Hopper","expires_at":"…"}, …}
```

Then it accepts the invitation:

```sh
curl -s -X POST $CHABI/api/v1/auth/invitations/accept -H 'Content-Type: application/json' \
  -d '{"client_id":"'$CLIENT_ID'","token":"'$INVITATION_TOKEN'","password":"correct horse battery",
       "fields":{"nickname":"Amazing Grace"}}'
# 201 with the user, as registration answers it
```

`nickname` is a [user field](user-fields.md) with `edit: user`. Leave `fields` out if your tenant has none.

- **The token is a secret in a link.** Whoever has it can create the account, with everything that the
  invitation gives. The page should load no third-party content, and should remove the token from the
  address bar. Send the token to Chabi in the request body only, and do not log it. Keep the query string
  of this page out of access logs, also those of a proxy in front of it.
- **The application must be of the invitation's tenant.** It identifies itself as for registration: a
  confidential one also sends its secret.
- **`name`** replaces the name in the invitation, `""` with none. Leave it out to keep the name.
- **`fields`** takes only fields with `edit: user`. A value that is left out stays as the administrator
  set it, and `null` clears it.
- **A field with `required_at_sign_up` needs a value,** from the invitation or from the person.
  [`sign-up-fields`](user-fields.md#the-sign-up-form) lists the fields for the form. Inspecting does
  not say which values the administrator has filled in.
- **The tenant's password rules** are the ones at the moment of accepting.
- **A password, name or value that is refused does not use the token up.** The person can try again.

| Answer | Meaning |
|---|---|
| `400 invalid_verification_token` | The token does not work. It is unknown, used, expired, revoked, replaced, of another tenant, or [for an administrator whose sender is none any more](#what-the-person-gets). The answer is always the same, and comes before anything about the password |
| `400 validation_failed` | The password, the name or a value is refused |
| `409 email_taken` | The address has got an account since. That account is not changed, and the invitation stays open. The person signs in or [resets the password](#password-reset). **Somebody else can have registered the address without owning it.** So before an administrator gives this account any roles, the person should reset the password, which needs their mailbox. Then give the roles by hand and revoke the invitation |
| `409 invitation_in_progress` | Only with MongoDB: another request is accepting the invitation. Try again in a minute |

Inspecting does not check whether the address has an account. Accepting does. So whoever has a token
that works can learn it.

### Accepting with OPAQUE (experimental)

**Experimental, off by default, not independently reviewed.** With [OPAQUE](#opaque-sign-in-experimental)
on, the person can accept without sending the password. Send the `token` in both requests:

1. `POST /api/v1/auth/opaque/invitation/start` with `registration_request`, and `name` and `fields` as
   above. It answers `registration_id`, `registration_response` and `expires_in` (5 minutes). An
   address that has an account answers `409 email_taken` here already.
2. `POST /api/v1/auth/opaque/invitation/finish` with `registration_id` and `record`. It answers as
   `accept` does.

- **Chabi cannot check the password,** so your app must refuse weak and breached passwords itself.
- **The start does not use the token up.** The finish checks the token again. A `registration_id`
  finishes only with the token that started it, and that token works once. If somebody resends or replaces
  the invitation in between, start again with the new token.
- **Values are checked at the start.** The finish drops one whose field was deleted or taken from users
  in between. It does not check a value again against `options` or a `max_length` that got narrower.

### What the person gets

- **Roles and groups that were deleted since the invitation was sent are left out.** The rest is given.
- **An invitation that gives `chabi:admin`,** by a role or through a group, works only while the one who
  sent it last is still an active administrator of the tenant. An administrator who lost that right
  cannot come back through an invitation of their own. The root admin key always counts. Chabi judges
  this each time the token is used, by what the roles and groups give then.

### Managing invitations

| Operation | Endpoint |
|---|---|
| List, newest first | `GET /api/v1/tenants/{tenant_id}/invitations`, with `status` as `pending`, `accepted`, `revoked` or `expired` if you want only those |
| Read | `GET /api/v1/tenants/{tenant_id}/invitations/{id}` |
| Send again | `POST /api/v1/tenants/{tenant_id}/invitations/{id}/resend` |
| Revoke | `DELETE /api/v1/tenants/{tenant_id}/invitations/{id}` |

- **Sending again** makes a new token, and the old one stops working. It takes `expires_in_seconds` and
  `send_email`, with the defaults of a new invitation and not the earlier choice. The caller becomes the
  sender. It works for a pending and for an expired invitation.
  Whoever sends it again answers for all that it gives, `chabi:admin` too, also if the first sender is no
  longer an administrator. Look at its roles and groups first.
- **Roles, groups, values and the name cannot be changed.** Invite the address again instead.
- **An accepted or revoked invitation is closed.** Sending it again or revoking it answers
  `409 invitation_closed`.
- **Field values are cleared** when the invitation is accepted, revoked or replaced. Once it has expired,
  no answer shows them, and the next hourly clean-up deletes them. **Sending an expired invitation again
  does not bring them back:** if it had values, invite the address again.
- **The invitation is deleted about 30 days** after it was accepted, revoked or replaced, or after it
  expired. Until then it has the address and the name, also if you delete the user. The audit events stay.
- **If you delete a user, also revoke a pending invitation for that address.** Otherwise its link can create
  the account again.
- **If two calls change one invitation at the same moment,** one can get `409 conflict`. A resend that
  loses mails nothing, so the token of the other one works.
- **On MongoDB** there is [more to know](deployment.md#invitations-on-mongodb) about clocks, crashes and
  deleted users.

### Audit events of invitations

| Event | Metadata |
|---|---|
| `invitation.created`, `invitation.resent` | `mailed`; `grants_admin` = `true` if it gives `chabi:admin`; `roles` and `groups`, the IDs with spaces between them; `fields`, the names of the fields; and `replaced`, the ID of the invitation that a new one replaced |
| `invitation.revoked` | None. The `created` event of the same invitation has the roles and groups |
| `invitation.accepted` | `user_id`, `email_verified`, `grants_admin`, and the IDs in `skipped_roles` and `skipped_groups` that did not exist any more. `recovered` = `true` [on MongoDB](deployment.md#invitations-on-mongodb), after an acceptance that had stopped |
| `invitation.refused` | `reason` = `sender_not_admin`: somebody used the token of an invitation that gives `chabi:admin`, and its sender is no administrator any more |
| `user.registered` | `client_id`, `flow` = `invitation`, `fields`, and `recovered` as above |

The target is the invitation, and the new user for `user.registered`. **No event has the address, the
name, a value or the token,** and so no [webhook](integration.md#receiving-webhooks) has them. A
webhook needs the filter `invitation.*`: `user.*` matches only the last event of the table. Read the
invitation or the user to get the address.

## Security keys (WebAuthn)

**New, not independently reviewed. REST, GraphQL and gRPC.** A user who has MFA can add
security keys and passkeys (WebAuthn) and use one in place of a code at the second step of
sign-in. **A key is a second factor only.** The password still comes first. Signing in with
a passkey alone, with no password, is a separate feature: see [passkey sign-in](#passkey-sign-in).
Chabi makes no claim of FIDO certification or full WebAuthn conformance.

- **TOTP and recovery codes must be on first.** Keys belong to the user's MFA record. When
  MFA is turned off, reset by an administrator or set up again, the keys stop working, and
  adding keys again starts from none.
- **Adding a key needs the password and an MFA code.** The code is used up and counts
  towards the MFA lock. A user with an OPAQUE record has no password to give, so a sign-in
  in the last 5 minutes stands in for it. **Removing a key needs the password.**
- **A key never changes MFA by itself.** A WebAuthn answer can only finish a sign-in that
  started with a password and an `mfa_token`. Codes are still needed to turn MFA off or to
  replace the recovery codes.
- **Up to 10 keys for each user.** Chabi checks this when adding starts and when it is
  confirmed, so requests sent at the same moment can go slightly over.
- Users get an email when a key is added or removed.

It is on whenever the server is built with the WebAuthn verifier, and the `chabi` command
always is: there is no setting to turn it on or off. If a build has no verifier, every route
and field below answers `404 not_found`. It also needs [`CHABI_MFA_KEY`](configuration.md#multi-factor-authentication).

### Set up the application

An application uses security keys only when it has **both** `webauthn_rp_id` and
`webauthn_origins`. Setting only one answers `400 validation_failed`. Set them when you
create the application, or later with `PATCH /api/v1/tenants/{tenant_id}/applications/{id}`;
empty values turn keys off for the application.

```sh
curl -s -X PATCH $CHABI/api/v1/tenants/$TENANT_ID/applications/$APP_ID \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"webauthn_rp_id":"example.com","webauthn_origins":["https://app.example.com"]}'
```

- **`webauthn_rp_id`** is the relying party ID: a lowercase host name with no scheme, port
  or path, not an IP address, and at least two labels (`example.com`), or exactly
  `localhost`.
- **`webauthn_origins`** lists where the browser or app may be when it asks the key. At most
  20 of these:
  - `https://<host>[:port]`, where the host is the relying party ID or a subdomain of it;
  - `http://localhost[:port]`, only when the relying party ID is `localhost`;
  - `android:apk-key-hash:<hash>`, with 43 base64url characters, for a native Android app.
- **A key is tied to the relying party ID.** If you change the ID, the keys added under the
  old one are no longer offered or accepted, and codes still work. Applications of one
  tenant that use the same ID use the same keys.
- **Chabi checks the origin and the relying party ID** in every response, so a response made
  for another site does not verify. That is what these checks do. They do not stop a user
  from approving a key on a page that really is your app's origin but was changed by an
  attacker. See [the security model](security.md#security-keys-webauthn).

### Adding a key

Each call uses the user's access token. The key is for the relying party of the application
that signed the user in.

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User and browser
    participant A as Your application
    participant K as Chabi
    U->>A: password + code
    A->>K: POST /api/v1/users/me/mfa/webauthn
    K-->>A: registration_id, public_key (options), expires_in
    A->>U: navigator.credentials.create
    U-->>A: credential
    A->>K: POST /api/v1/users/me/mfa/webauthn/confirm
    K->>K: use up the registration · check the response
    K-->>A: 201 the key (id, name, created_at, backed_up)
```

```sh
# 1. Check the password and a code, and get the options for the browser.
curl -s -X POST $CHABI/api/v1/users/me/mfa/webauthn -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"password":"correct horse battery","mfa_code":"123456"}'
# {"data":{"registration_id":"…","public_key":{…},"expires_in":300}, …}

# 2. Within 5 minutes, send the browser's answer and a name for the key.
curl -s -X POST $CHABI/api/v1/users/me/mfa/webauthn/confirm -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"registration_id":"…","name":"Office key","credential":{…}}'
# {"data":{"id":"…","name":"Office key","created_at":"…","backed_up":false}, …}
```

The options offer ES256, EdDSA and RS256 (in that order), prefer a discoverable credential
and user verification "preferred" (neither is required), and ask for no attestation.
Chabi accepts any attestation statement that the library verifies, and trusts none: the
authenticator model is stored but not used. User presence is always required.
Binary fields are base64url without padding. The key's name is 1 to 64 characters.

| Task | Call | Needs |
|---|---|---|
| List the user's keys | `GET /api/v1/users/me/mfa/webauthn` | – |
| Add a key | `POST /api/v1/users/me/mfa/webauthn`, then `/confirm` | Password and a code |
| Remove a key | `POST /api/v1/users/me/mfa/webauthn/{id}/remove` | Password |

`GET /api/v1/users/me/mfa` also says how many keys the user has (`webauthn_credentials`). The
list and the keys' routes count against the per-IP credential limit, as the other
`/users/me/mfa/` routes do, so a screen that polls the list will be limited.

Some errors only matter here:

| Status | Code | What to do |
|---|---|---|
| 409 | `webauthn_not_configured` | The application has no `webauthn_rp_id` and `webauthn_origins`. |
| 409 | `too_many_webauthn_credentials` | The user has 10 keys. Remove one. |
| 409 | `webauthn_credential_exists` | This authenticator is already registered for this relying party, by this user or another. Use another one. |
| 400 | `invalid_webauthn_registration` | The answer did not verify, or the registration was used, expired or is unknown. Start again. A registration is used up whatever happens, once the name and credential have passed the first checks. |

The browser side. Newer browsers can read the options as they are:

```js
const start = await api.post('/api/v1/users/me/mfa/webauthn', { password, mfa_code });
const { registration_id, public_key } = start.data;

const options = PublicKeyCredential.parseCreationOptionsFromJSON(public_key);
const credential = await navigator.credentials.create({ publicKey: options });

await api.post('/api/v1/users/me/mfa/webauthn/confirm', {
  registration_id,
  name: 'Office key',
  credential: credential.toJSON(),
});
```

Without those functions, decode `challenge`, `user.id` and every `id` in
`excludeCredentials` from base64url yourself before calling `navigator.credentials.create`,
and encode `rawId`, `clientDataJSON`, `attestationObject` and the rest of the result back to
base64url without padding. Everything `toJSON()` produces is what Chabi expects, up to 64 KiB.

### Signing in with a key

After the password, Chabi answers `401 mfa_required` as before. When the user has a key for
this application's relying party, `error.details` also has `"webauthn": "true"`, so your
screen can offer the key. (Someone who knows the password can therefore learn that the user
has a key.) The app asks Chabi for a challenge, asks the browser to sign it, and sends
the answer in place of a code:

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User and browser
    participant A as Your application
    participant K as Chabi
    A->>K: POST /api/v1/auth/login (password)
    K-->>A: 401 mfa_required (mfa_token)
    A->>K: POST /api/v1/auth/login/mfa/webauthn (mfa_token)
    K-->>A: challenge_id, public_key (options), expires_in
    A->>U: navigator.credentials.get
    U-->>A: credential
    A->>K: POST /api/v1/auth/login/mfa<br/>(mfa_token, webauthn_challenge_id, webauthn_credential)
    K->>K: use up the challenge · count the guess<br/>check the response and the sign count
    K-->>A: access_token, refresh_token, user
```

```sh
# 1. Ask for a challenge, with the application's credentials and the mfa_token.
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/login/mfa/webauthn \
  -H 'Content-Type: application/json' -d '{"mfa_token":"…"}'
# {"data":{"challenge_id":"…","public_key":{…},"expires_in":300}, …}

# 2. After the browser has signed it, finish within 5 minutes.
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/login/mfa \
  -H 'Content-Type: application/json' \
  -d '{"mfa_token":"…","webauthn_challenge_id":"…","webauthn_credential":{…}}'
```

- **Send either a code, or both WebAuthn fields.** A request that mixes them, or sends only
  one, answers `400 invalid_request`. A request with only a code works as before.
- **A challenge is for one use.** It is 32 random bytes, bound to the user, the application
  and the `mfa_token`'s MFA record, and used up by the finishing step whether or not the
  answer is right.
- **A wrong answer counts like a wrong code,** before Chabi checks it, and shares the same
  [lock](#wrong-codes). A wrong key, a wrong origin, an unknown key, a used or expired
  challenge and a sign count that did not go up all answer the same
  `401 invalid_webauthn_credential`. Asking for a challenge counts nothing, but a locked
  user gets `423 account_locked` there too.
- **`409 webauthn_not_available`** means the user has no key for this application's
  relying party. Ask for a code instead. `409 webauthn_not_configured` means the
  application has no relying party.
- **The sign count** is checked when either the saved or the new count is not zero: a new
  count that is not higher is refused, and the audit log gets
  `user.mfa.webauthn_clone_suspected`. Many passkeys always send zero, and zero after zero
  is allowed, so for them this check does nothing.

For the [authorization code flow](#authorization-code-flow-with-pkce), send the answer to
`POST /api/v1/oauth/authorize` with `mfa_token`, `webauthn_challenge_id` and
`webauthn_credential` in place of `email` and `password`, as with a code. **A browser-only
app with a public client** needs no secret anywhere:

1. `POST /api/v1/oauth/authorize` with the email and password (and the PKCE parameters).
   The answer is `mfa_required` with an `mfa_token`.
2. `POST /api/v1/auth/login/mfa/webauthn` with `client_id` and the `mfa_token`, and no
   secret. The request must come from one of the application's `allowed_origins`.
3. `navigator.credentials.get` with the options.
4. `POST /api/v1/oauth/authorize` again with the same PKCE parameters, the `mfa_token` and
   the two WebAuthn fields.

```js
const options = PublicKeyCredential.parseRequestOptionsFromJSON(start.data.public_key);
const credential = await navigator.credentials.get({ publicKey: options });
const body = { mfa_token, webauthn_challenge_id: start.data.challenge_id,
               webauthn_credential: credential.toJSON() };
```

Without `parseRequestOptionsFromJSON`, decode `challenge` and each `allowCredentials[].id`
from base64url yourself, and encode the result back.

GraphQL uses `beginWebauthnLogin` and the `webauthnChallengeId` and `webauthnCredential`
arguments of `loginMfa` and `authorize` (the credential is a JSON string); gRPC uses
`BeginWebAuthnLogin` and `webauthn_challenge_id` and `webauthn_credential_json`. See
[GraphQL](graphql.md#security-keys-webauthn) and [gRPC](grpc.md#security-keys-webauthn).

### Native apps

- **Android:** list the app as an origin, `android:apk-key-hash:<hash>`, with 43 base64url
  characters. Chabi accepts an answer from that origin if the rest of it verifies. It does
  not check how the app is tied to your domain; Android and your Digital Asset Links file do.
- **iOS:** the app reports an `https://` origin for your domain, so list that origin. The
  domain must list the app in its associated domains (`webcredentials:`). Apple checks
  that, not Chabi.

The tests use a software authenticator that sends these origins. They do not use a real
phone, so check the platform side with your own devices.

### Limits

- The tests use ES256 and EdDSA keys. RS256 is offered in the options, but no test
  registers or signs in with an RSA key.
- Chabi accepts a registration in any RSA key size the library accepts, and does not set a
  minimum.
- Only the keys of the user's current MFA are used. If MFA is turned off, a leftover key
  record on MongoDB, which can happen if the delete fails, never counts and is replaced when
  the same authenticator is added again.
- Chabi does not check attestation, so it cannot tell you which authenticator makes were
  allowed. It also does not require user verification (PIN or biometrics).

The [security model](security.md#security-keys-webauthn) lists what keys protect against and
their limits.

## Passkey sign-in

**New, not independently reviewed. Off by default. REST, GraphQL and gRPC.** A user who has
added a passkey (a discoverable WebAuthn credential, unlocked on the device with a PIN or
biometrics) can sign in with it and type no password. Chabi makes no claim of FIDO
certification or full WebAuthn conformance. It is for browser apps. Passkeys in Android,
iOS and Flutter apps are a later stage, and nothing here says they work. The
[security model](security.md#passkey-sign-in) lists what passkeys protect against, and their
limits.

- **It is off unless `CHABI_PASSKEYS=true`.** It needs the WebAuthn verifier, which the
  `chabi` command always has (with `true` and no verifier, Chabi does not start). While it is
  off, every passkey route answers `404 not_found`, and so does any passkey field on
  `authorize`. See [configuration](configuration.md#passkeys).
- **An application uses passkeys only when it has `webauthn_rp_id` and `webauthn_origins`.**
  They are the same two settings that [security keys](#set-up-the-application) use, with the
  same rules. Without them, adding a passkey or starting a sign-in answers
  `409 webauthn_not_configured`. There is no per-tenant or per-application switch.
- **A passkey is never the only way in.** There is no passkey sign-up and no way to remove
  the password. A user adds a passkey after signing in the usual way, and a passkey never
  counts as a sign-in method for `last_sign_in_method`, so removing one is always allowed.
  A user who has only provider accounts linked may add passkeys, but still cannot unlink the
  last of those accounts.
- **A passkey sign-in with user verification skips the MFA code.** The passkey stands in for
  the first factor and the second: a user with TOTP gets tokens, never `mfa_required`, and
  the remembered-device step is not used. Chabi does not check attestation, so it **trusts
  the authenticator's own user verification (UV) flag**, and that flag is what lets the
  sign-in skip the code. An answer without UV is refused, not turned into `mfa_required`.
- **Security keys and passkeys are separate lists.** A security key (a second factor) is
  listed at `/api/v1/users/me/mfa/webauthn`, and a passkey at `/api/v1/users/me/passkeys`.
  Neither list shows the other, adding one does not add the other, and the passkey list is
  not part of MFA: turning MFA off or resetting it does not touch passkeys. Existing
  security keys are not converted; a user registers a new passkey. Show two lists on your
  account screen, with labels that tell them apart, for example "Security keys (second step
  after your password)" and "Passkeys (sign in without a password)".
- **A password change keeps passkeys. A password reset removes every one,** and the reset
  email says so for a user who has passkeys. The user adds new ones after signing in again.
  An administrator's MFA reset does not touch passkeys. Administrators can list and remove a
  user's passkeys (below).

### Add a passkey

Each call uses the user's access token. The passkey is for the relying party of the
application that signed the user in.

| Task | Call | Needs |
|---|---|---|
| List the user's passkeys | `GET /api/v1/users/me/passkeys` | – |
| Start adding | `POST /api/v1/users/me/passkeys` with `password` (and `mfa_code` if the user has MFA) | Password, and a code if MFA is on |
| Finish adding | `POST /api/v1/users/me/passkeys/confirm` with `registration_id`, `name`, `credential` | – |
| Remove one | `POST /api/v1/users/me/passkeys/{id}/remove` with `password` | Password |

```sh
curl -s -X POST $CHABI/api/v1/users/me/passkeys -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"password":"…","mfa_code":"123456"}'
# {"data":{"registration_id":"…","public_key":{…creation options…},"expires_in":300}}
```

```js
const start = await api.post('/api/v1/users/me/passkeys', { password, mfa_code });
const options = PublicKeyCredential.parseCreationOptionsFromJSON(start.data.public_key);
const credential = await navigator.credentials.create({ publicKey: options });
await api.post('/api/v1/users/me/passkeys/confirm', {
  registration_id: start.data.registration_id,
  name: 'Laptop',
  credential: credential.toJSON(),
});
```

- **A user without a password** (an OPAQUE record, or none, as after a social sign-up) sends
  no password. A sign-in in the last 5 minutes stands in for it, and a passkey sign-in counts
  as one. If MFA is on, a code is still needed, and it is used up.
- **The options ask for a discoverable credential and user verification** (`residentKey` and
  `userVerification` are `"required"`) and no attestation, and ask the browser to report
  `credProps`. `excludeCredentials` lists the user's passkeys for this relying party, and
  **not** their security keys, so a user can register a passkey on an authenticator that
  already holds a security key. Passkeys use their own user handle, so they never replace a
  security key on the device.
- **Chabi refuses a registration without user verification** (`400 invalid_passkey_registration`).
  If the browser reports `credProps.rk` as `false`, the passkey is refused with
  `400 passkey_not_discoverable`. If the browser does not report it, Chabi stores the passkey,
  and one the authenticator did not keep as discoverable never shows in the sign-in picker.
  The user can remove it on the account screen.
- **The name is 1 to 64 characters. Up to 10 passkeys for each user** (`409 too_many_passkeys`).
  Chabi checks this when adding starts and when it is confirmed, so requests sent at the same
  moment can go slightly over.
- **A registration works once** and lasts 5 minutes. A registration that fails on the answer
  is used up: start again. An authenticator already registered for this relying party, by this
  user or another, or as a security key, answers `409 passkey_exists`.
- The list shows `id`, `name`, `created_at`, `last_used_at` (empty until first used) and
  `backed_up`. Users get an email when a passkey is added or removed.
- **Administrators** list a user's passkeys with
  `GET /api/v1/tenants/{tenant_id}/users/{id}/passkeys` and remove one with
  `DELETE /api/v1/tenants/{tenant_id}/users/{id}/passkeys/{passkey_id}`. The removal is
  audited.

### Signing in with a passkey

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User and browser
    participant A as Your application
    participant K as Chabi
    U->>A: Sign in with a passkey
    A->>K: POST /api/v1/auth/passkey/start (client_id)
    K-->>A: challenge_id, public_key (request options), expires_in
    A->>U: navigator.credentials.get
    U-->>A: the passkey's answer (PIN or biometrics)
    A->>K: POST /api/v1/auth/passkey/finish (challenge_id, credential)
    K-->>A: access and refresh tokens, user
```

```js
const start = await api.post('/api/v1/auth/passkey/start', { client_id });
const options = PublicKeyCredential.parseRequestOptionsFromJSON(start.data.public_key);
const credential = await navigator.credentials.get({ publicKey: options });
const login = await api.post('/api/v1/auth/passkey/finish', {
  client_id, challenge_id: start.data.challenge_id, credential: credential.toJSON(),
});
```

- **Start takes no email.** It authenticates the application as the security-key sign-in does:
  a public application sends only `client_id`, from an allowed origin, and a confidential
  one its secret. It returns `challenge_id`, `public_key` and `expires_in` (300). The options
  have an empty `allowCredentials` and `userVerification: "required"`, so the authenticator
  offers the passkeys it holds for the relying party. They work with the browser's
  conditional UI (`mediation: "conditional"` on an email field), and Chabi claims no more
  than that the options work with it.
- **Finish answers as `/api/v1/auth/login` does** for a completed sign-in, and takes the
  `device_token` field the same way. It never answers `mfa_required`.
- **For the authorization code flow,** send `passkey_challenge_id` and `passkey_credential`
  to `POST /api/v1/oauth/authorize` in place of every other credential field. The same
  [rules](#authorization-code-flow-with-pkce) apply: the code goes to the redirect URI your
  app registered. Mixing these fields with email, password, MFA, OPAQUE, social or
  security-key fields answers `400 invalid_request`. Single sign-on refuses them.
- **Every failed answer is the same `401 invalid_passkey`:** wrong origin or relying party
  ID, an unknown passkey, a used, expired or other application's challenge, a missing user
  verification, a user handle that does not match, a changed backup-eligible flag, a sign
  count that did not go up. The audit trail tells them apart (`user.passkey.login_failed`
  with a fixed `reason`). Nothing counts against a per-user lock, so no one can lock a user
  out by sending bad answers.
- **A challenge works once,** is random, lasts 5 minutes and is bound to the application.
- **A passkey sign-in does not clear the wrong-password count.** A user who is locked by wrong
  passwords gets `423 account_locked`, as with a social sign-in. The lock on MFA codes is not
  applied, because a passkey is not a guess at a code.
- The sign-in is recorded as `user.login.succeeded` with `"method": "passkey"`. Chabi logs
  and audits no challenge, credential, credential ID or key.
- Start and finish are rate limited per IP, as the other sign-in routes.

GraphQL uses `beginPasskeyLogin(clientId, clientSecret)` and `finishPasskeyLogin`, the
arguments `passkeyChallengeId` and `passkeyCredential` on `authorize`, and
`myPasskeys`, `beginPasskeyRegistration`, `confirmPasskeyRegistration` and `removePasskey`
to manage passkeys. gRPC uses `AuthService.BeginPasskeyLogin` and `FinishPasskeyLogin`,
fields 21 and 22 of `AuthorizeRequest` (`passkey_challenge_id` and
`passkey_credential_json`) and `AccountService.ListMyPasskeys`, `BeginPasskeyRegistration`,
`ConfirmPasskeyRegistration` and `RemovePasskey`. See [GraphQL](graphql.md#passkeys) and
[gRPC](grpc.md#passkeys).

Errors that only matter here:

| Status | Code | What to do |
|---|---|---|
| 401 | `invalid_passkey` | The answer did not verify, or the challenge was used, expired or unknown. Start again. |
| 400 | `invalid_passkey_registration` | The registration did not verify, was used, expired or is unknown, or the authenticator did not verify the user. Start again. |
| 400 | `passkey_not_discoverable` | The authenticator did not store a passkey it can offer at sign-in. Use another authenticator or a platform passkey. |
| 409 | `too_many_passkeys` | The user has 10 passkeys. Remove one. |
| 409 | `passkey_exists` | This authenticator is already registered for this relying party. Use another one. |
| 409 | `webauthn_not_configured` | The application has no `webauthn_rp_id` and `webauthn_origins`. |
| 401 | `recent_sign_in_required` | A user with no password has not signed in in the last 5 minutes. |

Limits:

- **Chabi does not check attestation.** It accepts any authenticator whose response verifies,
  cannot restrict makes or models, and trusts the UV flag the authenticator reports.
- **The response is bound to the origin and the relying party ID.** A response made for
  another site does not verify. A changed page served from your real origin, for example
  after a script was injected, is not stopped.
- **A password reset and a registration that is in progress can overlap.** Chabi removes the
  user's passkeys before it sets the new password and again after it ends the sessions, but
  a registration that is confirmed at the same moment as the second removal can leave one
  passkey behind. Once the user has signed in again, the list shows every passkey, and they can
  remove one they did not add.
- **Passkeys can sit on a synced passkey provider.** `backed_up` says so, and Chabi does not
  act on it, except that a passkey whose backup-eligible flag changes is refused.
- **Clone detection is partial.** The sign-count rule works only when the stored or the new
  count is not zero. Many passkeys send zero, and zero after zero is accepted.
- **Phone and browser support are not tested with real devices.** The tests use a software
  authenticator.

## Sign in with Google or GitHub

**New, not independently reviewed. Off by default. REST, GraphQL and gRPC.** Users can sign
up, sign in and link accounts with Google or GitHub. Chabi uses each provider's
authorization code flow with PKCE, and for Google it checks the ID token. This is a client
of those providers. It is not an OpenID Connect certification claim, and Chabi is not an
OpenID Provider for this feature. The [security model](security.md#sign-in-with-google-or-github)
lists what it protects against, and its limits.

- **Your app does all the browser work.** Chabi serves no page and never redirects. Your app
  sends the user to the `authorization_url` Chabi returns, receives the provider's `code`
  and `state` on its own callback URL, and sends both back to Chabi.
- **A provider account signs in only the user it is linked to.** It is never matched to a
  user by email. An address that already has an account is not signed in, and not linked,
  by a provider account: the user signs in the usual way and links it
  [from their account](#linking-and-unlinking).
- **Signing up is off by default** for each provider and tenant. When it is on, a new
  provider account creates a user with the provider's verified email, no password, and the
  email marked as verified.
- **The user's MFA still applies.** A user with MFA gets `mfa_required` and finishes with a
  code or a security key, as after a password.
- **A social sign-in does not reset the wrong-password count.** Only a password (or OPAQUE)
  sign-in does, including when the social sign-in is finished with an MFA code or a security
  key. Linking is not a sign-in.
- **Providers:** `google` and `github`, and, if the server allows it,
  [OpenID Connect providers that a tenant names](#a-generic-openid-connect-provider). What
  this section says about "a provider" holds for all of them.

### Turn it on

1. **Set [`CHABI_SOCIAL_KEY`](configuration.md#social-sign-in)** on every instance: 32 or
   more random bytes, base64 (`openssl rand -base64 32`). It seals the provider client
   secrets and the sign-in state. Without it, the user routes answer `404 not_found` and a
   call to configure a provider answers `403 social_login_unavailable`.
2. **Register your app at the provider.** Chabi is the client of the provider, so the
   provider needs a client ID and secret for it, and the callback URL of **your app** (not
   a Chabi URL). The names of the screens change; check the provider's current pages.
   - **Google:** in the Google Cloud console, under APIs & Services, create an OAuth client
     ID of type Web application. Add your app's callback URL to its authorized redirect
     URIs. Copy the client ID and secret.
   - **GitHub:** in GitHub's settings under Developer settings, create an OAuth App. Set its
     authorization callback URL to your app's callback URL. Copy the client ID and generate
     a client secret.
3. **Add the same callback URL to the application in Chabi**, in its `redirect_uris`. A
   start whose `redirect_uri` is not one of them, character for character, answers
   `400 invalid_redirect_uri`. It is checked again at the finish, so a URI taken off the
   application in between is refused too.
4. **Configure the provider for the tenant.** A tenant administrator or the root admin key
   calls `PUT /api/v1/tenants/{tenant_id}/identity-providers/{provider}`:

```sh
curl -s -X PUT $CHABI/api/v1/tenants/$TENANT_ID/identity-providers/google \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"client_id":"123.apps.googleusercontent.com","client_secret":"…","enabled":true,
       "allow_sign_up":true,"allowed_domains":["example.com"]}'
# {"data":{"provider":"google","client_id":"123.apps.googleusercontent.com","client_secret_set":true,
#          "enabled":true,"allow_sign_up":true,"allowed_domains":["example.com"],
#          "issuer":"","scopes":[],"claim_mapping":{"email":"","email_verified":"","name":""},
#          "trust_email_verified":false,"display_name":"Google",
#          "created_at":"…","updated_at":"…"}, …}
```

| Field | Meaning |
|---|---|
| `client_id`, `client_secret` | From the provider. Creating needs both, and fields left out later keep their value. The secret is write-only: it is stored sealed and never returned, so the answer and `GET /api/v1/tenants/{tenant_id}/identity-providers` only say `client_secret_set`. |
| `enabled` | A provider is used only while this is true. |
| `allow_sign_up` | Whether an account that is not linked may sign up a new user. `false` unless you set it. |
| `allowed_domains` | Google only, at most 20 host names. When set, the ID token's `hd` (the Google Workspace domain) must be one of them, so personal Google accounts, which have no `hd`, are refused. Empty means any account. For any other provider, a list that is not empty answers `400 validation_failed`. |

`issuer`, `scopes`, `claim_mapping`, `trust_email_verified` and `display_name` are for
[generic providers](#a-generic-openid-connect-provider) only. Do not send them for `google`
or `github`: that answers `400 validation_failed`, whatever the value. A client that reads a
provider, changes one field and sends the whole object back must leave them out.

`DELETE` on the same path removes the configuration. Accounts already linked stay, but
cannot sign in until the provider is configured again (a generic one with the same issuer).
Changes are audited as `identity_provider.updated` and `identity_provider.deleted`, without
the secret.

A tenant has its own providers: another tenant's configuration is never used, and at a
start, a `{provider}` that is not configured or enabled for the tenant answers
`409 provider_not_configured`. At a finish, a `{provider}` other than the one the state was
started for answers `400 invalid_external_state`.

### A generic OpenID Connect provider

**New, not independently reviewed. Off by default. REST, GraphQL and gRPC.** A tenant
administrator can name another OpenID Connect provider, such as a company directory, by its
issuer URL. Users then sign in, sign up and link accounts at it through the same calls as
for Google, with the name you give the provider in place of `google`. Chabi is a client of
the provider. This is not a claim of OpenID Connect certification or conformance.

1. **Turn it on for the server.** Set
   [`CHABI_SOCIAL_OIDC=true`](configuration.md#social-sign-in) next to `CHABI_SOCIAL_KEY` on
   every instance. It lets tenant administrators choose addresses that your server then
   calls, so read [what that means](security.md#generic-openid-connect-providers) first.
2. **Check that the provider fits** [what Chabi needs](#what-the-provider-must-support).
3. **Register your app at the provider,** as a client with a secret and with the callback
   URL of your app. Use **a callback URL of its own for each provider**, and accept at that
   URL only answers to sign-ins you started at that provider. It protects against
   [mix-up](security.md#generic-openid-connect-providers) between providers. Add each URL to
   the application's `redirect_uris` in Chabi.
4. **Configure the provider** under a name of your choice:

```sh
curl -s -X PUT $CHABI/api/v1/tenants/$TENANT_ID/identity-providers/acme-sso \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"issuer":"https://login.example.com","client_id":"chabi","client_secret":"…",
       "trust_email_verified":true,"allow_sign_up":true,"display_name":"Acme"}'
# {"data":{"provider":"acme-sso","client_id":"chabi","client_secret_set":true,
#          "enabled":true,"allow_sign_up":true,"allowed_domains":[],
#          "issuer":"https://login.example.com","scopes":["openid","email","profile"],
#          "claim_mapping":{"email":"email","email_verified":"email_verified","name":"name"},
#          "trust_email_verified":true,"display_name":"Acme",
#          "created_at":"…","updated_at":"…"}, …}
```

Sign-in then starts at `POST /api/v1/auth/external/acme-sso/start`.

**The name** (`acme-sso` above) is 3 to 32 lowercase letters, digits and hyphens. It starts
with a letter and does not end with a hyphen. It cannot be changed: linked accounts are
stored under it. While `CHABI_SOCIAL_OIDC` is off, any name but `google` and `github`
answers `400 validation_failed` on `provider`.

| Field | Meaning |
|---|---|
| `client_id`, `client_secret`, `enabled`, `allow_sign_up` | As for Google. `allow_sign_up` also needs `trust_email_verified`; without it the call answers `400 validation_failed`. |
| `issuer` | Needed to create the provider. Copy it exactly from the provider's discovery document, a slash at the end included. It is an `https` URL of at most 255 bytes, without query, fragment or user name. It cannot be changed later. |
| `scopes` | What to ask the provider for. At most 20, counting `openid`, which Chabi always sends and adds if you leave it out: so at most 19 others. Each is 1 to 64 printable ASCII characters without space, quote or backslash. Left out when creating: `openid`, `email` and `profile`. An empty list: `openid` alone. |
| `claim_mapping` | The ID token members to read, if the provider does not use the standard names: `email`, `email_verified` and `name`. Top-level members only. Sending it replaces all three, and one that is left out or empty takes its standard name. A name is at most 64 printable ASCII characters without space, and not a protocol claim such as `sub`: the user is always the token's `sub`. |
| `trust_email_verified` | Whether this tenant believes the provider when it says that an email is verified. `false` unless you set it. Turn it on only if you know how the provider checks addresses. |
| `display_name` | What emails to users call the provider. At most 64 characters, without `://` or `=?`. Empty: the provider's name. |

Fields you leave out, or send as `null`, keep their value.

**Creating reads the discovery document,** at the issuer followed by
`/.well-known/openid-configuration`. If Chabi cannot read or accept it, the call answers
`422 provider_discovery_failed` with a `details.reason`, and stores nothing:

| `details.reason` | What to do |
|---|---|
| `provider_unreachable` | Chabi could not connect, or [may not connect to that address](security.md#generic-openid-connect-providers). Check the host name, the TLS certificate, and that the address is public. The operator finds the exact reason in the server's log. |
| `provider_timeout` | The provider did not answer in time. |
| `provider_status`, `provider_redirect` | There is no document at that URL, or it redirects, which Chabi does not follow. Check the issuer. |
| `issuer_mismatch` | The document names another issuer. Often only the slash at the end differs. Copy the document's `issuer`. |
| `discovery_invalid` | The document is not JSON, misses an endpoint that Chabi needs, or names one that is not an `https` URL. |
| `provider_body_too_large` | The document is over 1 MiB. |

A failure is remembered for a minute. If you fix the provider and try again at once, you get
the same answer: wait a minute. Chabi does not check the client ID and secret here, so try a
sign-in. If the provider refuses the secret, the finish fails with the reason
`provider_status` in the audit trail.

**A tenant can create a generic provider while it has fewer than 20 providers.** Google and
GitHub count, but can always be added. The limit is not strict when requests arrive at the
same moment.

**Create them one after the other.** An instance reads at most 2 discovery documents for new
providers of a tenant at the same time, and 16 for all tenants. One more create answers
`429 rate_limited` at once, with `Retry-After`. Updates are not limited in this way.

**Changing the issuer** means another provider: create one under a new name. If you delete a
provider and use its name again with another issuer, the accounts linked before do not sign
in any more (`403 external_account_not_linked`, reason `link_issuer_changed`), because the
same `sub` can be another person there. Such a link also stands in the way of a new one until
it is removed: its user gets `409 conflict` at the start of a link. The user
[unlinks it](#linking-and-unlinking) and links again. A user who has no password and no other
link cannot remove it, and uses a [password reset](#password-reset). A sign-in that was in
progress when the provider was replaced answers `400 invalid_external_state`; start it again.

An old link also blocks a **new** person who has the same `sub` at the new issuer: they cannot
sign in or sign up (`403 external_account_not_linked`), and linking answers
`409 external_identity_in_use`. They cannot remove a link that is another user's. A new name
for the new issuer avoids all of this.

**Turning `CHABI_SOCIAL_OIDC` off** keeps the providers and links. Users get
`409 provider_not_configured`, and administrators can still list and delete the providers.

#### What the provider must support

- The authorization code flow, with a client secret. Chabi always sends a PKCE challenge
  (S256) and a `nonce`.
- A discovery document with `issuer`, `authorization_endpoint`, `token_endpoint` and
  `jwks_uri`. The endpoints may be on other hosts, with `https` and at most 2048 bytes each.
- `client_secret_basic` at the token endpoint, or `client_secret_post`. Chabi uses Basic
  unless the document lists the methods without it.
- An ID token signed with **RS256, RS384 or RS512**, of at most 16 KiB. A provider that signs only with
  ES256, PS256 or EdDSA cannot be used. RSA keys have 2048 to 8192 bits, and the provider
  publishes at most 32 keys.
- **An email in the ID token.** Chabi does not call the UserInfo endpoint. Without an email,
  every sign-in and link fails, with the reason `id_token_claims`.
- `email_verified` as the JSON value `true`, if users are to **sign up**. The text `"true"`
  does not count. A provider that does not send it can only sign in users who have linked
  their account.
- A public address, with a certificate the server trusts. Providers on a private network and
  outbound proxies are not supported.

If the provider's tokens have no `kid`, it must publish its key without one too. Of several
such keys for one algorithm, only the last is used, so the provider cannot change keys with
an overlap.

#### Signing up

Three things must hold for a new user: `allow_sign_up`, `trust_email_verified`, and an email
that the provider says is verified. Otherwise the finish answers
`403 external_account_not_linked`. Chabi emails every user who signs up this way: "An account
was created with Acme". A tenant administrator chose the provider, so the owner of the
address may know nothing of it. A sign-up with Google or GitHub sends no such email.

When the tenant has [closed sign-up](#closing-sign-up), the finish answers
`403 sign_up_closed` instead, whatever these three are.

### Signing in

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User and browser
    participant A as Your app
    participant K as Chabi
    participant P as The provider
    A->>K: POST /api/v1/auth/external/{provider}/start (redirect_uri)
    K-->>A: authorization_url, state, expires_in
    A->>U: send the browser to authorization_url
    U->>P: sign in and agree
    P->>U: redirect to redirect_uri with code and state
    U->>A: callback
    A->>K: POST /api/v1/auth/external/{provider}/finish (state, code)
    K->>P: exchange the code (server to server)
    K-->>A: tokens and user, as /auth/login (or mfa_required)
```

**Direct flow** (a backend with a client secret, or a public application that sends only its
`client_id`):

```sh
# 1. Start. The answer says where to send the browser.
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/external/google/start \
  -H 'Content-Type: application/json' -d '{"redirect_uri":"https://app.example.com/social"}'
# {"data":{"authorization_url":"https://accounts.google.com/o/oauth2/v2/auth?…","state":"chx_…","expires_in":600}, …}

# 2. After the provider sent the browser back to redirect_uri with ?code=…&state=…, finish.
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/external/google/finish \
  -H 'Content-Type: application/json' -d '{"state":"chx_…","code":"4/0A…"}'
# The answer is that of POST /api/v1/auth/login: {"data":{"access_token":"…","refresh_token":"…","user":{…}}, …}
```

- **Check `state` yourself too.** Compare the `state` the provider sends back with the one
  you started, as with any OAuth redirect, before you call finish.
- **The state works once** and lasts 10 minutes (`expires_in` is 600). It is used up by the
  finish whatever the result, so a failed sign-in starts again. An unknown, expired, used
  or foreign state (started for another application, provider, user or authorization
  request) answers `400 invalid_external_state`.
- **Anything wrong at the provider is one code,** `401 external_sign_in_failed`: the code
  refused, an ID token that does not verify, an email the provider has not verified, a
  domain that is not allowed, the provider unreachable. The reason is in the audit trail
  and the log, never in the answer. At a generic provider a **start** can answer it too,
  because it may need the provider's discovery document.
- **`403 external_account_not_linked`** means the provider account is not linked, and either
  signing up is off or the email already has an account. For a generic provider, see also
  [signing up](#signing-up) and [changing the issuer](#a-generic-openid-connect-provider).
- **`403 sign_up_closed`** means the provider account is not linked, and the tenant has
  [closed sign-up](#closing-sign-up).
- **`409 external_identity_in_use`** at a sign-up means the provider account was linked by
  another request at the same moment.
- A locked or disabled user, or one who has not verified their email when the server
  requires it, gets the same `423 account_locked`, `403 account_disabled` or
  `403 email_not_verified` as after a password.
- The provider's email is kept on the link only. It does not change the user's own email or
  its verification, so a user who changes their email at Google still signs in.

**Authorization code flow.** An app that uses [`/api/v1/oauth/authorize`](#authorization-code-flow-with-pkce)
adds an `authorize` object to the start, with its authorization request (the same fields as
`authorize` takes, without credentials). The state is bound to that request. No client
secret is sent, and a browser may only call from one of the application's `allowed_origins`.
The sign-in ends at `/api/v1/oauth/authorize`, with `external_state` and `external_code` in
place of `email` and `password`, and the same request fields as at the start:

```sh
curl -s -X POST $CHABI/api/v1/auth/external/google/start -H 'Content-Type: application/json' \
  -d '{"client_id":"'$CLIENT_ID'","redirect_uri":"https://app.example.com/social",
       "authorize":{"redirect_uri":"https://app.example.com/callback","response_type":"code",
                    "state":"xyz","scope":"openid profile",
                    "code_challenge":"…","code_challenge_method":"S256"}}'

curl -s -X POST $CHABI/api/v1/oauth/authorize -H 'Content-Type: application/json' \
  -d '{"client_id":"'$CLIENT_ID'","redirect_uri":"https://app.example.com/callback","response_type":"code",
       "state":"xyz","scope":"openid profile","code_challenge":"…","code_challenge_method":"S256",
       "external_state":"chx_…","external_code":"4/0A…"}'
# {"data":{"code":"chc_…","state":"xyz","redirect_uri":"…","redirect_to":"…", …}, …}  Exchange it at /oauth/token as usual.
```

Send `external_state` and `external_code` together, and none of `email`, `password`,
`mfa_token`, `mfa_code` or the security-key fields: mixing them answers
`400 invalid_request`. While social sign-in is off, a request with either field answers
`404 not_found`. A request that changes any field of the authorization request between
start and finish answers `400 invalid_external_state`.

**GraphQL and gRPC.** GraphQL: `startExternalLogin` and `finishExternalLogin`, or `authorize`
with `externalState` and `externalCode`. gRPC: `AuthService.StartExternalLogin` and
`FinishExternalLogin`, or `OAuthService.Authorize` with `external_state` (field 19) and
`external_code` (field 20). See [GraphQL](graphql.md#sign-in-with-google-or-github) and
[gRPC](grpc.md#sign-in-with-google-or-github).

### With MFA

For a user with MFA, the finish (or `authorize`) answers `401 mfa_required` with the same
`details.mfa_token` as after a password. The user then gives a code, a recovery code or a
[security key](#signing-in-with-a-key) the usual way: `POST /api/v1/auth/login/mfa`, or
`POST /api/v1/oauth/authorize` with the `mfa_token`. Nothing is issued before that. Wrong
codes and keys count towards the MFA lock, as always.

On an application that [tracks devices](#known-devices), send `device_token` with the
finish (or with `external_state` and `external_code` at `authorize`) as with a password: a
[remembered device](#remembering-a-device-for-mfa) skips the MFA step after the social
sign-in exactly as after the password, and the answer carries `device`. The skip still does
not reset the count of wrong passwords.

### Linking and unlinking

A signed-in user links their own provider accounts. Each call uses the user's access token,
and links through the application that signed the user in, so `redirect_uri` must be one of
**that** application's `redirect_uris` (`400 invalid_redirect_uri` otherwise).

| What | Call | Needs |
|---|---|---|
| List the linked accounts | `GET /api/v1/users/me/external-identities` | – |
| Link an account | `POST /api/v1/users/me/external-identities/{provider}/start`, then `/finish` | The password at the start |
| Unlink an account | `POST /api/v1/users/me/external-identities/{id}/remove` | The password |

```sh
# 1. Check the password and get where to send the browser. The answer is that of the sign-in start.
curl -s -X POST $CHABI/api/v1/users/me/external-identities/github/start \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"redirect_uri":"https://app.example.com/social","password":"…"}'
# {"data":{"authorization_url":"https://github.com/login/oauth/authorize?…","state":"chx_…","expires_in":600}, …}

# 2. After the provider sent the browser back, finish as the same user.
curl -s -X POST $CHABI/api/v1/users/me/external-identities/github/finish \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"state":"chx_…","code":"…"}'
# 201 {"data":{"id":"…","provider":"github","email":"ada@example.com","created_at":"…"}, …}
```

- **The password is checked as for a password change.** A wrong one answers
  `401 invalid_credentials` and counts towards the lock. A user without a password (see
  below) or with an OPAQUE record gives a sign-in from the last 5 minutes instead
  (`401 recent_sign_in_required` otherwise).
- **A user has at most one account for each provider.** Starting a link for a provider the
  user has already linked answers `409 conflict`, and so does a finish if it got linked
  after the start.
- **A provider account links to one user only.** One that another user has linked answers
  `409 external_identity_in_use` at the finish.
- **Only the user who started a link can finish it,** at the application where it started.
  A finish with a token that has no user, such as the admin key, answers `403 forbidden`.
- **Linking is not a sign-in.** It opens no session. The password at the start is checked as
  for a password change: a wrong one counts and a right one clears the count of wrong
  passwords. The finish records no sign-in and does not change the count.
- **The list does not show the provider's own identifier,** only `id`, `provider`, the
  provider's `email` when it was linked, `created_at` and `last_used_at` (absent until the
  account signs in). It lists links whose provider has since been turned off or removed.
- **The user gets an email** when an account is linked or unlinked.
- **A password change keeps the links. A [password reset](#password-reset) removes every
  one,** and its email says so.
- **The only way in cannot be removed:** unlinking the last account of a user without a
  password answers `409 last_sign_in_method`. An OPAQUE record counts as a password. See
  the [limits](security.md#sign-in-with-google-or-github) for what this check cannot see.

### Users without a password

A user who signed up with a provider has no password. Such a user:

- cannot sign in with a password: an attempt answers `401 invalid_credentials` like any wrong
  password, takes as long as checking one, and counts towards the lock, so the answers do
  not tell an attacker that the user has no password;
- gives a sign-in from the last 5 minutes where Chabi asks for the password (setting up MFA,
  linking, unlinking);
- can set a first password with a recent sign-in, or with the usual
  [password reset](#password-reset), which is also the way back if every provider account
  stops working. The reset removes the links, so the user signs in with the new password and
  links again.

### Audit trail

Events, all with the provider and the application's `client_id` where they apply:

| Event | When |
|---|---|
| `user.external.signed_up` | A provider account signed up a new user. |
| `user.external.linked` | A user linked an account. Metadata: `provider`, `identity_id`. |
| `user.external.unlinked` | A user unlinked an account, or a password reset removed it (then with `reason` `password_reset`). Metadata: `provider`, `identity_id`. |
| `user.external.failed` | A sign-in or link was refused after its state was used up, or could not start because a generic provider failed. Metadata: `reason`, `client_id`. |
| `identity_provider.updated`, `identity_provider.deleted` | An administrator changed or removed a provider. Metadata: `provider`, and at an update of a generic one its `issuer`. |

A finish with an unknown state is not audited: nothing says whose it was. A sign-in that
only asks for the second step of MFA is not a failure. The `reason` is one of these, from
Chabi, and never includes anything the provider sent:

| `reason` | What it means |
|---|---|
| `state_mismatch` | The state was started for another application, provider, user or authorization request, or the generic provider was replaced by one with another issuer. |
| `redirect_uri_removed` | The `redirect_uri` was taken off the application between start and finish. |
| `provider_not_configured` | The provider was removed or turned off between start and finish. |
| `invalid_email` | The provider's email is not a usable address. |
| `email_in_use` | The email already has an account, so the provider account was not signed in or linked. |
| `sign_up_off` | The provider account is not linked, and the tenant does not let it sign up. |
| `sign_up_closed` | The provider account is not linked, and the tenant has [closed sign-up](#closing-sign-up). |
| `email_not_trusted` | A sign-up at a generic provider whose `trust_email_verified` is off. |
| `link_issuer_changed` | The account was linked when the generic provider had another issuer. |
| `user_deleted` | The linked user was deleted in the meantime. |
| `identity_in_use` | The provider account is linked to another user (also when two sign-ups raced). |
| `already_linked` | At a link finish, the user had already linked this provider. |
| `account_locked`, `account_disabled`, `email_not_verified` | The user is locked, disabled, or has not verified their email, as after a password. |
| `provider_error` | The provider failed in a way Chabi does not name. |
| `provider_timeout`, `provider_unreachable`, `provider_redirect`, `provider_status`, `provider_request`, `provider_response`, `provider_body_too_large` | The call to the provider timed out (10 seconds; for a generic provider also 20 seconds for all calls of one finish), could not connect, was redirected (never followed), answered a non-2xx status, could not be built, answered something Chabi cannot read, or answered more than 1 MiB. For a generic provider, `provider_unreachable` also stands for an address Chabi may not connect to (the server's log then says `provider_address_blocked`), and `provider_response` for a key set without a usable RSA signing key or over the limits. |
| `issuer_invalid`, `discovery_invalid`, `issuer_mismatch` | A generic provider's issuer URL or discovery document was not accepted. See [the reasons when creating one](#a-generic-openid-connect-provider). |
| `provider_auth_method` | The generic provider's discovery document lists neither `client_secret_basic` nor `client_secret_post`. |
| `github_token_error` | GitHub answered 200 with an `error` for the code. |
| `github_no_verified_email` | The GitHub account has no email that is both primary and verified. |
| `id_token_malformed`, `id_token_algorithm`, `id_token_unknown_key`, `id_token_signature`, `id_token_expired`, `id_token_not_yet_valid`, `id_token_audience`, `id_token_azp`, `id_token_issuer`, `id_token_iat`, `id_token_claims` | The ID token of Google or a generic provider failed a check: it could not be read, had an algorithm Chabi does not accept there, named a `kid` not in the provider's keys, had a bad signature, expired, was not valid yet, had another audience or `azp`, another issuer, no usable `iat`, or no usable `sub` or email. |
| `nonce_mismatch` | The ID token's nonce is not the one this sign-in started with. |
| `email_unverified` | Google says the email is not verified, or a generic provider did not say that it is, at a sign-up. |
| `domain_not_allowed` | The ID token's `hd` is not in the tenant's `allowed_domains`. |
| `client_not_configured` | The provider's client ID or secret is empty. |
| `unknown_provider` | A provider name Chabi does not handle (should not happen). |

Codes, states, verifiers, nonces, ID tokens, provider tokens, client secrets and the
provider's response bodies are never logged or audited.

### What the provider is asked

These are the exact endpoints and rules, so you can match them to your provider settings.

| | Google | GitHub | Generic provider |
|---|---|---|---|
| Authorize | `https://accounts.google.com/o/oauth2/v2/auth` | `https://github.com/login/oauth/authorize` | The document's `authorization_endpoint` |
| Token | `https://oauth2.googleapis.com/token` | `https://github.com/login/oauth/access_token` (`Accept: application/json`) | The document's `token_endpoint` |
| Other calls | Keys: `https://www.googleapis.com/oauth2/v3/certs` | `https://api.github.com/user` and `https://api.github.com/user/emails` | The discovery document, and keys at its `jwks_uri` |
| Scope | `openid email profile` | `read:user user:email` | `scopes` |
| PKCE | S256, and a `nonce` | S256 | S256, and a `nonce` |
| Who the user is | The ID token's `sub` | The numeric `id`, as a decimal string | The ID token's `sub` |
| Email | The ID token's `email`, only if `email_verified` is `true` | The entry that is both `primary` and `verified`; none, no sign-in | The ID token's `email`, or the member `claim_mapping` names; it must be verified for a sign-up only |

- **Google ID token:** RS256 only; its `kid` must be in Google's keys, which Chabi caches for
  up to an hour and refetches at most once a minute; `iss` is `https://accounts.google.com`
  or `accounts.google.com`; `aud` is only your client ID, and `azp`, if present, is too;
  `exp` is in the future and `iat` is at most 5 minutes old, with 1 minute of clock
  difference allowed; `nonce` is the one this sign-in started with; `email_verified` is the
  JSON `true`; `hd` is in `allowed_domains` when that is set.
- **A generic provider's ID token:** RS256, RS384 or RS512; signed by a key of that
  provider; `iss` is the configured issuer, exactly; `aud`, `azp`, `exp`, `iat` and `nonce`
  as for Google, and `nbf`, if present, is not in the future (1 minute of difference
  allowed); `sub` has 1 to 255 bytes and no control characters. The discovery document and the
  keys are cached for up to an hour each. An unknown `kid` refetches the keys at most once a
  minute.
- **Calls to providers** use their own HTTP client: 10 seconds, no redirects followed,
  responses read up to 1 MiB, and anything else is refused. The provider's access token is
  used for the two GitHub reads and then discarded. It is not stored, and not revoked at
  GitHub. Calls to generic providers follow
  [stricter rules](security.md#generic-openid-connect-providers).
- The endpoints of Google and GitHub are fixed in the code. No setting changes them, and the
  tests use fake providers, never the real ones.

### Not built

- A tenant-wide setting to require a provider.
- For generic providers: private networks and proxies, signatures other than RSA, the
  UserInfo endpoint, and a public list of a tenant's providers for a sign-in page. Your app
  must know the names.
- Automatic linking by email, on purpose.
- Anything that works without your app: Chabi has no sign-in page.

## Known devices

Known devices are **off unless the application turns them on** with `track_devices`
(GraphQL `trackDevices`, gRPC `track_devices`), when it is created or updated:

```sh
curl -s -X PATCH $CHABI/api/v1/tenants/$TENANT_ID/applications/$APP_ID \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"track_devices": true}'
```

The setting belongs to the application, not to the request, so the person signing in
cannot turn it off to avoid the new-device email. An application that does not track
devices makes no devices, sends no new-device email, ignores `device_token` and
`remember_device`, never skips the MFA step, and its sessions have an empty `device_id`.

On an application that tracks devices, every session is opened on a device. Chabi sets
no cookies, so your app recognises its own device with a **device token**:

1. The first sign-in on a device returns `device: {"id": "…", "token": "chd_…"}` next to
   the tokens. Keep the token in the app's secure storage, as you keep the refresh token.
2. Send it as `device_token` with every later sign-in from that device:
   `POST /api/v1/auth/login`, `POST /api/v1/auth/login/mfa`,
   `POST /api/v1/auth/opaque/login/finish`, `POST /api/v1/auth/external/{provider}/finish`
   and `POST /api/v1/oauth/authorize` (GraphQL `deviceToken`, gRPC `device_token`). The answer's `device` then has the same `id` and
   no `token`.

Turn `track_devices` on only once the app keeps and sends the token. **A tracking app
that does not send `device_token` makes a new device at every sign-in,** and from the
user's second device on, each of those sends the new-device email below.

A token that is unknown, belongs to another user, names a removed device or is longer
than 512 bytes counts as no token: the sign-in makes a new device and returns its
token. It is never an error. The token does not change, and Chabi stores only its
SHA-256. Refreshing keeps the session's device and records it as seen.

In the authorization code flow, `POST /api/v1/oauth/authorize` opens the session, so its
answer carries `device`. The token endpoint returns none.

Each device has a name, taken from the user agent at first ("Firefox on Windows",
"Safari on iPhone", "Unknown device"), which the user can change: 1 to 64 characters,
trimmed, no control characters. Sessions show their `device_id`. Sessions opened before
devices existed, or by an application that does not track devices, have none.

| Task | Call | Caller |
|---|---|---|
| List your devices | `GET /api/v1/users/me/devices` | The user |
| Rename one | `PATCH /api/v1/users/me/devices/{device_id}` with `{"name": "…"}` | The user |
| Remove one and sign out every session on it | `DELETE /api/v1/users/me/devices/{device_id}` | The user |
| Make every remembered device ask for MFA again | `POST /api/v1/users/me/devices/forget-remembered` | The user |
| List a user's devices | `GET /api/v1/tenants/{tenant_id}/users/{id}/devices` | Root or a tenant administrator |
| Remove a user's device | `DELETE /api/v1/tenants/{tenant_id}/users/{id}/devices/{device_id}` | Root or a tenant administrator |

No response ever shows a device token again, or its hash. A removed device's token
stops working: the next sign-in with it makes a new device.

**New-device email.** When a user who already has a device signs in on a new one through
an application that tracks devices, they
get an email ("New sign-in to your account") with the device's name, the IP address, the
time and the application. The first device sends none. The email contains no token.
Without `CHABI_MAILER=smtp`, it goes to the log like every other email. Each new device
is audited as `user.device.new`, with `notified` saying whether the email was sent.

**At most 50 devices per user.** A new device past that removes the least recently seen
device that has no active session, or, if every device has one, the least recently seen
device, and revokes its sessions (`user.device.evicted`). Devices do not expire by age.

**Devices belong to the user, not to an application.** All the tenant's tracking
applications share them, and a device remembered for MFA through one of them skips the
step in the others. An application that does not track devices ignores them. Someone
who has the password can therefore sign in through a non-tracking application of the same
tenant without the new-device email; see the [security model](security.md#known-devices).

### Remembering a device for MFA

A tenant can let users skip the [MFA step](#multi-factor-authentication) on a device
they choose, for a number of days. It works only through applications that track
devices. The root administrator sets it:

```sh
curl -s -X PATCH $CHABI/api/v1/tenants/$TENANT_ID -H "Authorization: Bearer $ADMIN_KEY" \
  -H 'Content-Type: application/json' -d '{"mfa_remember_days": 14}'
```

`mfa_remember_days` is 0 to 30. **0, the default, turns it off,** and also stops devices
that were remembered before from skipping the step.

The user asks for it at the MFA step, with `remember_device`, whether the step is done
with a code or with a [security key](#security-keys-webauthn):

```sh
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -X POST $CHABI/api/v1/auth/login/mfa \
  -H 'Content-Type: application/json' \
  -d '{"mfa_token":"…","mfa_code":"123456","device_token":"chd_…","remember_device":true}'
```

From then on, a sign-in with **the right password** (or a
[social sign-in](#sign-in-with-google-or-github)) and that `device_token` opens a
session without the MFA step, until the device's `trusted_until`. It never skips the
password or the social sign-in, and it works for password, OPAQUE and social sign-ins and
at `POST /api/v1/oauth/authorize`. Only a completed MFA step remembers a device; a sign-in
that skipped the step does not extend it. Skips are audited as `user.mfa.skipped`.

A device stops being remembered when:

- the user's password is changed or reset (also by switching to or resetting OPAQUE);
- MFA is turned off, or an administrator turns it off;
- the account or its MFA is locked after too many wrong passwords, codes or security-key
  answers;
- an administrator disables the user;
- the device is removed, or the user calls `forget-remembered`;
- the tenant sets `mfa_remember_days` to 0 (while it stays 0);
- `trusted_until` passes.

The [security model](security.md#known-devices) explains what a device token can and
cannot do.

## OPAQUE sign-in (experimental)

**Experimental, off by default, not independently reviewed.** With OPAQUE
(RFC 9807), your app proves that the user knows the password without sending it, even at
sign-up. Chabi stores a record that is not the password. It is off unless
[`CHABI_OPAQUE_KEY`](configuration.md#opaque-sign-in-experimental) is set; until then its
routes answer `404 not_found`. It is served over REST, GraphQL and gRPC.

Your app needs an OPAQUE client set up exactly as Chabi is: ristretto255 for the OPRF and
the key exchange, SHA-512 for the hash, KDF and MAC, an empty context, no client or
server identities, and Argon2id as the KSF with a 16-byte zero salt, a 64-byte output,
t=3, m=65536 KiB and p=4. Binary fields are base64url without padding.

| What | Requests |
|---|---|
| Sign up | `POST /api/v1/auth/opaque/register/start`, then `/register/finish` |
| [Accept an invitation](#accepting-with-opaque-experimental) (new) | The token of the invitation, then `POST /api/v1/auth/opaque/invitation/start` and `/invitation/finish` |
| Sign in | `POST /api/v1/auth/opaque/login/start` (`ke1`), then `/login/finish` (`ke3`), which answers as `/api/v1/auth/login` does, `mfa_required` included. Or send the `login_id` and `ke3` to `POST /api/v1/oauth/authorize` as `opaque_login_id` and `ke3`, in place of `email` and `password`. |
| Reset a forgotten password | The reset token from `POST /api/v1/auth/password/forgot`, then `POST /api/v1/auth/opaque/reset/start` and `/reset/finish` |
| Switch a signed-in user to OPAQUE, or to a new password | `POST /api/v1/users/me/opaque/start`, then `/finish`, within 5 minutes of signing in |

- **A sign-up takes [user fields](user-fields.md) at its start,** in `fields` (new, not independently
  reviewed). They are not part of the OPAQUE messages: the server sees them as they are.
- **A sign-in has 2 minutes between its two requests, and a registration 5.** Each
  `login_id` works once, whether or not the proof was right.
- **The `registration_id` of a sign-up works once,** whether the address was new or taken. It is
  used up when the finish passes the checks of the request itself (sign-up is open, the
  `registration_id` and the `record` are valid). Every later finish answers `400 invalid_input`,
  or `403 sign_up_closed` once the tenant has closed sign-up.
  If a finish fails after that, with a `5xx` or `409 conflict`, or its answer is lost, start the
  sign-up again. If the first finish had created the account, that is a taken address: sign in,
  or reset the password, and do not rely on the ID in the answer.
- **The user in the answer to a sign-up has the same `updated_at` as `created_at`,** also when the
  stored user has a later one. With required email verification, a later one would show that the
  address was new. The `etag` in the GraphQL and gRPC answers is that of the user in the answer,
  so read the user before you send an `If-Match`.
- **With required email verification, only the answer to the sign-up is alike** for a new address
  and a taken one. A sign-in after it [still shows the difference](security.md#known-trade-offs).
- **Each start counts as a failed attempt until the proof is right,** because the answer
  to it lets the client check one password guess. A right proof resets the count, even
  when the sign-in is then refused (`account_disabled`, `email_not_verified`). A locked
  account gets `account_locked` at the start.
- **Starting a reset or a switch counts as an attempt too,** because its answer comes from
  the same key and also lets the client check a guess. A locked account gets
  `423 account_locked` at `reset/start` and at `/users/me/opaque/start`, and must wait for
  the lock to end (or an administrator's unlock); a reset to a plain password still works.
  A finished reset or switch resets the count.
- **The OPAQUE credential identifier is `tenant_id:user_id`.** It stays the same when the
  user changes their email or registers a new record, so a client keeps nothing but the
  password between registrations.
- **A reset starts only with a reset token that can still be used.** `reset/start` reads
  the token, without using it up, and answers `400 invalid_verification_token` for one that
  is unknown, used, expired or of another tenant than the application's.
- **A user with an OPAQUE record has no password.** Password sign-in answers
  `invalid_credentials` for them, and changing MFA settings or the password needs a
  sign-in within the last 5 minutes instead of the password. Setting a password another
  way (a reset with a password, or a password change) ends the record.
- **Chabi cannot check the new password,** so your app must refuse weak and breached
  passwords itself.

### Over GraphQL and gRPC

The same operations are served over GraphQL and gRPC (experimental, off by default, not
independently reviewed). The rules, the error codes and the rate limit are those of REST,
and MFA follows the proof, with a tenant's [MFA rule](#tenant-policy) applied as after a
password. While `CHABI_OPAQUE_KEY` is unset, each fails with `not_found`.
Single sign-on (not ready to use) does not take OPAQUE, nor an `mfa_token` or `enrollment_token`
that followed an OPAQUE proof. The tests of the two transports use a stand-in
protocol; one end-to-end test, `TestOPAQUEOverGraphQLAndGRPC`, uses the OPAQUE library's
own client.

| REST | GraphQL mutation | gRPC |
|---|---|---|
| `/auth/opaque/login/start` | `startOpaqueLogin` | `AuthService.StartOPAQUELogin` |
| `/auth/opaque/login/finish` | `finishOpaqueLogin` | `AuthService.FinishOPAQUELogin` |
| `/auth/opaque/register/start` | `startOpaqueRegister` | `AuthService.StartOPAQUERegister` |
| `/auth/opaque/register/finish` | `finishOpaqueRegister` | `AuthService.FinishOPAQUERegister` |
| `/auth/opaque/reset/start` | `startOpaqueReset` | `AuthService.StartOPAQUEReset` |
| `/auth/opaque/reset/finish` | `finishOpaqueReset` | `AuthService.FinishOPAQUEReset` |
| `/users/me/opaque/start` | `startOpaqueSwitch` | `AccountService.StartOPAQUESwitch` |
| `/users/me/opaque/finish` | `finishOpaqueSwitch` | `AccountService.FinishOPAQUESwitch` |
| `opaque_login_id`, `ke3` of `/oauth/authorize` | `opaqueLoginId`, `ke3` of `authorize` | `opaque_login_id` (field 24), `ke3` (field 25) of `OAuthService.Authorize` |

The protocol messages and records are base64url strings in GraphQL, as in REST, and raw
`bytes` in gRPC. See [GraphQL](graphql.md#opaque-sign-in-experimental) and
[gRPC](grpc.md#opaque-sign-in-experimental).

The REST routes are described in the [OpenAPI document](../src/api/openapi.yaml), and
their limits in the [security model](security.md#opaque-sign-in-experimental).

## Authorization code flow with PKCE

```mermaid
%%{init: {'themeVariables': {'actorBkg': '#DBEAFE', 'actorBorder': '#2563EB', 'actorTextColor': '#14171C', 'noteBkgColor': '#EDE9FE', 'noteBorderColor': '#7C3AED', 'noteTextColor': '#14171C', 'activationBkgColor': '#CCFBF1', 'activationBorderColor': '#0F766E'}}}%%
sequenceDiagram
    participant U as User
    participant A as Your app
    participant K as Chabi
    A->>A: verifier = 32 random bytes<br/>challenge = BASE64URL(SHA256(verifier))
    U->>A: email + password
    A->>K: POST /api/v1/oauth/authorize (JSON)<br/>client_id, redirect_uri, state, challenge, S256, email, password
    K->>K: check application and redirect URI · rate limit · verify credentials<br/>open session · store hash of code with the challenge
    K-->>A: code, state, redirect_to, iss
    A->>A: check state and iss
    A->>K: POST /api/v1/oauth/token<br/>code, redirect_uri, code_verifier
    K->>K: consume code once · SHA256(verifier) == challenge?
    K-->>A: access_token, refresh_token (and id_token)
```

1. **Register the redirect URI** on the application (`redirect_uris`). It is matched
   exactly. A single-page app also registers its origin in `allowed_origins`; Chabi
   refuses the call from any other browser origin.
2. **Create a verifier** — 43 to 128 characters of `A-Z a-z 0-9 - . _ ~`; 32 random
   bytes, base64url-encoded, is right. Keep it where only your app can read it. Send
   only its SHA-256 (`code_challenge`) with `code_challenge_method=S256`.
3. **Request the code** with the user's credentials and a random `state`:

   ```sh
   curl -X POST http://localhost:8080/api/v1/oauth/authorize -H 'Content-Type: application/json' -d '{
     "client_id": "'$CLIENT_ID'", "redirect_uri": "com.example.app:/callback",
     "state": "af0ifjsldkj", "code_challenge": "'$CHALLENGE'", "code_challenge_method": "S256",
     "email": "ada@example.com", "password": "correct horse battery"}'
   # {"data":{"code":"chc_lcP7…","state":"af0ifjsldkj","redirect_uri":"com.example.app:/callback",
   #   "redirect_to":"com.example.app:/callback?code=chc_lcP7…&iss=http%3A%2F%2Flocalhost%3A8080&state=af0ifjsldkj",
   #   "expires_in":60,"iss":"http://localhost:8080"},"meta":{"request_id":"bf773118-…"}}
   ```

   Check that `state` is the one you sent and that `iss` equals your Chabi issuer.
   Failures use the normal error envelope: `401 invalid_credentials`,
   `423 account_locked`, `400 invalid_request` when PKCE is missing or malformed,
   `400 invalid_client` or `invalid_redirect_uri`, `403 origin_not_allowed`.
4. **Exchange the code** within 60 seconds, sending the verifier:

   ```sh
   curl http://localhost:8080/api/v1/oauth/token \
     -d grant_type=authorization_code -d client_id=$CLIENT_ID \
     -d code=$CODE -d redirect_uri=$REDIRECT_URI -d code_verifier=$VERIFIER
   # {"access_token":"eyJ…","token_type":"Bearer","expires_in":900,"refresh_token":"chr_…",…}
   ```

   Confidential applications also authenticate (HTTP Basic or `client_secret`).
5. **Refresh** with `grant_type=refresh_token` on the same endpoint.

`redirect_uri` is never visited — Chabi redirects nowhere — but it must be registered:
the code is bound to it and the token request must repeat it. `redirect_to` in the
answer is the redirect URI with `code`, `state` and `iss` appended, for an application
that hands the code to a separate component; most ignore it and read `code`.

Why PKCE: between the two calls the code may be logged or intercepted. Without the
verifier — which never leaves your app — a captured code is worthless. Chabi requires
PKCE for every application, accepts only `S256`, lets a code be used once, and revokes
the session if a code is presented twice.

The token endpoint and `GET /.well-known/oauth-authorization-server` (RFC 8414) /
`GET /.well-known/openid-configuration` follow the standard wire formats, so OAuth
libraries can redeem codes, refresh tokens and verify ID tokens. Libraries that insist
on starting the flow with a browser redirect to the authorization endpoint will not
work: that endpoint accepts only the JSON `POST` above.

### OpenID Connect

Add `openid` to `scope` and the token response also carries an `id_token`: a signed
statement, for the client, of who signed in.

| Scope | Adds to the ID token |
|---|---|
| `openid` | `sub`, `iss`, `aud`, `exp`, `iat`, `auth_time`, `at_hash`, `sid`, `amr` (see [below](#how-the-user-signed-in-amr-and-auth_time); absent when empty), and `nonce` if you sent one |
| `email` | `email`, `email_verified` |
| `profile` | `name` |

Send a random `nonce` with the authorization request and check that the ID token
carries the same value. `GET /api/v1/oauth/userinfo` returns `sub` and the same `email`
and `profile` claims (`email`, `email_verified`, `name`) for an access token, with the values of
the [user fields](user-fields.md#values-in-tokens-and-userinfo) that the application lists, as they
are now, in `fields` (new, not independently reviewed; not an OpenID Connect claim), and
`GET /.well-known/openid-configuration` describes the provider.

`at_hash` ties the ID token to the access token that came with it. To check it, hash the
access token with the hash from the **ID token's** algorithm (SHA-256 for RS256). Then
base64url-encode the left half, without padding, and compare. In Go, use `HalfHash` from
Chabi's `jwt` package. Refreshing returns no new ID token, so do not compare `at_hash`
with a refreshed access token.

The authorization request also accepts `prompt` and `max_age`. Chabi keeps no browser
session, so every request signs the user in again, and it checks both **before** it
checks the password. (The [single sign-on](#single-sign-on-not-ready) request, which is not
ready to use, treats them differently.)

| Parameter | Result |
|---|---|
| `prompt=none` | Always `400 login_required`, even with the right password. With any other value, `400 invalid_request` |
| `prompt=consent` | `400 consent_required`, because Chabi cannot ask for consent |
| `prompt=login`, `prompt=select_account` | Accepted. Your sign-in screen must ask for the email and password, and **must not fill them in or reuse them**, because Chabi cannot tell |
| Other `prompt` values | Ignored. Values are separated by spaces, and upper and lower case are different |
| `max_age` | A number of seconds. 0 or more is accepted, because the sign-in is always new. A negative number answers `400 invalid_request` |

The ID token always contains `auth_time`, so check it yourself if you sent `max_age`.
With MFA, it is the time when the second step succeeded. Send both parameters again with
that step. Chabi does not remember them from the first one.

An ID token is **not** an API credential. It carries `"token_use": "id"` (access tokens
carry `"access"`), no roles and no permissions; Chabi and the `guard` package reject
it wherever an access token is expected. If you verify tokens with another library,
check `token_use` too, because both kinds are signed by the same keys for the same
audience.

ID tokens are signed with RS256 by default, even though access tokens use RS512:
OpenID Connect requires RS256, and it is the only algorithm many client libraries accept
unless told otherwise. [`CHABI_ID_TOKEN_ALG`](configuration.md#signing-algorithms)
changes it, and the discovery document then lists only the algorithm you chose.

**To sign a user out,** your app calls [`POST /api/v1/auth/logout`](#sign-out), deletes
its own tokens and session, then shows its own signed-out page. GraphQL and gRPC have the
same call. This ends one Chabi session, so the user stays signed in to other applications.
It is not OpenID Connect RP-Initiated Logout: there is no `end_session_endpoint`,
`id_token_hint` or `post_logout_redirect_uri`, and Chabi redirects nowhere.

Chabi implements the authorization code flow of OpenID Connect Core; it has not been
through OpenID certification.

What this flow does not do: there is no consent step, and Chabi keeps no browser
session (it sets no cookies at all), so a second application asks for the password
again. A complete client is in [`examples/golang/pkce`](../examples/golang/pkce).

## Single sign-on (not ready)

**Single sign-on is not ready to use and has not been independently reviewed.** This section
is for people who review it or try it. Do not build a product on it yet.

A user signs in once, at the tenant's **sign-in app**, and can then open the tenant's other
applications without a password. The sign-in app is one of your own applications. Its
**server** keeps an `sso_token` for each browser, which names a **shared sign-in** in Chabi.
Chabi still serves no page, sets no cookie and redirects nobody.

**To set it up,** the root administrator chooses the sign-in app, a confidential application
(`PUT /api/v1/tenants/{tenant_id}/sso-application`). An administrator then allows each
application (`PUT /api/v1/tenants/{tenant_id}/applications/{id}/sso`). All of an application's
redirect URIs must be `https`. There is no consent page, so allow only applications that belong
to you.

**The sign-in app's server makes two calls,** with its own client ID and secret (HTTP Basic, or
`sign_in_client_id` and `sign_in_client_secret` in the body). A request with an `Origin` header
is refused, because these calls must not come from a browser.

| Call | What it does |
|---|---|
| `POST /api/v1/sso/authorize` | Returns an authorization code for the application that `client_id` names. That application exchanges it with its PKCE verifier, as [above](#authorization-code-flow-with-pkce) |
| `POST /api/v1/sso/logout` | The shared logout. Ends the shared sign-in and every session opened from it |

What to send to `/sso/authorize`, besides the application's own request:

| Send | Answer |
|---|---|
| `email` and `password` (then `mfa_token` and `mfa_code`, if the user has MFA) | A code and a new `sso_token`, shown only this once. If the browser already has an `sso_token`, send it too: the same user's shared sign-in is renewed, and another user's is ended |
| `enrollment_token` and `mfa_code`, if the tenant [requires MFA](#enrolment-at-sign-in) and the user has none | The same, and the user's `recovery_codes`, shown only this once. The user's older shared sign-ins end |
| `sso_token` alone | A code, without a password, and no new `sso_token`. If the token cannot be used, or the tenant requires MFA of the user and the shared sign-in had no second step: `login_required` |

`prompt` and `max_age` work as OpenID Connect Core section 3.1.2.1 describes:

| Parameter | With `sso_token` alone | With a sign-in |
|---|---|---|
| `prompt=none` | A code, or `login_required` | `login_required`. The password is not checked |
| `prompt=login` | `login_required` | Accepted |
| `prompt=select_account` | `account_selection_required` | Accepted |
| `prompt=consent` | `consent_required` | `consent_required` |
| `max_age` | `login_required` if the user signed in more than `max_age` seconds ago, or if it is 0. Also with `prompt=none` | Accepted, because the sign-in is new |

`none` together with another value answers `invalid_request`.

**Where to send an error.** `login_required`, `account_selection_required` and
`consent_required` carry `redirect_to` in the error's details. It is the application's redirect
URI with `error`, `iss` and, if there was one, `state`: where the application expects the error,
as OpenID Connect Core section 3.1.2.6 describes. With `prompt=none`, send the browser there.
Without it, you can show your sign-in form for the first two instead. No other error has
`redirect_to`, so show your own page for those.

**What ends a shared sign-in,** with every session opened from it:

- a shared logout, or an administrator (`DELETE /api/v1/tenants/{tenant_id}/users/{id}/sso-sessions`)
- a password change or reset, or MFA turned on or off. The session that made the change stays open
- a disabled user
- a sign-in app that is set again, cleared, disabled or deleted, or a suspended tenant
- another user who signs in with the old `sso_token`
- a sign-in that failed after Chabi created or replaced the `sso_token`, because nobody received
  the new one. The user signs in again. If the sign-in **succeeded** but Chabi's answer, with the new
  `sso_token`, is lost on the network, Chabi cannot know, and the shared sign-in stays.

A tenant that starts to [require MFA](#what-turning-a-rule-on-does) ends no shared sign-in. One without
a second step opens nothing while the rule covers its user, and works again if the rule is turned off.

It also stops working after its [time limits](configuration.md#single-sign-on-not-ready). Sessions
that are already open then keep working. An application's own [sign-out](#sign-out), or its
[token revocation](#revoking-a-token), ends only that application's session.

**The sign-in app must** keep every `sso_token` on its server, encrypted, and never put one in a
URL, a log or a page. It must give the browser only a random session ID and change it at every
sign-in, protect its forms against forged requests, refuse to be framed, and redirect only to a
`redirect_to` that Chabi returned. The [threat model](design/sso-threat-model.md#8-what-the-sign-in-app-must-do)
has the full list.

GraphQL has the same calls as `ssoAuthorize` and `ssoLogout`, and gRPC as `SSOService`. To see it
work, use the [example](../examples/sso/README.md) with a browser, or the
[API walk-through](../examples/sso/api/README.md) without one. Reviewers start with the
[threat model](design/sso-threat-model.md) and the
[review checklist](design/sso-review-checklist.md). Chabi makes no claim of OpenID Connect
certification or conformance.

## Service-to-service tokens

A confidential application can get a token for *itself* with the OAuth 2.0 client
credentials grant:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  http://localhost:8080/api/v1/oauth/token
# {"access_token":"eyJ…","token_type":"Bearer","expires_in":900}
```

The token has `sub` = `client_id` and no `sid`. If a tenant administrator gave the
application roles, it also carries `roles`, `permissions` and `scope`, and the answer has a
`scope` member; the `scope` parameter narrows them. Roles that hold no permission an
application can be given (none at all, or only reserved ones) put `roles` in the token and no
`permissions` or `scope`. Without roles it carries none of the
three. See [machine clients](authorization.md#machine-clients) for the rules, how to verify
such a token and its limits. This endpoint follows RFC 6749's wire format rather than the
Chabi envelope.

## Signing keys

Keys are RSA private keys in `CHABI_KEYS_DIR`, one PEM file each; the file name is
the `kid`. The newest (by name) signs; all are published in the JWKS. To rotate:

```sh
chabi keygen        # writes <timestamp>.pem
# restart Chabi (all instances)
```

Set `CHABI_KEYS_ENCRYPTION_KEY` to keep the key files encrypted (AES-256-GCM, with a
PBKDF2-derived key and the `kid` bound to each file); `chabi keygen` then writes
encrypted keys too, and existing plaintext keys are encrypted at the next start.

Tokens signed by the old key keep verifying because its public half stays published.
Delete an old key file only after the longest access-token lifetime has passed since
the rotation. See [deployment.md](deployment.md#signing-keys).
