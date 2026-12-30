# Security model

What Chabi protects, how, and where its limits are. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

> Chabi has not been independently audited. This document describes the design and
> what the test suite checks; it is not a certification.

- [Security by design](#security-by-design) · [What is stored](#what-is-stored-and-how)
  · [Tokens](#tokens) · [OAuth](#oauth-20-authorization-code-flow) ·
  [Request handling](#request-handling) · [Known trade-offs](#known-trade-offs)
- [Building a secure browser app](#building-a-secure-browser-app) (XSS, CSRF, token
  storage, CSP) · [Verifying a release](#verifying-a-release) ·
  [Hardening checklist](#hardening-checklist)

## Security by design

Most breaches of authentication systems are not broken cryptography. They are
configuration mistakes, tokens in the wrong place, and features that were easy to
misuse. Chabi's main defence is that many of those mistakes cannot be made with it:

| Design decision | The attack it removes |
|---|---|
| **No pages, no cookies, no redirects.** Chabi is a JSON API; the browser never talks to it with ambient credentials. | CSRF against the identity server, session fixation, clickjacking of a login page, open redirects through it, XSS in a hosted login page. There is no login page to attack. |
| **RS256, RS384 and RS512 only, verified before parsing, each key ID tied to one `alg`.** | `alg: none` and RS/HS algorithm-confusion forgeries; parser bugs reachable with unsigned input. |
| **Asymmetric signing; services hold only public keys.** | A compromised API cannot mint tokens; there is no shared HMAC secret to leak. |
| **Audience and `token_use` enforced**, and `guard` refuses to start without an audience. | Using a token issued to one app against another, and using an ID token as an access token. |
| **Refresh tokens rotate and reuse revokes the session.** | A stolen refresh token works at most once, and its use is detected and audited. |
| **A public application's refresh token can be bound to a key** the client holds, with [DPoP](#sender-constrained-tokens-dpop) (optional; new, not independently reviewed). | Redeeming a stolen refresh token without that key. |
| **Secrets stored as hashes only**; client secrets and tokens are 256-bit random. | A database dump yields no password, live token or client secret. |
| **Signing keys can be encrypted at rest** (`CHABI_KEYS_ENCRYPTION_KEY`). | A leaked backup or volume snapshot cannot be used to forge tokens. |
| **PKCE `S256` mandatory for every client; exact redirect URI match; no implicit flow.** | Authorization-code interception and injection; tokens in URLs and browser history. |
| **Breached and common passwords refused**, locally. | Credential stuffing with the most common passwords; no password or hash prefix sent to a third party. |
| **Uniform answers** for unknown users, wrong passwords and, in the answer to a registration when verification is required, taken addresses. | Learning who has an account from one of these answers. It does not stop every way: see [known trade-offs](#known-trade-offs). |
| **A second step: a TOTP or recovery code,** chosen by the user or required by the tenant. There is no session, token or authorization code until it succeeds, and no fallback to only a password. | Signing in with a stolen or reused password. Reusing a code that someone has seen, or making many guesses at once. |
| **Rate limit and lockout on every sign-in path, and on password and MFA changes** (REST, GraphQL, gRPC and OAuth share them). | Brute force through whichever transport was forgotten. |
| **Tenant ID in every query, token and management path**, attacked by the tests from each side. | Cross-tenant data access through IDs from another tenant. |
| **Zero third-party dependencies in the core**, enforced in CI; SHA-pinned CI actions; signed, attested releases with an SBOM. | Most of the supply-chain surface of a typical auth server. |
| **Fails closed.** Missing `exp`, unknown `kid`, short keys, weak config values: rejected at load or at startup. | Silent downgrades through misconfiguration. |

What Chabi does **not** give you yet, so you can plan around it:

- **MFA is each user's choice unless the tenant requires it, and a passkey sign-in skips
  the code.** A tenant can require MFA of all its users or of its administrators
  ([tenant policy](authentication.md#tenant-policy)); the first set-up is trust on first
  use (see [the limits](#multi-factor-authentication)). Users can add
  [security keys](#security-keys-webauthn) as a second factor, and, when `CHABI_PASSKEYS` is
  on, [sign in with a passkey](#passkey-sign-in) (both new, not independently reviewed),
  which counts as MFA. A passkey is never the only way in. A tenant cannot require security
  keys, and authenticator app codes can be phished. See
  [multi-factor authentication](#multi-factor-authentication).
- **Bearer tokens, unless the client uses DPoP.** By default a stolen access token works
  until it expires. Keep lifetimes short and keep tokens out of browsers (see below). A client
  can bind its tokens to a key with [DPoP](#sender-constrained-tokens-dpop) (new, not
  independently reviewed), which has limits of its own. There is no mTLS binding.
- **Offline verification means delayed revocation.** A session ends by sign-out
  (`/api/v1/auth/logout`) or by revoking its refresh token or an unexpired access token
  (`/api/v1/oauth/revoke`).
  Either way its access token verifies offline until it expires; use introspection where
  that matters. See [token revocation and introspection](#token-revocation-and-introspection).
- **Each instance has its own rate limit** unless Redis shares it, and the root admin
  key is a single shared secret. See [known trade-offs](#known-trade-offs).
- **Safe defaults that need turning on**: email verification (and with it
  registration privacy) and signing-key encryption are off by default so a first run
  needs no mail server or extra secret. The [hardening checklist](#hardening-checklist)
  lists them.
- **One RSA key serves three algorithms.** [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)
  says each key must be used with exactly one algorithm. Chabi enforces that for each
  key ID, but the key IDs for RS256, RS384 and RS512 share one RSA key. The signature
  covers the name of its hash, so a signature made for one does not verify as another
  (this is tested). Sharing the key means changing the algorithm needs no new key files.
- **Choosing another ID token algorithm departs from OpenID Connect**, which requires
  RS256. With `CHABI_ID_TOKEN_ALG` set to RS384 or RS512, clients that accept only
  RS256 cannot sign users in. Likewise, with access tokens on RS512 Chabi does not
  claim to follow the JWT access token profile (RFC 9068).
- **No independent audit yet.**

## What is stored, and how

| Secret | At rest | Notes |
|---|---|---|
| User passwords | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt | Self-describing format; hashes are upgraded on the next login when the work factor is raised. |
| Refresh tokens | SHA-256 | 256 bits of randomness, so a fast hash is sufficient and lookups stay cheap. |
| Email-verification and reset tokens | SHA-256 | Single use, expiring. |
| Invitation tokens | SHA-256 | 256 random bits. Work once and expire after 30 days at most. Mailed, or shown once to the administrator. |
| Names, addresses and field values in [invitations](#invitations) | Not encrypted, like those of users | The values are cleared when the invitation is closed, or by the hourly clean-up after it expires. The rest is deleted about 30 days later. |
| Client secrets | SHA-256 | 256 random bits, shown once at creation or rotation. |
| Authenticator app secrets | AES-256-GCM, with a key derived from `CHABI_MFA_KEY` | Each is tied to its user, tenant and MFA record, so it cannot be copied to another user. |
| Recovery codes | HMAC-SHA256, with a key derived from `CHABI_MFA_KEY` | 80 random bits each, shown once and used once. |
| `mfa_token`s | Not stored | Encrypted with AES-256-GCM. Tied to the application, user, password and MFA record, and lasts 5 minutes. |
| `CHABI_MFA_KEY` | Not stored; read from the environment | Anyone with this key and the database can create every user's codes. Keep it apart from the database and its backups. |
| OPAQUE records, if [OPAQUE sign-in](#opaque-sign-in-experimental) is on | The registration record the client uploaded | Not the password. Guessing passwords against it needs `CHABI_OPAQUE_KEY` too. |
| OPAQUE sign-ins in progress | The value the proof must match, AES-256-GCM with a key derived from `CHABI_OPAQUE_KEY` | Tied to its sign-in, used once, and lasts 2 minutes. |
| `CHABI_OPAQUE_KEY` | Not stored; read from the environment | With this key and the database, someone can guess the passwords of OPAQUE users offline. Keep it apart from the database and its backups. |
| Provider client secrets, if [social sign-in](#sign-in-with-google-or-github) is on | AES-256-GCM, with a key derived from `CHABI_SOCIAL_KEY` | Tied to its tenant and provider. Write-only: never returned, audited or logged. |
| Social sign-ins in progress | The state as a SHA-256 hash; the PKCE verifier, nonce and authorization request AES-256-GCM, with a key derived from `CHABI_SOCIAL_KEY` | Used once, and lasts 10 minutes. |
| `CHABI_SOCIAL_KEY` | Not stored; read from the environment | With this key and the database, someone can read the providers' client secrets. Keep it apart from the database and its backups. |
| Values of [user fields](#user-fields) | Not encrypted, like names and email addresses | Administrators of the tenant can read them. Not for secrets. |
| Webhook signing secrets, if [webhooks](#webhooks) are on | AES-256-GCM, with a key derived from `CHABI_WEBHOOK_KEY` | 256 random bits, shown once at creation or rotation. Each is tied to its endpoint, so it cannot be copied to another. Never audited or logged. |
| Webhook payloads waiting, and those of listed deliveries | Not encrypted, like the audit trail they come from | They hold IP addresses and user agents. Delivered ones are kept about 7 days and failed ones about 30. |
| `CHABI_WEBHOOK_KEY` | Not stored; read from the environment | With this key and the database, someone can forge a delivery to any endpoint. Keep it apart from the database and its backups. |
| Root admin key | Not stored; read from the environment | Compared by hash in constant time. |
| Signing keys | PEM files, mode `0600`, in `CHABI_KEYS_DIR` | Encrypted with AES-256-GCM when `CHABI_KEYS_ENCRYPTION_KEY` is set (key derived with PBKDF2-HMAC-SHA256 and a per-file salt; the `kid` is bound to the ciphertext so files cannot be swapped). Otherwise plaintext, and Chabi warns at startup. |
| Cached applications and tenants, if Redis is on | AES-256-GCM in Redis, with a key derived from `CHABI_REDIS_SECRET` | Each copy is tied to its Redis key and has its own expiry time, so it cannot be changed, forged, moved, or used after it expires. Includes the client secret's hash, never the secret. |
| Client addresses for shared rate limits, if Redis is on | HMAC-SHA256 in Redis key names | Shared limits are not encrypted or protected from changes. |
| Device tokens | SHA-256 | 256 random bits, shown once, when the device is first seen. |
| Remembered-device trust | An HMAC-SHA256 stamp, with a key derived from `CHABI_MFA_KEY` | Binds the trust to the device, the user's password hash and their MFA record. |
| Access tokens | Not stored | |

With key encryption on, a copy of the key directory (a backup, a volume snapshot) is
useless without the secret, which lives in your secrets manager instead of on disk.

A copy of the database therefore yields no usable credential: no password, no live
token, no client secret, and no MFA code without `CHABI_MFA_KEY`. It does yield personal data (emails, names, IP addresses in
sessions and audit events, the values of user fields, and what is in invitations), so it still needs protecting.

### Password policy

Following NIST SP 800-63B rather than composition rules ("one digit, one symbol"),
which push people toward predictable patterns:

- At least 8 characters (`CHABI_PASSWORD_MIN_LENGTH`), at most 256 bytes, any
  characters including spaces and emoji, never truncated.
- **Breached and common passwords are refused.** About 46,000 entries of 8 or more
  characters from the NCSC list of the 100,000 passwords most seen in breaches are
  compiled into the binary and compared case-insensitively. The check is local: no
  password, hash or hash prefix leaves the server.
- The email address, its part before the `@`, and a single repeated character are
  refused.
- No forced periodic rotation, no hints, no knowledge-based questions.
- A tenant can ask for a longer minimum, up to 128 characters (or the server's, if that
  is longer), in its [policy](authentication.md#tenant-policy), never a shorter one. The
  checks above stay the same for every tenant.

### Why PBKDF2 and not Argon2 or bcrypt

The core uses only the Go standard library, and PBKDF2 is the password KDF it
provides. At the OWASP-recommended 600,000 iterations of HMAC-SHA256 it is an accepted
choice (and FIPS-approved), but it is not memory-hard: against GPU or ASIC attackers
Argon2id gives more protection per unit of login latency. This is a deliberate
trade-off of the zero-dependency rule, not an oversight. The hash format is versioned
so a memory-hard KDF can be added later without a forced password reset.

## Closing sign-up

**New, not independently reviewed.** A tenant can
[close sign-up](authentication.md#closing-sign-up) (`sign_up` set to `invited`), so that nobody
creates an account in it by themselves. The main protections are:

- **Every way to sign up is refused:** registration, OPAQUE sign-up, a sign-in with a provider
  account that is not linked, and registration in the tutorial-compatibility API. Each has a
  test that fails when its check is removed.
- **It fails closed.** The setting is read from the main database, never the cache. If that
  fails, or the stored value is one that Chabi does not know, nobody can sign up.
- **It does not say who has an account.** The check comes before the address is looked up.

It also has limits:

- **A sign-up in progress may finish.** One that has passed the check when the setting changes
  still creates its account. An OPAQUE sign-up is checked again at its finish.
- **A tenant administrator can open sign-up again,** so a stolen administrator token can too.
  The change is audited as `tenant.policy.updated`.
- **It does not touch accounts that already exist.** Look through the tenant's users after you
  close it.
- **An instance on the previous version does not know the setting.** Close sign-up only once
  every instance runs this version.

## Multi-factor authentication

Users can add a [second step](authentication.md#multi-factor-authentication) to sign-in:
an authenticator app code (TOTP), a recovery code or a
[security key](#security-keys-webauthn). The main protections are:

- **It cannot be skipped,** except on a [remembered device](#known-devices) when the tenant
  allows it (below). Direct sign-in and the authorization code flow use the same
  checks. Legacy sign-in has no second step, so it refuses users who have MFA, and users
  whom the tenant requires to have it. If the database fails, the key is missing, or a
  secret cannot be decrypted, sign-in fails. It never falls back to only the password.
- **Each code works once, across all instances.** Using a code and saving that it was
  used happen in one update, which succeeds only if the record has not changed.
- **Guesses are counted before they are checked,** and all instances share the count.
  Each [lock](authentication.md#wrong-codes) lasts longer than the last, and knowing the
  password does not reset the count.
- **An `mfa_token` is not enough to sign in.** It needs the same application and an unused
  code. It stops working after 5 minutes, or if the user's password or MFA setup changes,
  or their account is disabled.
- **An `mfa_token` works once, across all instances.** The update that uses up the code
  (or, for a security key, clears the count of guesses) also marks the token spent, so a
  captured token cannot open a second session even with a new code. Of several requests
  with one token and different right codes, exactly one succeeds. A wrong code spends
  nothing. This holds once every instance runs a version with single-use tokens: during a
  rolling upgrade, instances on an earlier version still accept a token more than once.
- **A tenant can require it** (`mfa_required`, `all` or `admins`). A covered user without
  MFA gets an `enrollment_token` instead of a session, and no session or token exists until
  the first code of the new authenticator is right. The token is sealed under its own label,
  so it cannot be used as an `mfa_token` or the reverse, and it stops working once MFA is
  on. A covered user's sessions that do not meet the rule are refused from their next check by
  Chabi on, a covered user cannot turn MFA off, and the rule is read from the main database,
  never the cache.
  Refused is not revoked: the sessions work again if the rule is turned off or, with `admins`,
  if the user stops being an administrator, and so do shared sign-ins (single sign-on, not
  ready). [How to end both](authentication.md#what-turning-a-rule-on-does).
  Access tokens and introspection say how the user signed in (`amr`, `auth_time`). See
  [tenant policy](authentication.md#tenant-policy).
- **A stolen user token is not enough to change MFA,** for a user with a password.
  Turning it on needs the password. Turning it off or replacing the recovery codes needs
  the password and a code. A user with an OPAQUE record has no password to give, so a
  sign-in in the last 5 minutes stands in for it (see
  [OPAQUE sign-in](#opaque-sign-in-experimental)). An administrator's token is different:
  see below.

It also has limits:

- **TOTP can be phished.** A fake sign-in page can pass on a password and code while the
  code still works. A [security key](#security-keys-webauthn) is checked against the origin,
  but a user can still choose a code, so this stays until tenants can require keys.
- **The first set-up under a tenant's rule is trust on first use.** Until a user the rule
  covers has set MFA up, whoever knows their password (or controls their Google or GitHub
  account) can set up their own authenticator at sign-in. The same holds after an
  administrator turns the user's MFA off. The user is told by email, and
  `CHABI_REQUIRE_EMAIL_VERIFICATION` at least makes sure the address was verified first.
- **A tenant's rule does not reach access tokens that applications verify themselves.**
  Turning it on makes Chabi refuse sessions at their next check; an access token already issued
  passes offline checks until it expires. Check `amr` in your API, or use introspection.
- **A passkey counts as a second factor on the authenticator's own word.** Chabi does not
  check attestation, so a passkey meets the tenant's rule and gets `user` and `mfa` in `amr`
  because the authenticator says it verified the user.
- **A tenant's password minimum does not reach OPAQUE passwords.** The server never sees
  them (OPAQUE is experimental, off by default and not independently reviewed).
- **A tenant administrator can turn the rule off,** so a stolen administrator token can
  too. The change is audited as `tenant.policy.updated`.
- **MFA applies when signing in.** Refreshing a session, and changing or resetting the
  password, do not need a code. A password reset does not turn MFA off, not even MFA that
  someone else set up.
- **Administrators can turn MFA off without a code,** including their own, so a stolen
  administrator token or the root admin key can do it too. This is recorded as
  `user.mfa.reset`, and the user gets an email.
- **Anyone who knows a user's password can keep their MFA locked,** for up to 24 hours at
  a time (or `CHABI_LOCKOUT_DURATION`, if that is longer). Guessing then stops, but the
  user cannot sign in either. An administrator can unlock it, but a new lock can follow
  until the password changes. Alert on `user.mfa.locked`.
- **Turning MFA on can miss a sign-in.** A password sign-in that is already in progress
  can open a session just after the others are ended. Users can check their
  [sessions](authentication.md#sign-out) afterwards. Access tokens from the ended sessions
  also still pass offline checks until they expire.
- **On MongoDB, a network split can briefly hide that MFA was just turned on.** Until then,
  a server that is still using the old primary may accept only the password. Codes still
  cannot be used twice.
- **`CHABI_MFA_KEY` cannot be changed** while anyone uses MFA. See
  [the MFA key](deployment.md#the-mfa-key).
- **A remembered device skips the step,** if the tenant allows it. See
  [known devices](#known-devices).

## Known devices

An application can turn on [known devices](authentication.md#known-devices) with
`track_devices`; it is off by default. The setting is the application's, so the person
signing in cannot turn it off. On a tracking application, every session is on a known
device, which the app names with a device token. What a device token can do:

- **On its own, nothing.** It opens no session and is not a credential. Without
  remembering, it only decides which device a session is listed under, and whether a
  sign-in counts as new (and sends the new-device email).
- **With the user's password, while the device is remembered, it skips the MFA step.**
  This is the point of remembering, and its cost: for up to the tenant's
  `mfa_remember_days`, the password and a copy of that token are enough to sign in. A
  [social sign-in](#sign-in-with-google-or-github) counts as the first step here too, so a
  linked provider account and a copy of that token are also enough.
  Tenants choose this; it is off by default. Every skip is audited as
  `user.mfa.skipped` with the device's ID.

Protections:

- **Only the hash is stored,** and the token is never shown again, listed, audited or
  logged.
- **Another user's, an unknown or a removed token counts as none:** the sign-in makes a
  new device. The answer does not say which it was.
- **Trust is checked after the password,** and only for a device of that user, with a
  `trusted_until` in the future, while the user's MFA is not locked, while the tenant's `mfa_remember_days` is above 0 (read
  from the main database, so setting it to 0 applies at once, even with Redis), and with
  a trust stamp that matches. Anything else, a database error included, asks for the
  code.
- **The trust stamp** is an HMAC of the device, the user's password hash and their MFA
  record, with a key derived from `CHABI_MFA_KEY`. Changing the password, or turning MFA
  off and on again, ends every device's trust even if clearing it failed. Trust is also
  cleared explicitly on those changes, on an account or MFA lock, on removing the device,
  on `forget-remembered`, when an administrator turns the user's MFA off, and when an
  administrator disables the user.
- **Only applications that track devices use them.** A non-tracking application never
  reads a device token and never skips the MFA step, whatever trust a device has.
  `track_devices` is cached with the rest of the application, so in the
  [rare cases](deployment.md#if-redis-fails) where an instance uses an old copy, it can
  keep honouring trust after `track_devices` is turned off for up to `CHABI_CACHE_TTL`
  (30 seconds by default), plus any clock difference. With the
  [memory cache](deployment.md#memory-cache), another instance can do so for up to
  `CHABI_MEMORY_CACHE_TTL`. Setting the tenant's
  `mfa_remember_days` to 0 is read from the main database and stops every skip at once.
- **A skip counts only on the remembered device.** The session of a sign-in that skipped
  the MFA step is opened on that device or not at all: if the device is removed at any
  point after the trust check, the sign-in answers `mfa_required` instead. The skip
  (`user.mfa.skipped`) and the sign-in time are recorded only once the session is open.
- **Only a completed MFA step with `remember_device` sets trust,** whether it was done
  with a code or a security key. A sign-in that skipped the step does not extend it. A
  lock set by wrong codes or wrong security-key answers ends the trust.
- **Removing a device signs out every session on it,** and a session being opened on a
  device at the same moment is refused or removed: each database stores the session and
  then checks that the device still exists (on MongoDB, with the same parent check as
  other records). A sign-in refused that way is retried once on a new device, so it
  neither fails nor lands on the removed one, unless it skipped the MFA step on that
  device (see above). It is retried only if the device is really gone, and only the
  session is retried, never the authorization code, so no sign-in stores two sessions.
  The retry can send a second new-device email if the first new device was the one
  removed.
- **A refresh on an application that no longer tracks devices** leaves the session's
  device as it was. Refresh reads the application through the same cache, so in the
  [rare cases](deployment.md#if-redis-fails) described for `track_devices` above, an
  instance with an old copy can still record the refresh on the
  device for up to `CHABI_CACHE_TTL`, or, with the memory cache,
  `CHABI_MEMORY_CACHE_TTL`.

Limits:

- **The token does not change.** A copy keeps working, for as long as the device exists,
  as described above. Rotating it on each sign-in would lose the device whenever an app
  missed a response, or two tabs signed in at once. Remove the device, or call
  `forget-remembered`, to end a copy's use.
- **It is not bound to the hardware.** Chabi cannot tell a copied token from the real
  device, and the device's name comes from the user agent, which the client chooses.
- **A grant can race a clear.** An MFA step with `remember_device` that finishes while
  `forget-remembered` or a lock runs may set trust just after it was cleared. Password and
  MFA changes are covered by the stamp, and a locked MFA step is never skipped while the
  lock lasts. Users can see `trusted_until` in their device list.
- **If clearing fails, the change still happens.** The failure is logged. After a lock,
  that means the trust is back once the lock ends.
- **Devices do not expire by age.** They last until the user, an administrator or the
  limit of 50 per user removes them, or the user is deleted. Past the limit, a new device
  replaces the least recently seen one without an active session, or else the least
  recently seen one, and signs it out (`user.device.evicted`). Someone who can sign in as
  the user can therefore push out their remembered devices.
- **Only tracking applications send the new-device email.** Someone who has the password
  (and passes the MFA step, if the user has one) can sign in through an application of
  the same tenant that does not track devices, and the user gets no email. The sign-in
  is still audited. Turn `track_devices` on for every application of a tenant if the
  email must cover every sign-in.
- **Trust is not bound to the application.** Devices are the user's, so a device
  remembered through one tracking application skips the MFA step in every tracking
  application of the tenant.
- **Refreshing records the refresh caller as the device's last IP address and user
  agent.** For an app that refreshes from its own server (a backend for frontend), that
  is the server, not the user's browser.
- **The new-device email is sent after every sign-in step has passed,** so it tells the
  user about a sign-in that succeeded, not one that was tried. It has the device's name,
  the IP address and the application's name, and no token.

## Security keys (WebAuthn)

[Security keys and passkeys](authentication.md#security-keys-webauthn) can replace the code
at the second step of sign-in. They are **new and not independently reviewed**, and Chabi
makes no claim of FIDO certification or full WebAuthn conformance. They are a second factor
only: the password still comes first. Signing in with a passkey alone is a separate feature,
described in [Passkey sign-in](#passkey-sign-in). The protocol is checked by the `src/webauthn` module, which uses
the go-webauthn library; the core reaches it only through an interface.

What they protect against, and how:

- **A response made for another site does not verify.** Chabi checks the origin in the
  browser's answer against the application's `webauthn_origins`, the relying party ID hash
  against its `webauthn_rp_id`, the challenge, the signature, and that the user was present.
  A look-alike site gets an answer that Chabi refuses. This is what these checks do. They do
  not help if the user approves a key on a page that really has your origin, for example
  after a script was injected into your app.
- **A key cannot sign anyone in by itself.** A WebAuthn answer is accepted only together
  with an unexpired `mfa_token`, which exists only after the right password. The same
  checks apply to direct sign-in and the authorization code flow.
- **A challenge works once.** It is random, lasts 5 minutes, is bound to the user, the
  application and the MFA record, and is used up by the finishing step whatever the result.
  A replayed answer fails.
- **Guesses are counted before they are checked,** with the same count and lock as wrong
  codes, so many answers sent at once do not give extra tries.
- **Only the user's own keys work.** A key is looked up among the user's keys for the
  application's relying party. Another user's key fails.
- **Using a key is saved atomically.** If another request used the key at the same moment,
  one of them fails.
- **A sign count that goes back is refused,** and recorded as `user.mfa.webauthn_clone_suspected`.
- **Adding a key needs the password and a code,** and removing one needs the password, so a
  stolen access token alone cannot add a key of the attacker's. Users get an email for both.
- **Keys end with MFA.** Turning MFA off, resetting it or setting it up again makes the keys
  stop working, so an old key cannot come back with new codes.
- **Every WebAuthn route is rate limited** per IP before anything is checked.
- **Without the verifier, nothing is reachable:** every route and field answers `404`.

Limits:

- **No attestation trust.** Chabi accepts any authenticator whose response verifies. It
  cannot restrict the makes or models users register. The authenticator's identifier is
  stored but not used.
- **TOTP and recovery codes stay.** A user needs MFA with an authenticator app first, and
  still needs a code to turn MFA off or replace the recovery codes. A key does not replace
  them, so anyone who can phish a code still has those paths. Where a key is available, users
  can still choose a code at sign-in: Chabi does not require the key.
- **Clone detection is partial.** The sign-count rule only works when the saved or the new
  count is not zero. Many passkeys always send zero, and zero after zero is accepted.
- **User verification is preferred, not required,** so a key without a PIN or biometric
  check can pass. User presence is always required.
- **The `mfa_required` answer tells someone who knows the password that the user has a key**
  (`details.webauthn`).
- **Keys can sit on a synced passkey provider.** A key reports whether it is backed up
  (`backed_up`), and Chabi does not act on it.
- **Up to 10 keys,** checked when adding starts and when it is confirmed. Requests sent at
  once can slightly exceed it. Each needs the password and a fresh code.
- **No minimum RSA key size** is set: Chabi accepts the sizes the library accepts.
- **A stray key record can remain on MongoDB** if deleting keys after MFA is turned off
  fails. It never counts, and is removed when the same authenticator is added again.
- **Phone and browser support, and how an Android app or iOS app is tied to your domain, are
  not tested** with real devices.

## Passkey sign-in

[Passkey sign-in](authentication.md#passkey-sign-in) lets a user sign in with a discoverable
WebAuthn credential and no password. It is **new and not independently reviewed**, off unless
`CHABI_PASSKEYS=true`, and Chabi makes no claim of FIDO certification or full WebAuthn
conformance. It is for browser apps; Android, iOS and Flutter are a later stage. It uses the
same `src/webauthn` module and relying party settings as the security keys above, and keeps
its own list of passkeys apart from the user's MFA keys.

What it protects against, and how:

- **The response is bound to the origin and the relying party ID.** Chabi checks the origin
  against the application's `webauthn_origins`, the relying party ID hash against its
  `webauthn_rp_id`, the challenge, the signature, that the user was present and that the user
  was verified. A look-alike site gets an answer that Chabi refuses. This is what these checks
  do. They do not stop a user from approving a passkey on a page that really is served from
  your origin but was changed by an attacker, for example after a script was injected.
- **A passkey signs in only its own user, in its own tenant.** It is looked up by tenant,
  relying party ID and credential ID, and the user handle in the answer, when there is one,
  must be the one stored with the passkey.
- **User verification is required** at registration and at sign-in. An answer without it is
  refused, and not turned into a password or MFA step.
- **A challenge works once,** is random, lasts 5 minutes and is bound to the application. A
  replayed answer fails.
- **Using a passkey is saved atomically** on the sign count. If two answers use the same count
  at the same moment, one fails. A count that goes back is refused and recorded as
  `user.passkey.clone_suspected`. A change of the backup-eligible flag is refused.
- **Every failure is one error,** `401 invalid_passkey`. Start takes no email and reads no
  user, so it tells no one whether an address has an account. The audit trail has a fixed
  `reason` for each failure, and never a challenge, response, credential ID or key.
- **Failed answers lock no one.** Nothing counts against a per-user lock, so no one can lock
  out a user by sending bad answers. A user who is locked by wrong passwords is still refused
  (`423 account_locked`), and a passkey sign-in does not clear the count of wrong passwords.
- **Adding a passkey needs the password and, with MFA on, a code,** and removing one needs
  the password, so a stolen access token alone cannot add a passkey of an attacker's. Users
  get an email for both. A user with no password needs a sign-in in the last 5 minutes.
- **A password reset removes every passkey,** before the new password is set and again after
  the sessions end, and the reset email says so. A reset is how a user takes an account back,
  so it leaves no passkey someone else registered. A password change keeps them.
- **A passkey is never the only way in.** There is no passkey sign-up, and a passkey never
  counts as a sign-in method for `last_sign_in_method`.
- **Both routes are rate limited** per IP before anything is checked.
- **Off means unreachable:** every passkey route and field answers `404`, before the request
  is read.

Limits:

- **A UV passkey sign-in skips the MFA code.** Chabi does not check attestation, so it trusts
  the user verification flag that the authenticator reports. A passkey that reports user
  verification without checking it, or an authenticator that is not what the user thinks, is
  taken at its word. Chabi cannot restrict makes or models.
- **The switch is server-wide.** If you need a code after every sign-in, leave
  `CHABI_PASSKEYS` off: there is no per-tenant or per-application setting.
- **A changed page on your real origin is not stopped,** as for security keys.
- **A registration in progress can survive a password reset.** If the user's confirmation
  arrives at the same moment as the second removal, one new passkey can remain. The user can
  remove it from their list after signing in again.
- **The limit of 10 passkeys is not strict** when requests arrive at the same moment.
- **Starting a passkey sign-in without being signed in stores one short-lived challenge row
  per call.** Rows are bounded by the per-IP throttle and removed by expiry cleanup.
- **Limit and uniqueness checks are not atomic.** Up to 10 passkeys is checked when adding
  starts and when it is confirmed, and requests sent at once can slightly exceed it. A
  credential ID used as a passkey and as a security key at once is refused by a check, not by
  one index across both tables, and an authenticator makes a new credential ID for each
  registration.
- **A passkey the authenticator did not keep as discoverable** can be stored when the browser
  does not report `credProps`. It never appears in the sign-in picker, and the user can
  remove it.
- **Clone detection is partial,** as for security keys: zero after zero is accepted.
- **Passkeys can sit on a synced passkey provider.** A passkey reports whether it is backed up
  (`backed_up`), and Chabi does not act on it.
- **A password sign-in that locks the account also stops a passkey sign-in.** Anyone who
  knows the email can still lock the owner out of every sign-in for the length of the lock,
  as today.
- **Phone and browser support are not tested with real devices.**

## Sign in with Google or GitHub

[Signing in with Google or GitHub](authentication.md#sign-in-with-google-or-github) is
**new and not independently reviewed**, and off unless `CHABI_SOCIAL_KEY` is set. It is a
client of the providers' authorization code flow with PKCE, with a checked ID token for
Google. Chabi makes no claim of OpenID Connect certification or conformance for it, and is
not an OpenID Provider for this feature. The code is in `internal/social`, which uses only
the standard library and Chabi's own packages. Providers that a tenant names follow these
rules too, with the differences [below](#generic-openid-connect-providers).

What it protects against, and how:

- **No takeover by email.** A provider account signs in only the user it is linked to. An
  address that already has an account is never signed in or linked by a provider account;
  the owner signs in and links it, after the password. A test creates the account first and
  checks that the provider sign-in is refused.
- **Signing up is off by default** for each provider and tenant. A provider account that is
  not linked and may not sign up is refused. A tenant that has
  [closed sign-up](#closing-sign-up) refuses it whatever the provider's setting.
- **The state is single use, bound and short.** It is random, lasts 10 minutes, and is used
  up by the finish whatever the result. It is bound to the application, the provider, the
  flow (sign-in or link), the user who started a link, and, in the authorization code flow,
  the authorization request. Only its hash is stored, and the PKCE verifier and nonce are
  stored sealed.
- **PKCE with S256 is used for every provider,** and the verifier is sent at the token
  exchange. For Google the ID token must carry the nonce of this sign-in.
- **The ID token is checked** before anything in it is used: RS256 only, signature against
  Google's keys, issuer, audience (only your client ID), `azp`, expiry, issue time, nonce,
  `email_verified` as the JSON `true`, and `hd` against the tenant's `allowed_domains`.
  GitHub's email must be both primary and verified.
- **Outbound calls are limited.** Fixed endpoints for Google and GitHub, 10 seconds, no
  redirects followed, bodies read up to 1 MiB, non-2xx answers and GitHub's
  200-with-`error` refused.
- **The callback must be registered.** `redirect_uri` is compared character for character with
  the application's `redirect_uris` at the start and again at the finish.
- **MFA still applies,** to a code or a security key. A locked or disabled user stays out.
- **Linking and unlinking need the password** (or a recent sign-in for a user without one).
  The only way in cannot be unlinked.
- **A password reset removes every linked account,** as it does passkeys: before the new
  password is set and again after the sessions end, also while social sign-in is off. A reset
  is how a user takes an account back, so no link that someone else made may outlive it. If
  the links cannot be removed, the reset fails and the password stays as it was. The reset
  email says that links are removed, and each removal is audited. A password change keeps them.
  Until the user links the account again, a sign-in with it is refused: with `sign_up_closed` if
  the tenant has [closed sign-up](#closing-sign-up), and `external_account_not_linked` otherwise.
- **Secrets stay secret.** Provider client secrets are stored sealed with `CHABI_SOCIAL_KEY`
  and never returned, audited or logged. Codes, states, verifiers, nonces, ID tokens,
  provider tokens and provider response bodies are not logged or audited either. Only a
  fixed reason goes to the log and audit trail.
- **Every provider failure is one answer,** `external_sign_in_failed`, so a client learns
  nothing about the provider's side. The reason is in the audit trail.
- **The credential endpoints are rate limited** per IP in REST, GraphQL and gRPC: sign-in
  start and finish, link start and finish, and unlink. Listing linked accounts is not.
- **Without the key,** the user routes answer `404` and the admin calls answer `403`
  `social_login_unavailable`.

Limits:

- **Chabi trusts the provider's email verification.** It accepts an email that Google or
  GitHub says is verified. If a provider verifies addresses badly, a sign-up with that
  address gets an account. Sign-up is off until a tenant turns it on.
- **A compromised provider account signs in,** unless the user has MFA. With MFA, the
  provider account alone is not enough, but any MFA weakness still applies.
- **No automatic linking.** A user who has a password account and later uses their Google
  account gets `external_account_not_linked` (or `sign_up_closed`, if the tenant has
  [closed sign-up](#closing-sign-up)) until they link it. This is on purpose.
- **GitHub tokens are discarded, not revoked.** Chabi uses GitHub's access token for two
  reads and forgets it. The token stays valid at GitHub until it expires or the user revokes
  the app there. Chabi stores no provider token for Google either.
- **A social-only user can be locked out by failed passwords,** as a password user can.
  Anyone who knows the email can fail password sign-ins, which are refused and counted
  the same, until the account locks. Locks expire, and an administrator can clear them. A
  provider sign-in of a locked user is refused too.
- **The last sign-in method check counts every linked account,** including one whose provider
  was turned off or removed later. A user without a password can be left with only a link
  that cannot sign in. [Password reset](authentication.md#password-reset) is the way back.
- **MFA that someone else turned on survives a password reset.** Someone who made the account
  in advance, or got into it, can turn MFA on. The reset takes their links, passkeys and
  sessions away, but the owner is then asked for a code they do not have. That locks the owner
  out and lets nobody in. An administrator turns the MFA off.
- **A link in progress can survive a password reset.** If its finish arrives at the same
  moment as the second removal, the link can remain. The same can happen to a link that is
  being removed: Chabi puts the last link of a user without a password back, and a reset that
  runs entirely between its last check and that write is missed. The user can remove such a
  link from their list.
- **A reset can fail after it removed the links,** if the database fails at that moment. A
  user without a password then has no way in until they ask for another reset.
- **The provider's email is not the user's email.** The link keeps the email the provider
  sent when it was linked, and a changed email at the provider does not change the user's.
- **Provider keys are cached.** Google's signing keys are cached for up to an hour and
  refetched at most once a minute, so a key Google withdraws can still verify tokens for
  that long.
- **Changing or losing `CHABI_SOCIAL_KEY`** makes the stored client secrets and pending
  sign-ins unreadable. Configure the providers again.
- **The tests use fake providers.** The real Google and GitHub are never called, so the
  providers' own behavior (their consent screens, rate limits, changes to their APIs) is
  not tested.
- **New, not independently reviewed.** Treat it as such until it has had an outside review.

### Generic OpenID Connect providers

[Providers that a tenant names](authentication.md#a-generic-openid-connect-provider) are **new
and not independently reviewed**, and off unless `CHABI_SOCIAL_OIDC` is set. Chabi makes no
claim of OpenID Connect certification or conformance for them.

**What you allow when you turn it on.** An administrator of any tenant can make your server
send a `GET` to a public HTTPS address of their choice, on any port. If the answer is an
acceptable discovery document, sign-ins also send a `GET` to the `jwks_uri` and a `POST` to
the `token_endpoint` it names. The administrator never sees an answer, only one of a few fixed
reasons. If your tenants are not people you trust with that, leave the switch off: there is no
list of allowed issuers.

What it protects against, and how:

- **Internal addresses are not reached.** Chabi connects only to public addresses. It refuses
  loopback, private, link-local (cloud metadata services among them), carrier-grade NAT,
  documentation and other reserved ranges, for IPv4 and IPv6. The check is made on the address
  that is being connected to, after the DNS lookup, for every connection. A name that points to
  an internal address, or changes between two lookups, is refused too.
- **Only `https`, no redirects, no proxy.** The proxy environment variables are ignored,
  because behind a proxy the check would see the proxy's address. No setting relaxes these
  rules.
- **Calls are bounded:** 10 seconds for each, 1 MiB for an answer, 64 KiB for its headers, 32
  keys of at most 8192 bits. All the calls to the provider at the finish of one sign-in or
  link take at most 20 seconds together. A provider that answers slowly delays only its own
  sign-ins.
- **Creating providers is bounded.** Each create reads a document from an address the
  administrator chose, also when it then fails. At most 2 such creates of one tenant run at the
  same time, and 16 of all tenants. One more is refused at once with `429 rate_limited`, before
  anything is sent. The limits are for each instance.
- **A tenant does not learn that an address was refused.** It sees `provider_unreachable`, in
  the answer and in the audit trail. The server's log says `provider_address_blocked`.
- **The ID token is checked** as [described](authentication.md#what-the-provider-is-asked). The
  user is always the token's `sub`; no setting can name another member.
- **Nothing is signed in or linked by email,** as for Google. A sign-up needs an email that the
  provider says is verified, and a tenant that trusts the provider for it. The address then gets
  an email about the new account.
- **A provider's name is not its identity.** The issuer cannot be changed, and each link and
  each sign-in in progress remembers it. A provider created again under an old name with another
  issuer signs in none of the old users.

Limits:

- **Trusting a provider's `email_verified` means trusting how it checks addresses,** and
  whoever runs it. With sign-up on, it can make an account for an address whose owner was never
  asked, before the owner comes. The owner takes the account back with a
  [password reset](authentication.md#password-reset), except for MFA (see above).
- **Two providers of one tenant can be mixed up.** A dishonest provider can send the browser on
  to an honest one, and so receive the honest provider's code, with its PKCE verifier. It
  has no client secret for the honest provider, which redeeming the code needs, and Chabi does
  not sign anyone in with that code. Chabi does not check the `iss` parameter that some
  providers add to the callback. To prevent mix-up, register a different callback URL at each
  provider, and accept at each only answers to sign-ins started at that provider.
- **NAT64 is recognised only in part.** The well-known prefixes (`64:ff9b::/96` and
  `64:ff9b:1::/48`) are refused. A prefix of your own inside public IPv6 space (`2000::/3`)
  looks like any public address, so an address in it that translates to an internal IPv4
  address is **not** refused. If your network has one, block it for Chabi there. See also
  [deployment](deployment.md#social-sign-in).
- **Services that are public by address but meant for your network** are not recognised. A
  service on a public address that trusts your server's address must check more than that.
- **A refused address answers faster than one that does not respond.** The reason is the same,
  but the time is not.
- **Keys and discovery documents are cached** for up to an hour, on each instance. A key that
  the provider withdraws can verify tokens for that long.
- **The refetch limits are per cached issuer.** A failed fetch is not repeated for a minute, and
  an unknown key ID refetches the keys at most once a minute. Each instance keeps 256 issuers.
  When one is dropped to make room, its limits are forgotten with it, so the next sign-in
  fetches at once.
- **Every start at a failing provider writes an audit event.** The limit per IP is what bounds
  them.
- **A link that no longer works still counts as a way to sign in,** also after its provider got
  another issuer. A user without a password uses a password reset.
- **Such a link also blocks a new person with the same `sub`.** When a provider is created again
  under an old name with another issuer, the old link still holds the `sub`. Whoever has that
  `sub` at the new issuer cannot sign in or sign up (`external_account_not_linked`), or link the
  account (`external_identity_in_use`), while the old link exists. Use a new name for a new
  issuer.

## OPAQUE sign-in (experimental)

[OPAQUE sign-in](authentication.md#opaque-sign-in-experimental) is **experimental, off by
default and not independently reviewed**, and is served over REST, GraphQL and gRPC. Chabi uses an
implementation of OPAQUE (RFC 9807) that runs the RFC's test vectors. The main
protections are:

- **The password never reaches Chabi,** at sign-up, sign-in, reset or switch. Chabi stores
  the record the client uploads.
- **Every start counts as a failed attempt,** for every account that exists, with a record
  or not, until the proof is right (a right proof clears the count, even for an account
  that is disabled or not verified yet), because the answer to a start lets the client
  check one guess. A locked account gets `account_locked` and no answer to check.
- **Starting a reset or a switch counts too.** For an existing account, the answer to a
  registration start comes from the same server key as the answer to a sign-in start, so
  with one sign-in's answer it also lets the client check one guess. A reset start (with
  a reset token) and a switch start (with a recent sign-in) are refused for a locked
  account and count as an attempt; a finished reset or switch clears the count.
- **An email without a record gets an answer made from a made-up record,** the same record
  every time: for an account without a record, the one for its user ID (the credential ID
  its record will have); for an email without an account, the one for that email. Its
  sign-in fails at the finish with `invalid_credentials`, as a wrong password does.
- **The credential ID is `tenant_id:user_id`,** so the part of the answer to a start that
  depends on the server's key stays the same when the account registers a record, switches
  to a new one or resets it.
- **A sign-in works once,** only for the application that started it, and only for 2
  minutes. A wrong proof, and a sign-in that is unknown, used, expired or another
  application's, all answer `invalid_credentials`.
- **A sign-up finishes once,** whether its address was new or taken: the second finish answers
  `invalid_input` for both. The database lets one of several finishes at once through. With
  `CHABI_REQUIRE_EMAIL_VERIFICATION=true`, the first finish has the same answer for both too:
  only the random user ID and the times differ, and `updated_at` is always `created_at`. This
  is about the answers of the sign-up, not about how long they take, nor about [a sign-in after
  it](#known-trade-offs).
- **Each registration gives the user a new record,** and a registration can give its
  record to one user only. Setting a password another way ends the record.
- **MFA follows the proof** exactly as it follows a password.

Its limits:

- **An unknown email costs one fewer database write than a known one,** because only
  known accounts have an attempt to count. The difference in time may show which emails
  have accounts, as it can at password sign-in.
- **An account without a record costs slightly more CPU than one with a record,** because
  its made-up record is derived for each start. The difference in time may show which
  accounts use OPAQUE.
- **Over time, the answers can show that an email got an account.** An email without an
  account gets a made-up record for the email, and an account one for its user ID, so
  someone who sends the same first message before and after a sign-up (or an email
  change) sees the part of the answer that depends on the key change. Someone
  who signs up with an address themselves needs no earlier look: with one first message for
  the start of the sign-up and for a sign-in start after the finish, the part that depends on
  the key is the same if the address was new and different if it was taken. [A sign-in with
  the password just chosen](#known-trade-offs) shows it too.
- **For a user with an OPAQUE record, an access token from a sign-in in the last 5 minutes
  is enough to change the password, switch the record, or turn MFA on.**
- **Someone who takes over an account can keep guessing its previous OPAQUE password**
  against an answer they captured before the takeover, because their own sign-ins and
  switches clear the count. Taking over replaces the user's record and ends their other
  sessions, so it is not silent.
- **A record retired by a password set another way** (a password change or a password
  reset) stays stored until the user's next OPAQUE registration or the user's deletion,
  so someone with the database and `CHABI_OPAQUE_KEY` could still guess the old password
  offline.
- **Anyone who knows an email can lock its account with sign-in starts,** as they can with
  wrong passwords.
- **A locked user cannot start an OPAQUE reset or switch** until the lock ends or an
  administrator unlocks the account. A reset to a plain password
  (`POST /api/v1/auth/password/reset`) still works, and ends the OPAQUE record.
- **Starts sent at the same time can each get an answer before the count reaches the
  limit,** as wrong passwords can at password sign-in. The credential rate limit bounds
  this, but it is per client IP: an attacker with many addresses is not bound by it.
- **A start that is never finished counts as a failed attempt.** A user who abandons
  sign-ins can lock their own account.
- **Chabi cannot see the password,** so it cannot refuse weak, common or breached ones.
  Apps must check them on the device before sign-up, reset or switch.
- **An infected device defeats it,** because the password is typed there.
- **In a browser, the user trusts the site's JavaScript,** which handles the password.
- **`CHABI_OPAQUE_KEY` cannot be changed or lost** while anyone uses OPAQUE sign-in.
  With another key, their sign-ins fail.
- **Mixed fields in an authorization request get different codes:** OPAQUE fields mixed
  with others answer `invalid_input`, while mixing the password and MFA fields answers
  `invalid_request`.

## Tokens

- **RS256, RS384 and RS512 only.** The verifier rejects every other `alg`, including
  `none` and HMAC, before looking at a key — the algorithm-confusion attack has nothing
  to grab. `guard.Config.Algorithms` and `jwt.Validation.Algorithms` can narrow the list.
- **Each key ID means one algorithm.** The JWKS lists every key once per algorithm,
  under a different `kid`, and the verifier refuses a `kid` used with any other `alg`.
- **Signature first.** Claims are parsed only after the signature verifies.
- **Strict parsing.** Exactly three segments, strict unpadded base64url, a 16 KiB size
  cap. The parser is fuzzed.
- **`exp` is mandatory**; a token without one is rejected.
- **Keys of at least 2048 bits**, enforced when loading, generating and reading JWKS.
- **Audience-bound.** `aud` is the application's `client_id`. The `guard` package
  refuses to be constructed without an expected audience.
- **Refresh tokens rotate and are single use**, decided by one atomic database update.
  Reuse revokes the session.
- **Revocation.** Chabi's own endpoints and introspection check the session, user and
  tenant on every call. Offline verifiers learn of a revocation when the token expires.
  That holds for both ways to end a session: sign-out and token revocation.

### Token revocation and introspection

`POST /api/v1/oauth/revoke` and `POST /api/v1/oauth/introspect` use the request and
answer formats of RFC 7009 and RFC 7662, so that OAuth libraries can call them. Chabi
does not claim more than that. The rules:

- **A token is bound to its application.** Only the application a token was issued to can
  revoke it. Any other application, in the same tenant or another, gets success and the
  session lives.
- **One answer for every application that cannot be identified.** A wrong secret, an
  unknown or disabled application, an origin that is not allowed and a public application
  where a confidential one is needed are all `invalid_client`, on all three transports.
- **Body only.** The token and the credentials are read from the form body, never from
  the query string: Chabi never reads them from the URL.
- **Introspection needs a confidential application**, and answers exactly
  `{"active":false}` for everything that is not an active access token of the caller's
  tenant. Asking about a refresh token does not spend it.
- **Audited without the token.** A revocation that ends a session records
  `token.revoked` with the session and the kind of token. The token, its hash and its
  `jti` are never logged or audited. A request that revokes nothing records nothing.
- **Rate limited** per client address, with the same budget as sign-in.

Known differences and limits:

- Revoking a refresh token or an unexpired access token ends the whole session, refresh
  token and all. One access token cannot be revoked while its session lives.
- A session that came from a shared sign-in (single sign-on, not ready to use) ends alone. The
  shared sign-in goes on, so the application can be opened again without a password.
- A resource server that verifies access tokens offline accepts them until `exp`. A
  revocation is seen at once by Chabi's API and by both introspection routes.
- An expired access token revokes nothing; revoke the refresh token to sign out.
- Client-credentials tokens cannot be revoked (`unsupported_token_type`). They expire on
  their own.
- A token that belongs to another application is answered with success and left alone.
  RFC 7009 section 2.1 describes refusing that request; Chabi does not, so that the
  endpoint cannot be used to find out which tokens exist. `logout` has always done this.
- Introspection reports access tokens only, has a `scope` member for client-credentials
  tokens only (user tokens have none), and takes application credentials only (no bearer
  token for the caller).
- A request over the rate limit gets Chabi's envelope with `429`, not an RFC error
  object.

### Sender-constrained tokens (DPoP)

**New, not independently reviewed.** DPoP proofs (RFC 9449) are implemented and tested: ES256
proofs, `cnf.jkt` in access tokens, bound refresh tokens for public applications, single use of
a proof at Chabi, the check on Chabi's own API, and the application setting `require_dpop`. How
to use them is in [authentication.md](authentication.md#sender-constrained-tokens-dpop). Chabi makes
no claim of conformance to RFC 9449.

What Chabi does:

- **A bad proof never gets a bearer token.** The request is refused instead.
- **A proof works once,** on all instances together. Chabi stores a hash of the key's thumbprint
  and the proof's `jti` in the database, never the proof.
- **A bound token needs its proof** on every call to Chabi's own API: the right key, method,
  address and token.
- **The address comes from `CHABI_ISSUER`,** never from the `Host` header.
- **A used refresh token still ends its session,** and a used authorization code too, whatever
  the proof.
- **Proofs are never logged or audited.** The key's thumbprint can be: it is the hash of a
  public key.

Limits:

- **A service that ignores `cnf` accepts a bound token as a bearer token.** Binding protects a
  token only where it is checked. Every verifier written before this feature ignores it. See
  [accepting tokens bound to a key](integration.md#accepting-tokens-bound-to-a-key).
- **Introspection checks no proof.** `active: true` does not say that the sender has the key.
- **It protects a copied token, not a taken-over client.** Whoever has the key too, or runs code
  in the client, such as an injected script in a web page, can make proofs.
- **A proof covers the method, the address and the access token,** not the query, the body or
  other headers.
- **A proof that never reached Chabi can still be used.** Whoever captures a request, token and
  proof together, before Chabi accepts it can send the proof once, for about 70 seconds, with the
  same method and address. The same goes for a request that the rate limit refused.
- **No nonce from the server.** A `nonce` in a proof is ignored. So a client whose clock is more
  than 60 seconds slow or 10 seconds fast cannot use DPoP, and whoever can sign with the key for
  a moment can prepare proofs for later.
- **ES256 only.**
- **Authorization codes are not bound to a key:** the authorization request takes no `dpop_jkt`.
  PKCE protects the code.
- **Refresh tokens of confidential applications are not bound to a key.** They need the client
  secret.
- **An unbound refresh token can be bound by whoever holds it,** a thief included. That thief
  could already redeem it.
- **In GraphQL, one proof covers every field of a request.**
- **Over gRPC, the address in a proof is Chabi's own convention:** the issuer and the full method
  name. No standard covers it.
- **`require_dpop` does not end bearer tokens already issued,** and an instance on an older version
  [enforces none of this](deployment.md#upgrades-and-migrations).
- **Ending a session needs no proof** when it is done with the refresh token or by token
  revocation.

## OAuth 2.0 authorization code flow

Built to the current best practice (RFC 9700, the OAuth 2.0 Security BCP) rather than
the 2012 baseline:

| Measure | Detail |
|---|---|
| PKCE is mandatory | For every application, confidential ones included. Only `S256`; `plain` is refused. |
| Exact redirect matching | `redirect_uri` must equal a registered URI character for character. No wildcards, no prefix matching. On a mismatch Chabi answers with a JSON error and builds no redirect, so it cannot be used as an open redirector. |
| Codes are single use | One atomic database update decides the winner among concurrent redemptions. |
| Replay revokes | A code presented twice revokes the session and tokens issued from it. |
| Short lifetime | 60 seconds. |
| Hashed at rest | Only the SHA-256 of a code is stored. |
| Bound to the client | A code is redeemable only by the application it was issued to, with the same `redirect_uri`. |
| One failure, no retries | A wrong verifier or redirect URI spends the code. Every failure of a check on the code answers `invalid_grant` without saying which one failed. A good code whose access token would be over 16 KiB answers `token_too_large`. |
| No implicit flow | `response_type=token` is rejected; tokens never appear in a URL. |
| Issuer in the response | The redirect carries `iss` (RFC 9207) so clients can detect mix-up attacks. |
| No page, no cookie, no redirect | Chabi serves no pages and never redirects a browser. The code is requested with a JSON call that reads and sets no cookie, so there is no ambient credential for another site to ride on, and an HTML form on another site cannot produce the request (`Content-Type` must be `application/json`). |
| Browser origin | A browser may request a code only from an origin in the application's `allowed_origins`. |
| Same defences as login | The authorization request shares the per-IP rate limit and the account lockout with the login API, and does not reveal whether the email or the password was wrong. |

ID tokens are marked `token_use: id` and are refused as access tokens by Chabi and by
the `guard` package; other verifiers should check that claim.

Limits to know: there is no consent screen (every application in a tenant is
first-party). Each application's flow asks for the password, because single sign-on, below, is
built and tested, but not ready to use and not independently reviewed.

## Single sign-on (not ready)

**Single sign-on is not ready to use and has not been independently reviewed.** It is off
until the root key chooses a sign-in app for a tenant. Its security is described in two
documents for the independent reviewer:

- [Threat model](design/sso-threat-model.md): what is protected, who holds what, each threat
  with the rule and test for it, what is accepted, and what the sign-in app must do.
- [Review checklist](design/sso-review-checklist.md): each rule with its code, its test and how
  to break it, what was not tested, and the sign-off.

## User fields

**New, not independently reviewed.** A tenant can declare [fields of its own](user-fields.md) for its
users. The main protections are:

- **Users do not see hidden fields.** Only the answers to administrators have them. An error does
  not tell a hidden field from one that does not exist, and a tag of the user's own profile is made
  only from what they see. Each API has a
  [test over every answer about a user](testing.md#when-a-hidden-field-could-reach-a-user).
- **The length of hidden values is not given away.** The values that administrators set, hidden or
  not, have a size limit of their own, so users cannot fill up a shared one and measure what is left.
  Nor can they stop an administrator from setting a field with `edit: admin` by filling up their own.
- **No value is in the audit trail, a webhook, an error or Chabi's log,** at any log level. The names
  of fields are.
- **A field reaches an app only if an administrator lists it** for that application, and only while
  users may see it.

It also has limits:

- **Values are not encrypted.** They are in the database, its backups and every access token that
  carries them, for anyone who has these to read. Do not store passwords, keys or other secrets.
- **A field with `edit: user` holds what the user claims,** also inside a signed token. Give rights by
  role, or by a field that only administrators edit.
- **Making a field visible or editable for users shows them what administrators wrote.** The audit
  trail records it in `user_field.updated`, as `visible_to_user` = `false->true` or `edit` =
  `admin->user`. A tenant administrator can do it, so a stolen administrator token can too.
- **A user can notice that something hidden changed:** `updated_at` of their profile moves.
- **A user who has any value, also a hidden one, costs one or two more database reads** in answers
  about them. We do not think that this can be measured over a network, but Chabi does not hide the difference in time.
- **A token keeps a value until it expires,** also after the field is hidden or deleted.
- **A deleted field's values stay in the database** until the user's next `PATCH /users/me` or an
  administrator's next update of the user, and in backups. A sign-in, a new password or a confirmed address
  does not remove them. See [how to remove them](user-fields.md#removing-the-values-of-a-deleted-field).
- **Anyone who has the ID of a public application can read its tenant's sign-up fields,** with their
  labels and options.

## Invitations

**New, not independently reviewed.** An administrator can [invite a person](authentication.md#invitations)
by email address, with roles, groups and field values. The main protections are:

- **The token is stored only as a hash, and works once,** also when several requests use it at the same
  moment. It is in no audit event and no webhook. It is in Chabi's log only with `CHABI_MAILER=log`,
  which is for development.
- **Every token that does not work gets the same answer,** whatever the reason, and before anything is
  said about the password.
- **An invitation never changes an account that exists.** Somebody else can have registered the address
  without owning it. The answer is then `409 email_taken`, and that account gets no rights. Before an
  administrator gives it any by hand, the person should [reset the
  password](authentication.md#password-reset), which needs their mailbox.
- **A former administrator cannot come back through an invitation of their own.** One that gives
  `chabi:admin` works only while its sender is an administrator. A use after that is audited as
  `invitation.refused`. An administrator who sends it again becomes its sender: see the limits below.
- **An address counts as verified only if Chabi mailed the token.** A token that Chabi mails is never in
  an answer.
- **The person cannot set or see what only administrators may.** An answer to them has no hidden value,
  and the size limit does not tell how long the hidden ones are.
- **Inspecting and accepting count against the rate limit** for credentials.

It also has limits:

- **Whoever has the link can create the account,** with everything the invitation gives: also somebody
  who reads the person's mail, or a script on the page that the link opens. Load no third-party content
  there, remove the token from the address bar, and keep the lifetime short for invitations that give
  administrator rights.
- **A token that you send yourself proves nothing about the address.** It is then not verified.
- **A holder of a token that works can learn that the address has an account:** accepting answers
  `email_taken`. This does not depend on `CHABI_REQUIRE_EMAIL_VERIFICATION`.
- **The rule for former administrators is for `chabi:admin` only.** An invitation that gives other rights
  still works after its sender has left. Look through the pending ones, and revoke what should not work.
- **Sending an invitation again makes the caller its sender,** who then answers for everything it gives.
  If the sender of a `chabi:admin` invitation is no longer an administrator, it works again once a current
  administrator resends it. Look at `role_ids`, `group_ids` and `invited_by` before you resend one that
  somebody else sent.
- **Chabi does not limit how many invitations an administrator sends,** so a stolen administrator token can
  send mail from your server to any address.
- **On MongoDB,** wrong clocks and crashes have [effects of their own](deployment.md#invitations-on-mongodb).

## Request handling

| Defence | Detail |
|---|---|
| Rate limiting | Per-IP token bucket on `/api/v1/auth/*`, `/api/v1/oauth/*`, `/api/v1/sso/*`, `/api/v1/users/me/password` and `/api/v1/users/me/mfa/*`, the test and "send again" operations of webhooks, and their GraphQL and gRPC equivalents, for each instance or, with Redis, all of them together. |
| Account lockout | After N consecutive wrong passwords, for a fixed period. Signing in, changing the password and changing MFA settings share the count. |
| Enumeration resistance | Unknown user and wrong password give the same response, and both cost one PBKDF2 computation. Forgot-password and resend-verification always answer `202`, with email sent in the background. With `CHABI_REQUIRE_EMAIL_VERIFICATION=true`, registering an address that has an account answers exactly like a new registration (same status, same shape, a placeholder user that is never stored, same password-hashing cost) and the owner is emailed instead. Only that answer is alike: [a sign-in after it](#known-trade-offs) still shows whether the address was new. |
| Input | Strict JSON (unknown fields rejected), 1 MiB body limit, per-field validation, control characters refused. |
| SQL or MongoDB injection | SQL values are always bound parameters, and `LIKE` wildcards in filters are escaped. MongoDB queries treat user input only as text, never as an operator or a field name. |
| Headers | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, restrictive CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and HSTS when the issuer is `https`. |
| CORS | Exact-match origin allow-list; credentials mode never enabled. Public applications are also checked server-side against their allowed origins. |
| CSRF | The JSON API uses no cookies: tokens travel in the `Authorization` header, which browsers do not attach automatically. Chabi sets no cookies anywhere. |
| Error bodies | Internal errors are logged with the request ID and reported as an opaque `internal_error`. |
| Logs | Never contain passwords, tokens or secrets — except the development mailer (below). |
| Timeouts | Read, header, write and idle timeouts on the server; header size capped. |

## Machine clients

A confidential application can hold roles of its tenant, and its client-credentials token
then carries their permissions ([authorization.md](authorization.md#machine-clients)).
Reserved `chabi:` and `keyora:` permissions are never put into such a token, and it is never
accepted by Chabi's own API. Its limits:

- **It cannot be revoked.** Taking a role away is seen at once by introspection, and by
  offline verification when the token expires. Keep the access-token lifetime short.
- **`aud` is the application that asked for it,** not the service it is sent to. A Go
  `guard` refuses other applications' machine tokens unless `MachineTenantID` is set, and
  then accepts those of that tenant only. Every route of such a service needs a permission
  check: a route behind only `Middleware` is open to every confidential application of the
  tenant.
- **A token over 16 KiB is refused** by Chabi's own verification and by the `guard`, so
  Chabi does not issue one (`token_too_large`). A machine token holds each permission name
  twice (`permissions` and `scope`).

## Tenant isolation

Enforced in storage, in tokens and in the management API, as described in
[architecture.md](architecture.md#multi-tenancy). The test suite attacks each layer
separately: a tenant administrator of A against tenant B's paths (expects `403`),
tenant B's IDs under tenant A's path (expects `404`), cross-tenant role assignment,
cross-tenant introspection and refresh.

## Audit trail

Security-relevant events are recorded per tenant with actor, target, IP address, user
agent and request ID: sign-ins and failures, lockouts, refreshes, reuse detection,
logouts, token revocations, password and email changes, social sign-ins, links and failures
(`user.external.*`), new, remembered and removed devices, skipped MFA steps, and every
administrative change. Read them at
`GET /api/v1/tenants/{id}/audit-events`.

A failure to write an audit event is logged but does not fail the operation, so the
trail is best-effort rather than transactional. Chabi gives each write at most 20 seconds,
also when the client has gone. An event that is not written in that time is lost: the log
has only its type, its tenant and the error.

**Export (new, not independently reviewed).** Another system can pull the trail oldest
first with `GET /api/v1/tenants/{id}/audit-events/export`, GraphQL `auditExport` or gRPC
`ExportAuditEvents`. [Pulling the audit trail into a SIEM](integration.md#pulling-the-audit-trail-into-a-siem)
shows how. For security, know this:

- **Who may read it** is the same as for the list: the root admin key, or an administrator
  of that tenant. A cursor is bound to its tenant and its `type` and `actor_id` filters, and
  is refused elsewhere. There is no credential that can only read the audit trail, so
  protect the one the export runs with like any other administrator credential.
- **An event can be missed.** An event carries the time of the instance that made it, and is
  stored a little later. The export holds back the events of the last 10 seconds so that
  late ones can arrive. The difference between two instances' clocks and the time a write
  takes count together against those 10 seconds. Instances whose clocks are more than 10
  seconds apart can therefore cause a missed event, and so can a smaller difference with a
  slow write. Keep the clocks in sync, and if a gap matters, read an overlapping time window
  again **without** the cursor: with a cursor, `from` cannot go back before it.
- **An event that was never written is not in the export either.** Watch the logs for
  `audit event not recorded`.
- **The lines hold personal data:** user IDs, IP addresses and user agents. They hold no
  passwords, tokens or secrets. What the receiving system keeps, and for how long, is
  outside Chabi's control: events of a deleted user stay in both places.

## Webhooks

**New, off by default and not independently reviewed.** With `CHABI_WEBHOOK_KEY` set, Chabi
posts audit events to HTTPS endpoints that administrators register. This makes the server call
addresses that other people chose, so every target is treated as untrusted.
[Receiving webhooks](integration.md#receiving-webhooks) shows the receiver's side.

> **Warning: a root client that leaves out the tenant registers a server-wide endpoint.** In
> GraphQL a missing or `null` `tenantId`, and in gRPC an unset `tenant_id`, name the server-wide
> endpoints. Such an endpoint **receives the events of every tenant**, with their IP addresses
> and user agents. Only the root admin key can do this, and an empty tenant ID is refused with
> `validation_failed`, but a program that forgets the field gets no error. Check that the tenant
> of the returned webhook is the one you meant, and use a tenant administrator's token for work
> on one tenant. In REST the two have different paths.

**Who may manage them.** The root admin key, or an administrator of the tenant for that tenant's
endpoints. The server-wide ones need the root admin key. An endpoint of another tenant, or a
server-wide one asked for under a tenant, is `not_found`. Sending a test event and sending a
delivery again make the server call out, so they count against the rate limit of sign-in.

**Where Chabi will call:**

- `https` URLs only, without a user name, a password or a fragment, with TLS 1.2 or later and a
  certificate that the system's roots accept.
- Public addresses only. Private, loopback, link-local, shared and other special ranges are
  refused, and so is `169.254.169.254`, the metadata address of many clouds. Chabi resolves the name for
  each attempt, refuses it if **any** of its addresses is not public, and connects to an address
  it has checked, so a name cannot change between the check and the call. No setting loosens
  this.
- No redirect is followed and no proxy is used.
- **Every public address can be called, on any port, also those of your own network.** A service
  of yours that has a public address and is protected only by a firewall towards the outside can be
  reached from Chabi. Block it for the sending instances in an egress filter.
- An attempt has 10 seconds, and 5 of them to connect. Chabi reads at most 16 KiB of headers and
  64 KiB of body from an answer.

**What is kept of an answer** is the status code and one of a few fixed reasons, never a header,
a body or an error text, so the list of deliveries cannot be used to read from a target. For a
tenant's endpoint, an address that was refused is shown as `dns`, the same as a name that does
not resolve, so a tenant cannot find out which names exist on the operator's network. The
server's log has the exact reason, `blocked_address`, and so do the deliveries of server-wide
endpoints.

**The signature** is an HMAC-SHA256 over the time of the attempt and the body. It shows a
receiver that has the secret that the request comes from Chabi, unchanged. The receiver has to
check the time as well, because a captured request stays correctly signed.

**The secret** is shown once, when an endpoint is created and when its secret is rotated. After a
rotation, requests carry a signature of the old secret too, for 24 hours. **A second rotation
within that time drops the oldest secret at once.** If a secret has leaked, rotate twice: the
leaked one then no longer signs anything, and the receiver needs the newest.

**What is not promised:**

- **An event can arrive more than once**, for example when an instance stops between the
  answer and the record of it. **There is no order.**
- **An event can be missing.** An audit event that could not be written gives no webhook.
  On MongoDB the event and its place in the queue are two writes, so a crash between them
  leaves an event in the trail that is not sent. A delivery fails for good after 10 attempts,
  and none is made while an endpoint is disabled. The [audit export](#audit-trail) is the
  record to compare with.
- **Changes to server-wide endpoints are not audited**, because an audit event belongs to a
  tenant. They are logged, at `info` only: with `CHABI_LOG_LEVEL=warn` there is no record.
- **An endpoint can be disabled by one new failure.** Chabi disables one that has failed at
  least 5 times in a row, the first of them 24 hours ago or more. If it failed four times long
  ago and had no events since, the next failure is enough. A success ends the run.
- **The limit of 10 endpoints** for each tenant, and for the server, is approximate: endpoints
  created at the same moment can exceed it by a few.
- **One tenant's slow receivers hold up that tenant, not the others.** An instance has 20 sends
  in flight at most, and at most 5 of them for one tenant; the server-wide endpoints together count
  as one tenant. A slot that becomes free goes first to the tenants that hold the fewest, and
  no send delays the step that turns events into deliveries. **What remains:**
  - Four or more tenants whose endpoints do not answer can together fill all 20 slots. Each such
    send ends after 10 seconds, so the instance then makes only about 2 attempts a second, and every
    other tenant waits for a slot. This lasts until the endpoints are disabled, after a day of
    failures, and a tenant administrator can enable one again. Every further sending instance adds 20
    slots, 5 for each tenant.
  - A tenant that has more events than its 5 slots can send falls behind. What waits longer than
    about 7 days is dropped without a failed delivery. Chabi logs the number, at `warn`.
  - The length of one tenant's backlog does not slow the search for the others' deliveries. If
    the tenants that have enough slots hold all of the oldest ones, the search looks at each
    webhook endpoint of the others, so it takes longer the more endpoints the server has.
- **The events hold personal data.** What a receiver keeps is outside Chabi's control.

## Known trade-offs

These are decisions, with their cost stated.

- **Lockout can be used to lock someone out.** Anyone who knows an email address can
  lock that account by failing repeatedly. Lockouts expire on their own, are audited,
  and can be cleared by an administrator. The alternative — no per-account limit —
  leaves accounts open to distributed guessing.
- **A locked or disabled account is acknowledged.** `account_locked` reveals that the
  address has an account; `account_disabled` is only shown after a correct password.
  Registration reveals whether an address is taken (`409 email_taken`) unless
  `CHABI_REQUIRE_EMAIL_VERIFICATION=true`. Then the registration answers alike and the owner
  is emailed. Without required verification there is no inbox to move the answer to.
- **Signing up and then signing in shows whether an address had an account,** also with
  `CHABI_REQUIRE_EMAIL_VERIFICATION=true`. The answer to the sign-up is alike, but a sign-in
  after it, with the password just chosen, answers `email_not_verified` if the address was new
  and `invalid_credentials` if it was taken. This is so for registration with a password and for
  OPAQUE sign-up (experimental, off by default). For you as the owner of a server: do not count
  on required verification to keep secret who has an account. Whoever can sign up can test an
  address, within the rate limit, but each test emails its owner (unless the
  account is disabled) and creates an account if the address was new.
- **The times in the answer to a sign-up are a small clue too.** With required verification,
  `created_at` is read at the same point for a new address and a taken one. But the work after it
  differs by a few database calls, so the time from `created_at` until the answer arrives can
  differ a little, as the time of the whole request can. Chabi does not hide this.
- **Roles in tokens are a snapshot.** A removed role keeps working offline until the
  next refresh. Shorten the access-token lifetime, or introspect.
- **Refresh reuse detection has false positives.** A client that retries a refresh
  after a lost response is indistinguishable from an attacker and loses its session.
- **Without Redis, the rate limiter is per process and in memory.** With several
  instances the effective limit is multiplied; it also resets on restart. Use
  [Redis](deployment.md#redis) or a limit at the proxy to share it. If Redis fails, each
  instance goes back to its own limit.
- **Cached application and tenant records can be out of date in rare cases.** If Redis
  fails during a change, an instance may still accept a disabled application or old
  client secret for up to `CHABI_CACHE_TTL`, plus any clock difference. See
  [when this can happen](deployment.md#if-redis-fails).
- **With the memory cache, other instances are behind by design.** It is off unless
  `CHABI_MEMORY_CACHE_TTL` is set. Disabling an application, suspending a tenant or
  rotating a client secret can take up to that long (at most 1 minute) to reach the
  other instances. See [the memory cache](deployment.md#memory-cache).
- **`/metrics` is unauthenticated.** Restrict it at the proxy or disable it.
- **The development mailer logs tokens.** `CHABI_MAILER=log` writes invitation, verification and
  reset tokens to the log so the flows can be exercised without SMTP. Chabi warns at
  startup; never use it in production.
- **The root admin key is a single shared secret** with no expiry and no per-person
  attribution. Use tenant administrators for routine work.
- **MFA has limits,** including phishing and lockouts. See
  [multi-factor authentication](#multi-factor-authentication).
- **Finishing a sign-in spends the user's other pending `mfa_token`s too.** The MFA record
  keeps one mark, not a list of spent tokens. Each token's number is its issue time (or just
  above the mark), so a token numbered at or below the one just used stops working. That is
  every token issued earlier and, when the instances' clocks differ, possibly one issued a
  moment later on another instance. A user waiting at the code step on a second device must
  enter the password again.
- **Device tokens do not rotate,** and a remembered device skips MFA with the password
  alone. See [known devices](#known-devices).
- **OPAQUE sign-in is experimental and has limits** of its own. See
  [OPAQUE sign-in](#opaque-sign-in-experimental).
- **Sign in with Google or GitHub is new and has limits** of its own. See
  [Sign in with Google or GitHub](#sign-in-with-google-or-github).
- **Webhooks are new and have limits** of their own, and a root client that leaves out the tenant
  registers an endpoint for every tenant's events. See [Webhooks](#webhooks).
- **Tokens are bearer tokens unless the client uses DPoP.** Whoever holds a copied bearer
  token can use it until it expires. [DPoP](#sender-constrained-tokens-dpop) is new, not
  independently reviewed, and helps only where the binding is checked.
- **The password blocklist is a fixed list** of about 46,000 entries compiled into the
  binary, not a live breach database. It stops the most common passwords, not every
  breached one.

## Tutorial compatibility mode

`CHABI_LEGACY_TUTORIAL_API=true` serves the original tutorial's challenge-response
login. Its stored verifiers are password-equivalent — a copy of the
`legacy_credentials` table is enough to log in as those users — so the statement above
that a database copy yields no usable credential does **not** hold for accounts created
through it. It is off by default, warns at startup, and is for migration only. See
[legacy-tutorial-api.md](legacy-tutorial-api.md).

## Building a secure browser app

Chabi never runs in the browser, but the application in front of it usually does,
and that is where most token theft happens. These are the defences that matter, in
order. The [full-stack example](../examples/fullstack) implements all of them and its
end-to-end checks test each one.

### Keep tokens out of JavaScript

Cross-site scripting (XSS) is the most common web vulnerability, and any token that
JavaScript can read, XSS can steal and send elsewhere.

| Where the browser keeps the token | XSS can steal it? | Notes |
|---|---|---|
| `localStorage` / `sessionStorage` | **Yes**, and it persists | Avoid. |
| A cookie readable by JavaScript | **Yes** | Avoid. |
| JavaScript memory only (SPA with PKCE) | Can be used while the page is open; harder to exfiltrate | Acceptable for SPAs with no server. Re-authenticate or use a refresh token on reload. |
| **Nowhere: a backend for frontend** keeps tokens server-side, the browser holds an `HttpOnly` encrypted session cookie | **No** | Recommended. XSS can still act as the user while the page is open, but cannot take the tokens away. |

### Stop XSS from running

- **Escape by default.** Use a framework that escapes output (React, Vue, Angular,
  server templates) and avoid its escape hatches (`dangerouslySetInnerHTML`, `v-html`,
  `|safe`). If you must render HTML from users, sanitise it with a maintained
  sanitiser.
- **Content-Security-Policy with a nonce**, new for every response:
  `script-src 'self' 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none';
  frame-ancestors 'none'; form-action 'self'`. Injected `<script>` tags, inline event
  handlers and `javascript:` URLs then do not run. Avoid `'unsafe-inline'` for
  scripts.
- **Never reflect text from the URL.** Map error codes to fixed messages instead of
  printing a `?message=` parameter.
- **Validate URLs you render or redirect to.** Only `https:` links; only relative
  paths (not `//host` or `/\host`) for post-login redirects.
- **`X-Content-Type-Options: nosniff`** so uploads and API responses are never
  interpreted as scripts.

### Stop cross-site request forgery

Cookies are sent automatically, so any app that uses them must make sure requests come
from its own pages:

- `SameSite=Lax` (or `Strict`) on the session cookie.
- Every state change is a `POST`, `PUT`, `PATCH` or `DELETE`, sign-out included.
- Check `Origin` (or `Sec-Fetch-Site`) against your own origin on those requests, or
  use a synchronizer token. `SameSite` alone does not cover subdomains or older
  browsers.

An app that sends tokens in the `Authorization` header instead of cookies (an SPA, or
a mobile app) is not exposed to CSRF, which is why Chabi's own API is not.

### Cookie settings

`HttpOnly; Secure; SameSite=Lax; Path=/`, a `__Host-` name prefix (which forbids
`Domain` and requires `Secure`, so sibling subdomains cannot plant or overwrite it),
and contents encrypted with an authenticated cipher such as AES-GCM under a
server-side secret.

### Everything else

- **Clickjacking:** `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **HTTPS everywhere** with HSTS; `Secure` cookies are dropped over plain HTTP.
- **Refresh in one place** and merge concurrent refreshes, or rotation's reuse
  detection will sign users out (and teach them to ignore it).
- **Sign out through Chabi** (`/api/v1/auth/logout`, or `/api/v1/oauth/revoke` with the
  refresh token) so the session dies on the
  server, not just in one browser.
- **Authorize on the server.** Hiding a button is presentation; the API checks the
  permission on every request.
- **Short access tokens** (minutes). The refresh token carries the session.
- **Client IP addresses.** Behind a BFF, forward the client address so Chabi's rate
  limit and session records see users rather than your server; see the
  [example](../examples/fullstack/README.md#client-ip-addresses).
- **Dependencies:** lock files committed, automated updates, and no secrets in
  anything bundled for the browser (in Next.js, nothing secret may start with
  `NEXT_PUBLIC_`).

## Verifying a release

From 0.3.0 on, every archive, the `SHA256SUMS` file and the SPDX
SBOM carry a signed build-provenance attestation, the archives also carry a signed
SBOM attestation, and the container image is signed with cosign. All signatures are
keyless: they are made with the release workflow's own GitHub identity and recorded
in the public Sigstore transparency log, so there is no long-lived signing key to
steal.

```sh
# Binaries: was this archive built by Chabi's release workflow from this repository?
gh attestation verify chabi_v0.3.0_linux_amd64.tar.gz --repo rabbicse/chabi

# Container image (needs read access to it in the registry)
gh attestation verify oci://ghcr.io/rabbicse/chabi:0.3.0 --repo rabbicse/chabi
cosign verify ghcr.io/rabbicse/chabi:0.3.0 \
  --certificate-identity-regexp '^https://github.com/rabbicse/chabi/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The SBOM (`chabi_<version>.spdx.json`) is attached to each GitHub release.

## Hardening checklist

- [ ] Leave `CHABI_LEGACY_TUTORIAL_API` off, or turn it off as soon as migration is done.
- [ ] Serve Chabi only over HTTPS; set `CHABI_ISSUER` to the `https://` URL.
- [ ] Set `CHABI_ADMIN_KEY` from a secret manager; rotate it by restarting with a new value.
- [ ] `CHABI_MAILER=smtp`.
- [ ] Use PostgreSQL with TLS (`sslmode=verify-full`), MySQL with TLS (`tls=true`), or
      MongoDB with TLS (`tls=true`) and access control. Give Chabi its own database user.
      Chabi has not been [tested with MongoDB over TLS](deployment.md#mongodb).
- [ ] If you use Redis: TLS (`rediss://`), a password, a private network, and
      `CHABI_REDIS_SECRET` from a secret manager.
- [ ] Mount `CHABI_KEYS_DIR` from a volume only Chabi can read; back it up.
- [ ] Set `CHABI_KEYS_ENCRYPTION_KEY` (from a secret manager, not stored with the
      keys) so key files and their backups are encrypted.
- [ ] To offer MFA, set `CHABI_MFA_KEY` from a secret manager and back it up apart from
      the database. Every instance needs the same value. To require MFA, set the tenant's
      [policy](authentication.md#tenant-policy) (`mfa_required`), after every instance runs
      a version that has it. Keep every server's clock accurate.
- [ ] Leave `CHABI_OPAQUE_KEY` unset unless you accept an experimental sign-in that has
      not been independently reviewed. If you set it, use a secret manager, give every
      instance the same value and back it up apart from the database.
- [ ] Leave `CHABI_SOCIAL_KEY` unset unless you want sign-in with Google or GitHub, which is
      new and not independently reviewed. If you set it, use a secret manager, give every
      instance the same value and back it up apart from the database. Leave `allow_sign_up`
      off for a provider unless you accept the accounts it creates.
- [ ] Leave `CHABI_SOCIAL_OIDC` off unless you trust every tenant's administrators to choose
      public addresses that your server calls. See
      [generic providers](#generic-openid-connect-providers) (new, not independently reviewed).
- [ ] Leave `CHABI_WEBHOOK_KEY` unset unless you want [webhooks](#webhooks), which are new and not
      independently reviewed. If you set it, use a secret manager, give every instance the same
      value and back it up apart from the database. Look through the server-wide endpoints
      (`GET /api/v1/webhooks`) from time to time: each one receives every tenant's events.
- [ ] `CHABI_REQUIRE_EMAIL_VERIFICATION=true`: unverified addresses cannot sign in,
      and the answer to a registration no longer says whether the address has an account ([a
      sign-in after it still can](#known-trade-offs)).
- [ ] For a tenant whose administrators create or [invite](#invitations) every user, [close sign-up](#closing-sign-up)
      (new, not independently reviewed), after every instance runs a version that has it.
- [ ] If you declare [user fields](#user-fields) (new, not independently reviewed): keep secrets out of
      them, check that no app gives rights by a field with `edit: user`, and look for
      `user_field.updated` with `visible_to_user` or `edit` in the audit trail.
- [ ] If you invite people (new, not independently reviewed): set `CHABI_INVITATION_URL` to an `https` page
      that loads no third-party content, and look for `invitation.created` and `invitation.accepted` with
      `grants_admin`, and for `invitation.refused`, in the audit trail.
- [ ] Set `CHABI_TRUST_PROXY_HEADERS=true` **only** behind a proxy that overwrites
      `X-Forwarded-For`; otherwise leave it `false`.
- [ ] Block or restrict `/metrics`.
- [ ] Keep access-token lifetimes short (the default is 15 minutes).
- [ ] Ship logs somewhere durable and alert on `token.reuse_detected`, `user.locked`,
      `user.mfa.locked` and `user.mfa.reset`. These are audit events, not log messages.
- [ ] Give each application its own `client_id`; do not share secrets between services.
