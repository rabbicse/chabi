# Roadmap

What Chabi does not do yet, roughly in order of priority. Nothing here is promised
for a date. Items move to the [changelog](../CHANGELOG.md) when they ship.

## Next

- **More of OpenID Connect.** The core is in place (ID tokens, `nonce`, `at_hash`,
  `prompt`, `max_age`, userinfo, discovery). Still missing: RP-initiated logout and formal
  OpenID certification. The normal authorization request always answers `login_required` to
  `prompt=none` and `consent_required` to `prompt=consent`. `prompt=none` can succeed only
  through single sign-on, below, which is not ready to use.
  - **RP-initiated logout.** Chabi serves no page, sets no cookie and redirects nobody, so
    it cannot offer the logout page that OpenID Connect describes. Planned instead: a call
    for the tenant's sign-in app, which checks an application's logout request, ends the
    shared sign-in and says where to send the browser. Until then, apps use
    [the existing sign-out call](authentication.md#sign-out).
- **Single sign-on.** Signing in to a second application in the same tenant without
  asking for the password again, with a shared logout. Chabi is API only, so this is an
  API feature: the tenant's sign-in app holds the shared sign-in and asks Chabi for codes.
  **Single sign-on is not ready to use.** Its storage, its rules, its REST, GraphQL and gRPC
  calls and [an example](../examples/sso/README.md) are built, with tests on every database.
  Still to come: the independent security review, mobile examples and checks on real devices.
  Reviewers start with the [threat model](design/sso-threat-model.md) and the
  [review checklist](design/sso-review-checklist.md), which also lists what is not tested.
- **Consent as an API**, for when applications are not all first-party: the sign-in
  screen asks, Chabi records the answer.
- **More for multi-factor authentication (MFA).** TOTP and recovery codes are
  [in place](authentication.md#multi-factor-authentication), and so are
  [tenants that require MFA](authentication.md#tenant-policy) (with set-up at sign-in) and
  the `amr` and `auth_time` claims. Still missing: a way to change `CHABI_MFA_KEY`, a date
  from which a tenant's rule applies (so users can set up MFA in their own time first), an
  emailed confirmation before the first set-up at sign-in, and an `acr` claim.
  [Remembering a device](authentication.md#remembering-a-device-for-mfa) for a tenant's
  chosen number of days is in place.
- **More for known devices.** [Known devices](authentication.md#known-devices) and the
  new-device email are in place. Still missing: binding a device token to the device's
  hardware (for example with a key the device holds), so a copied token stops working,
  and expiring devices that have not been seen for a long time.
- **More for passkeys.** Security keys as a second factor are
  [in place](authentication.md#security-keys-webauthn), and so is
  [passkey sign-in](authentication.md#passkey-sign-in) (both new, not independently
  reviewed). Still missing: passkeys in Android, iOS and Flutter apps (a later stage),
  passkey sign-up and accounts with no password, passkeys at single sign-on, tenants that
  require keys, a minimum RSA key size and a way to ask for or check attestation.
- **More for sender-constrained tokens.** [DPoP proofs](authentication.md#sender-constrained-tokens-dpop)
  with ES256 are in place (new, not independently reviewed). Still missing: nonces from the
  server, binding an authorization code to the key (`dpop_jkt`), other algorithms, support in
  the SDKs and the examples, and an independent review.
- **More for user fields.** [User fields](user-fields.md) are in place (new, not independently
  reviewed). Still missing: types other than string, integer and boolean, asking for required
  fields at a sign-up through a provider, finding users by a value, and an independent review.
- **More for invitations.** [Invitations](authentication.md#invitations) are in place (new, not
  independently reviewed). Still missing: accepting one with a provider account such as Google instead of
  a password, and an independent review.

## After that

- **Signing in without sending the password: the rest of OPAQUE sign-in.** Stage 1 is
  built: the server and its REST routes, with MFA after the proof. So are stage 2, a
  TypeScript client for browsers and Node (not published; it uses REST), and stage 4, the
  same operations over GraphQL and gRPC. All of it is
  [experimental, off by default and not independently reviewed](authentication.md#opaque-sign-in-experimental).
  Not built yet: a Rust core with Kotlin, Swift and Dart bindings, and mobile examples that
  use it (stage 3). The design needs an independent review before anyone relies
  on it. See [the goal and its limits](../README.md#our-goal-your-password-stays-on-your-device).
- **More for external identity providers.** Google, GitHub and
  [OpenID Connect providers that a tenant names](authentication.md#a-generic-openid-connect-provider)
  are in place (all new, not independently reviewed; the last is off unless
  `CHABI_SOCIAL_OIDC` is set). Still missing: an independent review, a tenant setting that
  requires a provider, ID tokens signed with anything but RSA (RS256, RS384, RS512), and
  providers on a private network or behind a proxy.
- **Memory-hard password hashing** (Argon2id) as an opt-in, via a build that accepts
  the dependency.
- **More per-tenant settings**: password rules beyond a minimum length, signing keys, issuers.
  The [tenant policy](authentication.md#tenant-policy) already sets the minimum length, the
  lockout and the MFA rule.
- **An admin console** (web UI) over the management API.
- **Publishing the SDKs.** A Go SDK ([`sdk/go`](../sdk/go/README.md)), a TypeScript SDK
  ([`sdk/typescript/sdk`](../sdk/typescript/sdk/README.md)) and a Python SDK
  ([`sdk/python/sdk`](../sdk/python/sdk/README.md)) are in the repository: new, not
  independently reviewed, not published yet. Still to do: publishing them, and SDKs for the
  other languages, which are served by documented examples until then.

## Process and assurance

- An independent security review before 1.0.
- Load testing with published numbers.

## Explicitly not planned

- **The OAuth implicit flow and the resource-owner password grant.** Both are removed
  from OAuth 2.1 for good reasons.
- **PKCE `plain`.** Only `S256`.
- **Symmetric (HMAC) token signing.** Verifiers should never hold a key that can mint
  tokens.
- **Third-party dependencies in the core module.**
