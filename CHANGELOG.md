# Changelog

All notable changes to CHABI (চাবি) are recorded here. CHABI was called Keyora up to
and including 0.2.0; the entries for those releases use the old name. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain
breaking changes; they are marked **Breaking**.

## [Unreleased]

## [0.4.0] - 2027-01-01

This release adds invitations, user fields, groups and closed sign-up, and fixes faults in GraphQL,
webhooks and OPAQUE sign-up. Chabi is still a pre-release and has had no independent security audit.

**Upgrading from 0.3.0, in short.** The entries below have the details.

1. **Back up the database.** There are five new migrations on PostgreSQL, SQLite and MySQL, and new
   indexes on MongoDB.
2. **With `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` before you start this version,** also if you use
   none of the new features. Without it, sign-in fails on a SQL database, and Chabi does not start on MongoDB.
3. **Update every instance before you use** groups, user fields, invitations or closed sign-up. An
   instance on 0.3.0 does not know them.
4. **Read resources again before you send an `If-Match`:** the entity tags of users, applications and
   tenants change once.
5. **With Redis,** a change to an application or a tenant can take up to `CHABI_CACHE_TTL` to reach
   instances on the other version during a rolling upgrade.

### Added

- **Invitations. New, not independently reviewed.** A tenant administrator invites a person by email
  address, with roles, groups and values of user fields. The person opens the invitation, chooses a
  password and gets the account, also while the tenant has closed sign-up. It works over REST, GraphQL
  and gRPC. See [invitations](docs/authentication.md#invitations).
  - **For administrators:** create, list, get, resend and revoke an invitation (REST `…/invitations`, gRPC
    `InvitationService`). Only the root key and administrators of the tenant can call them. An address has
    one open invitation in a tenant, and a new one replaces it.
  - **For the page that the link opens:** `POST /api/v1/auth/invitations/inspect` and `/accept`
    (`inspectInvitation`, `acceptInvitation`), and with OPAQUE (experimental, off by default)
    `POST /api/v1/auth/opaque/invitation/start` and `/finish`. Accepting does not sign the person in. The
    application must be of the invitation's tenant.
  - **The token is a secret.** Chabi mails it, as a link if the new setting `CHABI_INVITATION_URL` is set.
    With `send_email: false` it is in the answer instead, once, and the address is then not verified.
    `CHABI_MAILER=log` writes it to the log: for development only.
  - **An invitation works once,** for 7 days unless you choose between an hour and 30 days. One that gives
    `chabi:admin` works only while its sender is an administrator. An invitation never changes an account
    that exists. Its field values are cleared when it is closed or has expired, so an expired one that is
    sent again has none. The record is deleted about 30 days later.
  - New error codes, both `409`: `invitation_closed` and `invitation_in_progress` (MongoDB only).
    `invalid_verification_token` is also the answer for every invitation token that does not work.
  - New audit events: `invitation.created`, `invitation.resent`, `invitation.revoked`,
    `invitation.accepted` and `invitation.refused`; `user.registered` has `flow` = `invitation`. None has
    the address, the name, a value or the token. A webhook needs the filter `invitation.*`.
  - **For operators:** a migration adds one table (`0021_invitations` on PostgreSQL and SQLite,
    `0018_invitations` on MySQL), and MongoDB gets five new indexes. With `CHABI_AUTO_MIGRATE=false`,
    **run `chabi migrate` before starting this version, also if you do not use invitations:** without them,
    the hourly clean-up logs an error on a SQL database, and on MongoDB Chabi does not start. **Invite people
    only once every instance runs this version.** On MongoDB, keep the clocks of all servers synchronised:
    see [invitations on MongoDB](docs/deployment.md#invitations-on-mongodb).
  - **SDKs** (new, not independently reviewed, not published yet): the Go, Python and TypeScript clients
    inspect and accept invitations, and the server-side ones also manage them. The OPAQUE package for
    TypeScript has `acceptInvitation`.

- **User fields. New, not independently reviewed.** A tenant declares typed fields of its own for its
  users, such as a department or a badge number, and each user can have a value for each. Users fill
  them in at sign-up and later, or only administrators can. It works over REST, GraphQL and gRPC. See
  [user fields](docs/user-fields.md).
  - **Values are stored as they are, not encrypted:** do not use them for passwords, keys or other
    secrets. A field that users edit holds what the user claims, so do not give rights by it.
  - Five operations to declare fields, for the root key and administrators of the tenant
    (REST `…/user-fields`, gRPC `UserFieldService`), and one that tells a sign-up form what to ask for
    (`GET /api/v1/auth/sign-up-fields`, `signUpFields`, `ListSignUpFields`).
  - **For apps:** every user in an answer has a new object, `fields`, `{}` when there are no values.
    Users do not see hidden fields. Registration, the start of an OPAQUE sign-up (experimental),
    `PATCH /users/me` and an administrator's create and update of a user take `fields`. New error
    codes, both `409`: `user_field_limit_reached` and `user_field_in_token`.
  - **`token_fields` of an application** lists up to 10 fields whose values go into its users' access
    tokens and userinfo, in one claim, `fields`. It is empty by default, so tokens do not change until an
    administrator sets it. The values count towards the 16 KiB of a token (`token_too_large`).
  - **Limits:** about 30 fields for each tenant. For each user, 2048 bytes of JSON for the values that
    the user sets, and 2048 for those that only administrators set.
  - New audit events: `user_field.created`, `user_field.updated` and `user_field.deleted`.
    `user.registered`, `user.created` and `user.updated` name the fields that changed, and
    `application.created` and `application.updated` the `token_fields`. No event has a value. A webhook
    needs the filter `user_field.*` for the first three; `user.*` does not match.
  - **For operators:** a migration adds a table and two columns (`0020_user_fields` on PostgreSQL and
    SQLite, `0017_user_fields` on MySQL), and MongoDB gets one new index. With
    `CHABI_AUTO_MIGRATE=false`, **run `chabi migrate` before starting this version, also if you do not
    use the fields.** **Declare fields only once every instance runs this version:** one on the
    previous version does not know them, and over gRPC ignores values without an error. After a downgrade,
    fields no longer count, except in access tokens already issued, until they expire. The declarations,
    the values and `token_fields` stay in the database, where the old version can neither show nor remove
    them. **After the next upgrade they count again.** The values of a deleted field
    [stay in the database until the user is updated](docs/user-fields.md#removing-the-values-of-a-deleted-field).
  - **With Redis, also if you do not use the fields:** the cached records of applications and tenants have
    a new version. A change to an application or a tenant made during a rolling upgrade from 0.3.0, such as
    disabling it or rotating a client secret, can take up to `CHABI_CACHE_TTL` to reach instances on the
    other version.
  - **SDKs** (new, not independently reviewed, not published yet): the Go, Python and TypeScript
    clients take `fields` at registration, read the sign-up fields and change a user's own values.
    Users and token claims have the values. In `@chabi/opaque`, a transport of your own can now get
    `fields`, an object, among the strings of the body: its type is `TransportBody`.

- **Groups. New, not independently reviewed.** A tenant administrator puts users in a group, and
  every member has the group's roles, as well as the roles assigned to them directly: in access
  tokens, introspection, Chabi's own API, the MFA rule for administrators and the effective
  permissions. It works over REST, GraphQL and gRPC. Groups do not nest. See
  [groups](docs/authorization.md#groups).
  - Twelve operations: create, get, list, update and delete a group; assign, unassign and list its
    roles; add, remove and list its members; list a user's groups. REST: `…/groups`,
    `…/groups/{id}/roles`, `…/groups/{id}/members` and `…/users/{id}/groups`. gRPC: `GroupService`.
    Only the root key and administrators of the tenant can call them.
  - **Limits:** 500 groups for each tenant, 50 roles for each group and 50 groups for each user.
  - **A group can have a role that holds `chabi:admin`.** Its members are then administrators of
    the tenant at once. If the tenant requires MFA of administrators, Chabi refuses those of their
    sessions that do not meet the rule (a second step, a passkey or a remembered device does) for
    as long as they are administrators. The sessions are not ended: they work again when the user
    leaves the group, unless they have expired or were revoked. See [administrators through a
    group](docs/authorization.md#administrators-through-a-group).
  - New audit events: `group.created`, `group.updated`, `group.deleted`, `group.role.assigned`,
    `group.role.unassigned`, `group.member.added` and `group.member.removed`. `group.role.assigned`
    and `group.member.added` have `grants_admin` when they give `chabi:admin`. A webhook needs the
    filter `group.*` for them; `role.*` and `user.*` do not match.
  - **For operators:** a migration adds three tables (`0019_groups` on PostgreSQL and SQLite,
    `0016_groups` on MySQL), and MongoDB gets four new indexes. With `CHABI_AUTO_MIGRATE=false`,
    **run `chabi migrate` before starting this version, also if you do not use groups:** on a SQL
    database Chabi starts without the tables, but sign-in, refresh, introspection of a user's token
    and Chabi's own API with one then fail, also for sessions that are already open. On MongoDB it
    does not start. An instance on the previous version does not see group roles, so **add roles
    and members to groups only once every instance runs this version.** After a downgrade, group
    roles no longer count, except in access tokens already issued, until they expire. The groups,
    their roles and their members stay in the database, where the old version can neither show nor
    remove them. **After the next upgrade they count again, administrators included.**
  - **For apps:** each role in the effective permissions, of a user or an application, has two new
    fields: `direct`, and `groups`, the user's groups that have it. New error codes, all `409`:
    `group_limit_reached`, `group_role_limit_reached` and `user_group_limit_reached`. Tokens have no
    new claims and no group names; a member's token has more roles and permissions.
  - **SDKs** (new, not independently reviewed, not published yet): the server-side clients in Go,
    Python (also asynchronous) and TypeScript have the twelve operations as methods.

- **A tenant can close sign-up. New, not independently reviewed.** The tenant policy has a new
  setting, `sign_up`: `open` (the default, as before) or `invited`. With `invited`, nobody can
  create an account by themselves: registration, OPAQUE sign-up (experimental), a sign-in with a
  provider account that is not linked, and registration in the tutorial-compatibility API are
  refused with `403`. Administrators can still create users, and linked provider accounts still
  sign in. See [closing sign-up](docs/authentication.md#closing-sign-up).
  - **For apps:** a new error code, `sign_up_closed`, over REST, GraphQL and gRPC, which is also
    in the code lists of the Go, Python and TypeScript SDKs (new, not published). `sign_up` is
    in the tenant and in its policy: `signUp` in GraphQL, and in gRPC field 14 of `Tenant`,
    8 of `TenantPolicy`, 5 of `TenantPolicyValues` and 7 of `UpdateTenantPolicyRequest`. A
    refused provider sign-in is audited as `user.external.failed` with the reason
    `sign_up_closed`.
  - **Upgrading:** a new migration adds the column `tenants.sign_up`, with the default `open`
    (`0022_sign_up` on PostgreSQL and SQLite, `0019_sign_up` on MySQL). With
    `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` before the new version starts. MongoDB needs
    no step. **Close sign-up only once every instance runs this version:** an instance on the
    previous version does not know the setting, and people can still sign up there.
    The entity tag of every tenant changes once, because the answers have a new field: an
    `If-Match` with a tag read before the upgrade answers `412`, so read the tenant again.
    During a rolling upgrade, instances on the old and the new version give different tags for
    the same tenant, so `If-Match` can answer `412` until the upgrade ends.

### Changed

- **`name` is optional in `PATCH /users/me`, `updateMe` and `UpdateMe`** when the request has a value in
  `fields`. A request with neither is refused as before.
- **The entity tag of every user and application changes once,** because the answers have new fields:
  an `If-Match` with a tag read before the upgrade answers `412`, so read the resource again. During a
  rolling upgrade, instances on the old and the new version give different tags, so `If-Match` can
  answer `412` until the upgrade ends.
- A registration with several mistakes can report another one first: the name, the email address, the
  password and then the fields are checked, in this order.
- A refresh no longer uses up the refresh token when the user, their roles or their fields cannot be
  read, for example while the database fails.
- Tokens have `<`, `>` and `&` as they are in their JSON, no longer as `\u003c`, `\u003e` and `\u0026`. A
  JSON parser reads the same values.
- The message of `token_too_large` also names the user fields of the application.
- The audit events `role.created`, `role.permissions_set`, `user.role.assigned` and
  `application.role.assigned` have `grants_admin` set to `true` when the role holds
  `chabi:admin`, whatever its name is. Otherwise the key is absent. Events written by 0.3.0 or
  earlier never have it, so the audit trail alone does not show
  [who is an administrator now](docs/authorization.md#who-is-an-administrator-now).
- The Go, Python and TypeScript SDKs (new, not independently reviewed, not published yet):
  - **A path is checked before anything is sent.** One with `.` or `..` as a segment, also
    percent-encoded, a backslash, a `#`, white space, a control character, a character outside
    ASCII or a bad percent sign is refused. Before, TypeScript encoded or dropped some of these and
    sent an encoded `/../`, and Python sent a bad percent sign.
  - **Errors hide more.** In Python and TypeScript, as already in Go, an error no longer shows a
    token, a password or a secret of the request that the answer repeats. The message then says
    so, the request ID is left out, and the code can become `unexpected`. All three also leave out
    a path with a secret in it, and find secrets written with `\/` or in another
    percent-encoding. A secret that is percent-encoded twice is not found.
  - In Go, a message or a request ID is no longer hidden because it contains the `limit`, `offset`
    or `description` of the request.

### Fixed

- **A GraphQL request answered `invalid_query` no longer runs in part.** A list or an object
  where a single value belongs, or a `null` over a default, was found only after validation, and
  the engine then ran what it could: `mutation { logout @include(if: ["x"]) }` answered
  `invalid_query` and also signed the caller out. Such a request now runs nothing.
- **GraphQL `invalid_query` messages no longer repeat the request.** They came from the GraphQL
  library and quoted what was sent, so a mistyped document or a variable of the wrong type could
  send a password, a reset token or a client secret back to the caller. Chabi now writes these
  messages itself, from fixed text and names of its schema, so their wording has changed. The code,
  `locations` and the request ID are as before.
- **A very long webhook backlog of one tenant no longer holds up the deliveries of the others.** To
  find the others' deliveries, the database read past everything that was due for that tenant, and
  with a backlog long enough, the search ran out of time. It now stays short, however long the
  backlog is.
  - **Upgrading:** a new migration adds an index to `webhook_deliveries` (`0023_webhook_claims` on
    PostgreSQL and SQLite, `0020_webhook_claims` on MySQL), and MongoDB gets the same index. With
    `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` before starting this version. On a large
    `webhook_deliveries` table, building the index takes a while, and on PostgreSQL deliveries
    cannot be written until it is done: an instance that is still running can send one but not
    record it, and if the build takes longer than about 20 seconds, that one is sent again
    afterwards. To avoid that, stop the instances that send (`CHABI_WEBHOOK_WORKER`) during the build.
  - **On MySQL, the migration must have run before this version sends webhooks.** Without the index,
    looking for work fails, with an error in the log, while a tenant with a long backlog has a
    delivery on its way. Sending then slows down for every tenant, that one included.

- **An OPAQUE sign-up no longer shows whether an address has an account in what its finish
  answers.** This concerns only servers with OPAQUE sign-in on (`CHABI_OPAQUE_KEY`; experimental,
  off by default, not independently reviewed) and `CHABI_REQUIRE_EMAIL_VERIFICATION=true`, also on
  0.3.0. The finish is meant to answer the same for a new address and a taken one, but someone who
  could sign up there could tell them apart in two ways: for a new address, `updated_at` was later
  than `created_at`, and only for a new address was a second finish with the same
  `registration_id` refused. For a taken one, each further finish also sent another email. Now, over
  REST, GraphQL and gRPC:
  - `updated_at` in the answer is always `created_at`. The stored user keeps its real time, so read
    the user before you send an `If-Match`: the `etag` in the GraphQL and gRPC answers to the
    sign-up no longer matches the stored user.
  - **The `registration_id` of a sign-up works once,** also without required verification. A second
    finish answers `invalid_input`, also where it answered `email_taken` before, and after the user
    was deleted. If a finish fails with a `5xx` or `409 conflict`, start the sign-up again.
  - There is no new migration: a used `registration_id` is kept, as a hash, in the table of used DPoP
    proofs. During a rolling upgrade, instances on the old version still answer as before, and a
    sign-up finished on an old instance can be finished again on a new one, as for a taken address:
    no second user is made.
- **`created_at` in the answer to a sign-up is read at the same point for a new address and a taken
  one,** at registration with a password and at OPAQUE sign-up. With
  `CHABI_REQUIRE_EMAIL_VERIFICATION=true`, it was read a little later for a taken address, after
  Chabi had looked the account up. The difference was less than a millisecond in a test with SQLite
  on one machine.
- The documents said that registration does not reveal who has an account when email verification is
  required. That is true only of the answer to the registration: a sign-in after it, with the
  password just chosen, still shows whether the address was new. They now say so. See [known
  trade-offs](docs/security.md#known-trade-offs).

## [0.3.0] - 2026-12-30

### Added

- **Sign in with an OpenID Connect provider that a tenant names. New, not independently
  reviewed, off by default.** A tenant administrator configures a provider by its issuer URL,
  and users sign in, sign up and link accounts at it through the calls that Google and GitHub
  use, with the provider's name in place of `google`. It works over REST, GraphQL and gRPC.
  Chabi is a client of the provider; this is no claim of OpenID Connect certification or
  conformance. See
  [a generic OpenID Connect provider](docs/authentication.md#a-generic-openid-connect-provider).
  - **For operators:** set `CHABI_SOCIAL_OIDC=true` next to `CHABI_SOCIAL_KEY`, after every
    instance runs this version. It lets tenant administrators choose public HTTPS addresses
    that your server then calls: read
    [the security model](docs/security.md#generic-openid-connect-providers) first. Chabi needs
    direct outbound HTTPS to the providers, and uses no proxy for them.
  - **For apps:** `PUT /api/v1/tenants/{tenant_id}/identity-providers/{provider}` takes a name
    of your choice and five new fields: `issuer`, `scopes`, `claim_mapping`,
    `trust_email_verified` and `display_name`. The answers have them for every provider.
    GraphQL has the same as `issuer`, `scopes`, `claimMapping`, `trustEmailVerified` and
    `displayName`, and gRPC as fields 10 to 14 of `SetIdentityProviderRequest` and
    `IdentityProvider`. New error code: `provider_discovery_failed` (422), when the discovery
    document of a new provider cannot be read or is not accepted. The audit event
    `identity_provider.updated` has the `issuer`.
  - A sign-up needs an email that the provider says is verified, and a tenant that trusts the
    provider for it (`trust_email_verified`). The address then gets an email about the new
    account.
  - **Limits:** ID tokens signed with RSA only (RS256, RS384, RS512), the email must be in the
    ID token, and the provider needs a public address. The issuer of a provider cannot be
    changed. A tenant can create 2 generic providers at the same time, and an instance 16; one
    more answers `429 rate_limited`. The tests use a fake provider.
  - **Upgrading:** new migrations add columns, all with defaults, to `identity_providers` and
    `external_identities` (`0016_oidc_providers` on PostgreSQL and SQLite,
    `0013_oidc_providers` on MySQL). With `CHABI_AUTO_MIGRATE=false`, **run `chabi migrate`
    before starting this version, also if you do not use social sign-in.** Chabi starts without
    the columns, but password resets then fail. On MongoDB this feature needs no step of its
    own, but other entries below add indexes.
- `jwt.VerifySignature` checks a token's signature and returns the payload, without
  checking any claim. It and `jwt.Verify` now refuse a header with a `crit` member.
- **Sender-constrained tokens with DPoP. New, not independently reviewed.** A client that holds a
  P-256 key can send a DPoP proof (RFC 9449, ES256 only) with a request that returns tokens, over
  REST, GraphQL and gRPC. The access token is then bound to the key (`cnf.jkt`, `token_type`
  `DPoP`), and Chabi's own API refuses it without a new proof by the same key. A client that sends
  no proof, to an application that does not require one, sees no change. Chabi makes no claim of
  conformance to RFC 9449. See
  [sender-constrained tokens](docs/authentication.md#sender-constrained-tokens-dpop).
  - **A resource server that ignores `cnf` accepts a bound token as a bearer token.** See
    [accepting tokens bound to a key](docs/integration.md#accepting-tokens-bound-to-a-key).
  - A public application's refresh token is bound to the key too, and stays bound. A confidential
    application's is not.
  - A proof goes in the `DPoP` header (gRPC: `dpop` metadata) and works for one request, so every
    retry needs a new one. There is no server nonce: a client whose clock is more than 60 seconds
    slow or 10 seconds fast cannot use DPoP.
  - New application setting `require_dpop` (GraphQL `requireDpop`), off by default: the application
    gets no access token without a proof.
  - New error code `invalid_dpop_proof`, with a `reason` in the details. The REST token endpoint
    reports it with status 400, other REST routes with 401 and a `DPoP` challenge.
  - Introspection of a bound token has `cnf` (GraphQL `confirmationJkt`, gRPC `confirmation_jkt`)
    and the token type `DPoP`. It checks no proof. The tutorial-compatibility introspection has
    `cnf` and `token_type` for bound tokens only.
  - Both `/.well-known` metadata documents have `dpop_signing_alg_values_supported`. CORS allows the
    `DPoP` request header and lets pages read `WWW-Authenticate`.
  - Go: `jwt` can make and verify proofs (`SignDPoP`, `VerifyDPoP`). `guard.VerifyRequest` is new,
    and `guard.Middleware` and the Gin adapter use it to check a bound token's proof, with the new
    `Config.DPoPURL` and `Config.DPoPReplay`. **`guard.Verify` now refuses a token bound to a key**
    (`ErrProofRequired`).
  - The Go, Python and TypeScript SDK verifiers (new, not independently reviewed, not published
    yet) refuse bound tokens, because they check no proof.
  - The audit events of issued tokens have the key's thumbprint in `dpop_jkt`.
  - **Upgrading:** a migration adds the table `dpop_proofs` and the columns
    `applications.require_dpop` and `refresh_tokens.dpop_jkt` (`0018_dpop` on PostgreSQL and
    SQLite, `0015_dpop` on MySQL); MongoDB gets a new index. With `CHABI_AUTO_MIGRATE=false`, run
    `chabi migrate` before starting this version, on MongoDB too. The cached application record has
    a new version, so copies cached by the previous version are not used. An older version
    enforces none of this: **turn `require_dpop` on, and send proofs, only after every instance
    runs this version.**
- **An optional memory cache.** `CHABI_MEMORY_CACHE_TTL` (from `1s` to `1m`, off by
  default) keeps applications and tenants, and nothing else, in each instance's memory,
  without Redis. Instances do not tell each other about changes: disabling an application
  or tenant, or rotating a client secret, can take up to the TTL to reach the other
  instances. It cannot be used together with a Redis cache or with the `memory` database.
  See [the memory cache](docs/deployment.md#memory-cache).
- **One command to try Chabi.** [`start.sh`](start.sh) starts Chabi in Docker, creates an
  application, signs a test user up and in, and writes the settings to `chabi.env`. See the
  [quick start](README.md#quick-start).
- **Roles and permissions for machine clients.** A tenant administrator can give a
  confidential application the tenant's roles, and its client-credentials tokens then carry
  their permissions. See [machine clients](docs/authorization.md#machine-clients).
  - Four operations: list an application's roles, list its effective permissions, assign a
    role and unassign a role. REST: `…/applications/{id}/roles`,
    `…/applications/{id}/effective-permissions` and `PUT` or `DELETE`
    `…/applications/{id}/roles/{role_id}`. GraphQL: `applicationRoles`,
    `applicationEffectivePermissions`, `assignApplicationRole` and
    `unassignApplicationRole`. gRPC: `ApplicationService.ListApplicationRoles`,
    `ListApplicationEffectivePermissions`, `AssignApplicationRole` and
    `UnassignApplicationRole`.
  - The token carries `roles`, `permissions` and a new `scope` claim. The token answer has
    `scope` too. An application without roles gets the same token as before.
  - The client-credentials grant reads the `scope` parameter of RFC 6749, a list of
    permission names that narrows the token (REST form field `scope`, GraphQL
    `TokenInput.scope`, gRPC `TokenRequest.scope`). A name the application does not hold is
    the `invalid_scope` error. An empty value, or only spaces, counts as none.
  - Introspection of a machine token reports the roles and permissions that the token
    carries and the application still holds, and a new `scope` member (GraphQL
    `TokenIntrospection.scope`, gRPC `IntrospectResponse.scope`).
  - Reserved `chabi:` and `keyora:` permissions are never issued to an application.
  - A machine token cannot be revoked and cannot call Chabi's own API.
  - New audit events `application.role.assigned` and `application.role.unassigned`; the
    `token.client_credentials` event records the granted scope, cut short if long, and the
    number of permissions granted.
  - A new table (migration `0015_application_roles` on PostgreSQL and SQLite,
    `0012_application_roles` on MySQL) and a new MongoDB index. With
    `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` before starting this version. An instance
    on the previous version ignores `scope`, issues tokens without roles or permissions, and
    reports none for a machine token, so assign roles to applications once every instance runs
    this version.
- **`guard.Config.MachineTenantID`**: when set, the Go guard also accepts machine tokens of
  that tenant, whichever application they were issued to. It is empty by default.
  - Once it is set, a route behind only `Middleware` is open to every machine token of the
    tenant, and `RequireRole` passes one that holds the role. `sub` is then an application's
    client ID, not a user ID. Test `Claims.IsMachine` where a handler needs a user.
  - A machine token of the guard's own `Audience` application is still accepted, as before,
    and can now carry permissions.

- **TypeScript SDK: the set-up of MFA that a tenant requires** (the SDK is new, not
  independently reviewed, not published yet). `MfaEnrollmentRequiredError` carries the
  `enrollmentToken`; both clients have `beginMfaEnrollment`; `loginMfa`, `authorize` and
  `signInWithPkce` take `enrollmentToken` with `mfaCode`; results have `recoveryCodes`.
- **A Python SDK** ([`sdk/python/sdk`](sdk/python/sdk), import name `chabi`), **new, not
  independently reviewed, not published**: install it from a checkout. `chabi.verify` verifies
  access tokens offline in an API. `chabi.client` and `chabi.session` sign users in, refresh
  with each refresh token used once, and sign out; they also set up MFA during a sign-in for a
  tenant that requires it. `chabi.aio` has the same classes for
  `asyncio`. CI runs a new job for it, against a real Chabi.
- **OPAQUE sign-in over GraphQL and gRPC. Experimental, off by default, not independently
  reviewed.** An application that speaks GraphQL or gRPC can now sign up, sign in, reset a
  password with a reset token and switch a signed-in user to a new record, as over REST.
  Each fails with `not_found` while `CHABI_OPAQUE_KEY` is unset. No change for REST callers.
  - GraphQL: the mutations `startOpaqueLogin`, `finishOpaqueLogin`, `startOpaqueRegister`,
    `finishOpaqueRegister`, `startOpaqueReset`, `finishOpaqueReset`, `startOpaqueSwitch` and
    `finishOpaqueSwitch`. Protocol messages are base64url strings, as in REST.
  - gRPC: `AuthService.StartOPAQUELogin`, `FinishOPAQUELogin`, `StartOPAQUERegister`,
    `FinishOPAQUERegister`, `StartOPAQUEReset` and `FinishOPAQUEReset`, and
    `AccountService.StartOPAQUESwitch` and `FinishOPAQUESwitch`. Protocol messages are
    `bytes`.
  - The authorization request takes an OPAQUE proof in both: `opaqueLoginId` and `ke3` in
    GraphQL's `authorize`, `opaque_login_id` (field 24) and `ke3` (field 25) in gRPC's
    `OAuthService.Authorize`.
  - A tenant's MFA rule (see tenant policy below) applies after the proof in both, as over
    REST: `mfa_enrollment_required` with an `enrollment_token`. An `enrollment_token` next to
    the OPAQUE fields is `invalid_input`.
- **Token revocation, and introspection without the envelope.** Two new REST routes for
  OAuth client and resource-server libraries: `POST /api/v1/oauth/revoke` uses the request
  and answer formats of RFC 7009, and `POST /api/v1/oauth/introspect` those of RFC 7662
  (form-encoded request, no Chabi envelope, errors as `{"error", "error_description"}`).
  Revocation is also the GraphQL mutation `revokeToken` and the gRPC RPC
  `OAuthService.Revoke`. `POST /api/v1/auth/logout` and `POST /api/v1/auth/introspect` work
  as before. Chabi makes no claim of conformance to either RFC; the known differences are
  in [security.md](docs/security.md#token-revocation-and-introspection).
  - **Revoking a refresh token or an unexpired access token ends the whole session,**
    refresh token and all. Chabi's own API and both introspection routes refuse its access
    tokens at once.
  - **A service that verifies access tokens offline accepts the access token until it
    expires,** exactly as after a sign-out.
  - **Client-credentials tokens cannot be revoked.** They have no session; the application
    they were issued to gets the new error `unsupported_token_type`, and they expire on
    their own.
  - A token that is unknown or belongs to another application, and an expired access
    token, are answered with success and change nothing. To sign out, revoke the refresh
    token: a used or expired one still ends its session.
  - **Introspection answers gain four fields in every transport** when the token is active:
    `aud`, `nbf`, `jti` and `token_type` (`Bearer`) in both REST routes; `audience`,
    `notBefore`, `tokenId` and `tokenType` on GraphQL's `TokenIntrospection`; `audience`,
    `not_before`, `token_id` and `token_type` on gRPC's `IntrospectResponse`. The plain
    route needs a confidential application, reports access tokens only and has no `scope`
    member.
  - `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` gain
    `revocation_endpoint`, `revocation_endpoint_auth_methods_supported`,
    `introspection_endpoint` and `introspection_endpoint_auth_methods_supported`.
  - New audit event `token.revoked`, recorded when a revocation ends a session. Its actor
    is the application; the token is never recorded.
- **Audit export. New, not independently reviewed.** Another system, such as a SIEM, can
  pull a tenant's audit trail oldest first and come back later for what is new.
  `GET /api/v1/tenants/{tenant_id}/audit-events/export` answers JSON Lines
  (`application/x-ndjson`), one event per line; errors are the usual envelope. GraphQL has
  `auditExport` and gRPC `AuditService.ExportAuditEvents`, which return the same events as
  typed objects; a GraphQL request may contain one `auditExport` field. It needs the
  credential the audit list needs: the root admin key or a tenant administrator.
  - Filters: `from` (inclusive), `to` (exclusive), `type` and `actor_id`. A page holds 500
    events unless `limit` (1 to 1000) says otherwise. The `Next-Cursor` response header
    (`nextCursor`, `next_cursor`) is the place to continue from; browsers can read it
    through CORS.
  - Events of the last 10 seconds are held back. An event can still be missed if the
    difference between the clocks of two instances and the time a write takes come to more
    than that together; read an overlapping time window again, without the cursor, if that
    matters, and drop duplicates by `id`.
  - There is no migration. On MySQL, every page sorts all the events left in its range.
  - See `docs/integration.md` for the loop a client runs.
- **Webhooks. New, not independently reviewed, off by default.** Chabi can post audit events,
  signed, to HTTPS endpoints that a tenant administrator registers for the tenant, or the root
  administrator for the whole server. See
  [receiving webhooks](docs/integration.md#receiving-webhooks).
  - `CHABI_WEBHOOK_KEY` (base64 of at least 32 bytes) turns them on and seals the signing
    secrets. Every instance needs the same value. `CHABI_WEBHOOK_WORKER=false` keeps an
    instance from sending.
  - Nine operations: create, list, read, update and delete an endpoint, rotate its secret, send
    a test event, list its deliveries and send one again. REST:
    `/api/v1/tenants/{tenant_id}/webhooks` and, for the whole server, `/api/v1/webhooks`.
    GraphQL: `webhooks`, `webhook`, `webhookDeliveries`, `createWebhook`, `updateWebhook`,
    `deleteWebhook`, `rotateWebhookSecret`, `testWebhook` and `redeliverWebhook`. gRPC: the new
    `WebhookService`.
  - **A root client that leaves out `tenantId` (GraphQL) or `tenant_id` (gRPC) creates a
    server-wide endpoint, which receives the events of every tenant.** Check the tenant of the
    answer. An empty tenant ID is `validation_failed`.
  - The `Chabi-Signature` header holds the time of the attempt and an HMAC-SHA256 of that time
    and the body.
  - An event can arrive more than once and in any order: drop duplicates by the event's `id`.
  - A failed delivery is tried up to 10 times over about 23 hours. An endpoint that has only
    failed for 24 hours, at least 5 times, is disabled.
  - An instance sends up to 20 deliveries at a time, at most 5 of them for one tenant, so an
    endpoint that does not answer delays its own tenant's events. What could not be sent for
    about 7 days is dropped, and the log has the number at `warn`.
  - Only public addresses over HTTPS are called, and no redirect is followed. No setting
    changes that, so a receiver on a private network cannot be used.
  - The payload is the audit event as the audit export has it, with its IP address and user
    agent.
  - New audit events `webhook.created`, `webhook.updated`, `webhook.deleted`,
    `webhook.secret_rotated` and `webhook.disabled`. Changes to a server-wide endpoint are only
    in the server's log.
  - New error codes `webhooks_unavailable`, `webhook_limit_reached` and `webhook_disabled`.
  - New tables (migration `0017_webhooks` on PostgreSQL and SQLite, `0014_webhooks` on MySQL)
    and MongoDB collections. With `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` before
    starting this version, with webhooks on or off. During a rolling upgrade, events written by
    an instance on the previous version are in the audit trail but give no webhook.
- The `role.permissions_set` audit event names each permission once, up to 4 KiB of names, and
  has the number of distinct names in `permission_count`. Before, it held the list as sent,
  so a request that repeated one name could leave an event of about 1 MiB.
- **Tenant policy.** A tenant administrator (or root) can require a second factor for all
  users or for administrators (`mfa_required`: `off`, `admins`, `all`), and set a longer
  minimum password length (`password_min_length`) and a stricter lockout
  (`max_failed_logins`, `lockout_seconds`) than the server's, over REST, GraphQL and gRPC.
  A tenant can be stricter than `CHABI_PASSWORD_MIN_LENGTH`, `CHABI_MAX_FAILED_LOGINS` and
  `CHABI_LOCKOUT_DURATION`, never looser. A user who must have a second factor and has none
  sets one up at their next sign-in (`mfa_enrollment_required`). **Turn a rule on only after
  every instance runs this version.** Turning on `mfa_required` ends sessions that were
  opened without a second factor, including every session opened before this version, at
  their next check by Chabi, and a shared sign-in (single sign-on, not ready) opened without
  one answers `login_required`; access tokens that applications verify themselves stay valid
  until they expire. See [tenant policy](docs/authentication.md#tenant-policy).
  - **For apps:** new REST routes `GET` and `PATCH /api/v1/tenants/{tenant_id}/policy` (the
    `ETag` is the tenant's) and `POST /api/v1/auth/login/mfa/enroll`; a new
    `enrollment_token` field on `POST /api/v1/auth/login/mfa`,
    `POST /api/v1/oauth/authorize` and `POST /api/v1/sso/authorize` (single sign-on, not
    ready), whose answers carry `recovery_codes` after a sign-in that set up MFA; the four
    policy fields on the tenant representation. GraphQL has `tenantPolicy`,
    `updateTenantPolicy`, `beginMfaEnrollment`, `enrollmentToken` on `loginMfa`,
    `AuthorizeInput` and `SSOAuthorizeInput` (single sign-on, not ready), and
    `recoveryCodes` on `LoginResult`, `Authorization` and `SSOAuthorization`; `loginMfa`'s
    `mfaToken` is now optional (`String`). gRPC has `TenantService.GetTenantPolicy` and
    `UpdateTenantPolicy`, `AuthService.BeginMFAEnrollment`, `enrollment_token` on
    `LoginMFARequest`, `AuthorizeRequest` and `SSOAuthorizeRequest` (single sign-on, not
    ready), `recovery_codes` on their responses, and `Tenant` fields 10 to 13. New error
    codes: `mfa_enrollment_required`, `invalid_enrollment_token` and
    `mfa_required_by_policy`. A change is audited as `tenant.policy.updated`.
  - **Known limits:** the first set-up at sign-in is trust on first use: until a covered
    user has set MFA up (and again after an administrator turns it off), whoever knows the
    password can set up the authenticator; the user is told by email. Passwords for OPAQUE
    sign-in (experimental) are not length-checked (the server never sees them). A passkey
    counts as a second factor on the authenticator's own word. A tenant administrator can
    turn the rule off.
  - **Upgrading:** a new migration adds four columns to `tenants` and an `auth_methods`
    column to `sessions` and `sso_sessions`, all with defaults (PostgreSQL and SQLite
    `0014_tenant_policy`, MySQL `0011_tenant_policy`). MongoDB needs no step: documents
    without the fields read as `off`, 0 and no methods. The cached tenant record has a new
    version, so copies cached by the previous version are not used. An older version run
    against the new schema does not enforce the rules: turn them off before going back.
- **Tokens say how the user signed in.** Access tokens, ID tokens and introspection carry
  `amr` and `auth_time` (REST, GraphQL and gRPC; `amr` is also in the discovery document's
  `claims_supported`). Chabi puts these values in `amr`: `pwd` for a password (also with
  OPAQUE, which is experimental), `otp` for an authenticator app code, `user` for a security
  key or a passkey, and `mfa` when a second factor was checked in that sign-in or a passkey
  stood in for both. A Google or GitHub sign-in and a remembered device add nothing, and
  sessions opened before this version have no `amr`. A refresh keeps both values.
  Client-credentials tokens carry neither. Chabi makes no claim of conformance for these
  values. In Go, `jwt.Claims` has `AMR`.
- **A Go SDK (`sdk/go`). New, not independently reviewed, not published yet:** install it from a
  checkout. It checks access tokens in an API without a call to Chabi for each request
  (`Verifier`, with `net/http` middleware), and it signs users in and shares one refresh among
  concurrent callers, from a server that holds a client secret (`ConfidentialClient`,
  `RefreshGate`) or from a program that cannot keep one (`PublicClient`, `Session`). It uses the
  standard library and `src/jwt` only. `src/guard` is unchanged and stays supported. A CI job
  (`sdk-go`) runs `make test-sdk-go`, live tests against a real Chabi and `examples/verify.py`.
  See `sdk/go/README.md`.
- **A TypeScript SDK (`sdk/typescript/sdk`). New, not independently reviewed, not published:**
  install it from a checkout. One half (`@chabi/sdk/verify`) checks access tokens in an API
  without a call to Chabi for each request. The other half signs users in and shares one
  refresh among concurrent callers, from a server that holds a client secret
  (`@chabi/sdk/server`) or from an app that cannot keep one (`@chabi/sdk/client`). A CI job
  (`sdk-typescript`) runs `make test-sdk-typescript`, live tests against a real Chabi and
  `examples/verify.py`. See `sdk/typescript/sdk/README.md`.
- **Full-stack examples matrix: seven stacks** (`examples/fullstack`, overview in
  `docs/examples/fullstack.md`). The same notes app, signed in with Chabi, with no token in the
  browser's JavaScript, built seven ways: the original Next.js + Go example (`nextjs-go`, port
  3000, which stays at its current path `examples/fullstack` with its extra screens and joins the
  contract layout later), and six stacks that follow `examples/fullstack/CONTRACT.md` (sealed
  httpOnly session cookie, password sign-in with an authenticator app or recovery code):
  `nextjs-java` (Spring Boot, 3001), `nextjs-dotnet` (ASP.NET Core, 3002), `nextjs-python`
  (FastAPI, 3003), `vite-go` (React + Vite, 3004), `angular-go` (Angular 22, 3005) and `go-htmx`
  (server-rendered pages with `html/template` and vendored htmx 2.0.11, 3006; pages work with
  JavaScript off). The three `nextjs-*` stacks other than the original share one `web/` (only
  `stack.json` and `.env.example` differ; its `npm run start` runs Next.js behind a small Node
  server that refuses non-canonical `/bff` spellings, which Next.js would otherwise resolve).
  Not production templates.
  - **Transport switch.** Every stack except the original reaches Chabi over REST, GraphQL or
    gRPC, chosen by `CHABI_TRANSPORT` (`rest` by default; any other value stops the backend at
    start, and `GET /bff/info` reports it). The backend reads the same Chabi errors on all
    three (including `mfa_required` with its MFA token, which goes only into the sealed MFA
    cookie and never reaches the browser, `rate_limited` with `retry_after_seconds` and
    `refresh_token_reused`), so the browser gets the same status and error code. The gRPC channel is plaintext, for loopback or a
    private network only. `nextjs-go` stays on REST.
  - **Shared checks and browser suite.** `examples/fullstack/contract` holds `stacks.json`,
    `run-stack.sh`, `verify.py` (the same HTTP checks against stacks 2 to 7, with a witness that
    shows which transport Chabi was reached on; the original keeps its own `verify.py` and
    `fullstack.spec.ts`) and `grid.sh` (every stack on each transport `stacks.json` lists for it; the original is REST only, and a stack whose folder is missing is reported as not run).
    One Playwright suite (`e2e/contract.spec.ts`) drives the browser flows of stacks 2 to 7,
    including go-htmx with JavaScript off.
    `check-copies.sh` fails when copied code drifts apart.
  - **CI.** A job per stack (planned from `stacks.json`) builds it, runs its tests and live tests
    on every transport it supports, and runs the browser suite on one transport per push or on
    all of them with the `grid` input `full`.
  - **Docs.** A full-stack examples page (why a backend for frontend, the stacks side by side,
    the three transports compared, the operation mapping, security notes, troubleshooting) and a
    README per stack.
- Admin console example (`examples/admin-console`): a React page and a Go backend for frontend that manage one tenant (users, roles, permissions, applications, sessions, audit events) with a tenant administrator's own token, plus `configure.sh`, `run.sh` (with `run.sh stop`) and Playwright browser tests run in CI. It is an example, not a released product, and uses REST only.
- Effective permissions: `GET /api/v1/tenants/{tenant_id}/users/{id}/effective-permissions` lists each permission a user holds and the roles that grant it (REST, GraphQL and gRPC).
- **Passkey sign-in. New, not independently reviewed, off by default.** A user who has added
  a passkey (a discoverable WebAuthn credential) can sign in with it and type no password,
  over REST, GraphQL and gRPC. Set `CHABI_PASSKEYS=true` and give the application
  `webauthn_rp_id` and `webauthn_origins`; while it is unset, every passkey route and field
  answers `404 not_found`. It is for browser apps: Android, iOS and Flutter are a later stage.
  Chabi makes no claim of FIDO certification or WebAuthn conformance.
  - **A passkey sign-in with user verification skips the MFA code.** Chabi does not check
    attestation, so it trusts the authenticator's own user verification flag. The response
    is bound to the origin and the relying party ID; a changed page served from your real
    origin is not stopped.
  - **A passkey is never the only way in.** There is no passkey sign-up, and a passkey does
    not count as a sign-in method for `last_sign_in_method`. Security keys (second factor) and
    passkeys are separate lists, and security keys are not converted. A user has up to 10
    passkeys.
  - **A password change keeps passkeys. A password reset removes every one,** and the reset
    email says so for a user who has any. An administrator's MFA reset does not touch them.
  - **For apps:** new REST routes `POST /api/v1/auth/passkey/start` and `/finish`,
    `GET` and `POST /api/v1/users/me/passkeys`, `POST /api/v1/users/me/passkeys/confirm`,
    `POST /api/v1/users/me/passkeys/{id}/remove`, and for tenant administrators
    `GET /api/v1/tenants/{tenant_id}/users/{id}/passkeys` and
    `DELETE /api/v1/tenants/{tenant_id}/users/{id}/passkeys/{passkey_id}`;
    `passkey_challenge_id` and `passkey_credential` on `POST /api/v1/oauth/authorize`. GraphQL
    has `beginPasskeyLogin`, `finishPasskeyLogin`, `myPasskeys`, `beginPasskeyRegistration`,
    `confirmPasskeyRegistration`, `removePasskey`, `userPasskeys` and `removeUserPasskey`,
    and the passkey arguments of `authorize`. gRPC has `AuthService.BeginPasskeyLogin` and
    `FinishPasskeyLogin`, the `AccountService` and `UserService` RPCs, and fields 21 and 22 of
    `AuthorizeRequest`. New error codes: `invalid_passkey`, `invalid_passkey_registration`,
    `passkey_not_discoverable`, `too_many_passkeys` and `passkey_exists`. Single sign-on
    refuses the passkey fields.
  - **Upgrading:** a new migration adds a `passkeys` table and a `user_handle` column on
    `webauthn_challenges` (PostgreSQL and SQLite `0012_passkeys`, MySQL `0009_passkeys`). On
    MongoDB, run `chabi migrate` after upgrading (or leave `CHABI_AUTO_MIGRATE` on): the
    indexes of the new `passkeys` collection are part of the schema, and Chabi does not
    start without them when `CHABI_AUTO_MIGRATE=false`.
  - **Known trade-off:** a passkey registration that is confirmed at the same moment as the
    end of a password reset can leave one passkey behind.

- **Passkey sign-in and account settings in the full-stack example** (`examples/fullstack`,
  enabled with `PASSKEY_SIGN_IN=true`). New, not independently reviewed.
- **A ["Why Chabi?"](docs/why-chabi.md) page** for people comparing identity servers: who
  Chabi is for and not for, what is tested, and its status.
- **An experimental TypeScript OPAQUE client** ([`sdk/typescript/opaque`](sdk/typescript/opaque),
  `@chabi/opaque`, not published), interop tests that run it against the Go server, and optional
  OPAQUE sign-up and sign-in in the full-stack example (`OPAQUE_SIGN_IN`, set by `configure.sh`
  when `CHABI_OPAQUE_KEY` is set). Experimental, off by default, not independently reviewed.
  The client uses `@serenity-kit/opaque` (opaque-ke 4.0, an implementation of RFC 9807);
  Chabi's interop tests show it works with Chabi's Go server.

- **Cursor paging on every list,** over REST (`cursor` query parameter,
  `meta.pagination.next_cursor`), GraphQL (`cursor` argument, `nextCursor`) and gRPC
  (`optional string cursor`, `next_cursor`). A page starts right after the last item of
  the previous one, so records deleted while a client pages through a list make it neither
  repeat nor skip one, and records created meanwhile do not shift the pages, which
  `offset` cannot promise. A cursor works only on the
  list and filters it came from. Offset paging and `total` are unchanged.

- **A five-minute quick start.** [`examples/quickstart`](examples/quickstart) has one small
  program each in Node.js, Go, Java, C# (.NET 10), Python and Ruby, with no packages to
  install, that creates a tenant and an application, signs a user up and in and calls
  `GET /api/v1/users/me`. The README quick start and `docs/getting-started.md` now start
  with Docker and these programs; the curl script and the full-stack guide follow as the
  full way. CI runs every program against a real Chabi.
- **The tutorial-compatibility API says it is deprecated.** While
  `CHABI_LEGACY_TUTORIAL_API` is on, every response from its endpoints (errors and rate
  limits too) carries `Deprecation: @1796342400` (RFC 9745; 2026-12-04) and a
  `Link: <…/docs/legacy-tutorial-api.md#migrating-to-chabis-api>; rel="deprecation"`
  header. Set the new `CHABI_LEGACY_TUTORIAL_SUNSET` (a date such as `2027-06-30`) to also
  send a `Sunset` header (RFC 8594) telling clients when you plan to turn the mode off.
  Chabi's own API is unchanged. Browsers can read the three headers through CORS.

- **Sign in with Google or GitHub. New, not independently reviewed, off by default.** Users
  can sign up, sign in and link their accounts with Google or GitHub, over REST, GraphQL and
  gRPC. Chabi is a client of the providers' authorization code flow with PKCE and, for
  Google, a checked ID token (RS256, issuer, audience, nonce, `email_verified`, and `hd`
  against the tenant's allowed domains). GitHub's email must be primary and verified. This
  is not an OpenID Connect certification claim. Your app sends the user to the
  `authorization_url` Chabi returns and brings the provider's `code` and the `state` back;
  Chabi serves no page and never redirects. **A provider account signs in only the user it
  is linked to: it is never matched by email.** Signing up is off by default for each
  provider and tenant. A user with MFA still gives a code or a security key, unless the
  application tracks devices and the user sends the `device_token` of a device remembered
  for MFA, which skips the step as after a password. A social sign-in does not reset the
  wrong-password count, even when it skips MFA on a remembered device.
  - **For apps:** new REST routes `POST /api/v1/auth/external/{provider}/start` and
    `/finish`, `GET /api/v1/users/me/external-identities`, `POST
    /api/v1/users/me/external-identities/{provider}/start` and `/finish`, `POST
    /api/v1/users/me/external-identities/{id}/remove`, and, for tenant administrators,
    `GET /api/v1/tenants/{tenant_id}/identity-providers` and `PUT` and `DELETE` on
    `/api/v1/tenants/{tenant_id}/identity-providers/{provider}`. The client secret is
    write-only. `POST /api/v1/oauth/authorize` also accepts `external_state` and
    `external_code` in place of `email` and `password` (gRPC `AuthorizeRequest` fields 19
    and 20, GraphQL `externalState` and `externalCode`); mixing them with other credentials
    is `invalid_request`. The finish (`POST /api/v1/auth/external/{provider}/finish`,
    GraphQL `finishExternalLogin`, gRPC `FinishExternalLoginRequest` field 6) accepts
    `device_token` and answers with `device`, as a password sign-in does. GraphQL has `startExternalLogin`, `finishExternalLogin`,
    `myExternalIdentities`, `startExternalLink`, `finishExternalLink`,
    `unlinkExternalIdentity`, `identityProviders`, `setIdentityProvider` and
    `deleteIdentityProvider`, and gRPC the matching RPCs, with the new
    `IdentityProviderService`. New error codes: `social_login_unavailable` and
    `external_account_not_linked` (403), `provider_not_configured`,
    `external_identity_in_use` and `last_sign_in_method` (409), `external_sign_in_failed`
    (401) and `invalid_external_state` (400). Linking needs the password (or a recent
    sign-in for a user without one), and the user gets an email when an account is linked or
    unlinked. New audit events: `user.external.signed_up`, `user.external.linked`,
    `user.external.unlinked`, `user.external.failed` (with a `reason`),
    `identity_provider.updated` and `identity_provider.deleted`. Sign-in and link start and
    finish and unlink are rate limited like the other credential endpoints. See
    `docs/authentication.md`.
  - **Example:** the full-stack example (`examples/fullstack`) shows "Continue with Google" and
    "Continue with GitHub" on its sign-in page when `SOCIAL_PROVIDERS` is set, and
    `configure.sh` sets it up with placeholder Google credentials when `CHABI_SOCIAL_KEY` is
    set. The client secret stays on the Next.js server, and a callback that does not match
    the sealed state cookie is refused before Chabi is called.
  - **Users without a password:** a sign-up with a provider creates a user with no password.
    A password sign-in is refused for such a user, counted and as slow as a wrong password,
    and password reset sets a first password (and removes the links, see "Changed"). The
    check that keeps a user's last way to sign in counts every linked account, including one
    whose provider was later turned off.
  - **For operators:** set `CHABI_SOCIAL_KEY` (base64 of at least 32 random bytes) to turn it
    on; without it the user routes answer `404 not_found` and configuring a provider answers
    `403 social_login_unavailable`. Keep the key apart from the database and do not change or
    lose it: it seals the providers' client secrets. Chabi needs outbound HTTPS to Google
    and GitHub. New migrations `0010_social.sql` (PostgreSQL and SQLite) and
    `0007_social.sql` (MySQL) add the tables `identity_providers`, `external_identities` and
    `external_logins`; MongoDB gets three collections and their indexes. Older servers can
    keep running during the update.
  - **Limits:** Chabi trusts the provider's email verification, a compromised provider
    account signs in unless the user has MFA, GitHub's access token is discarded but not
    revoked, and the tests use fake providers and never call the real ones. See
    `docs/security.md`. For other providers, see the entry on OpenID Connect providers above.
- **Security keys (WebAuthn) as a second factor. New, not independently reviewed, not FIDO
  certified.** After the password, a user who has MFA can sign in with a security key or
  passkey in place of a code, over REST, GraphQL and gRPC. **This entry is a second factor
  only:** signing in with a passkey alone is the separate passkey sign-in entry above (new,
  not independently reviewed, off unless `CHABI_PASSKEYS` is set, and always alongside a
  password or another sign-in method).
  Chabi checks the origin, the relying party ID, the challenge, the signature and user
  presence, and trusts no attestation. Adding a key needs MFA with an authenticator app,
  the password and a code; removing one needs the password. A user has up to 10 keys, and
  they stop working when MFA is turned off or reset. The `chabi` command always includes the
  verifier (the new `src/webauthn` module, built on go-webauthn v0.18.2); a build without it
  answers `404 not_found` on every WebAuthn route and field.
  - **For apps:** applications have two new fields, `webauthn_rp_id` and `webauthn_origins`
    (in REST, GraphQL `webauthnRpId` and `webauthnOrigins`, and gRPC). Keys work for an
    application only when both are set; setting just one is `validation_failed`. New REST
    routes: `GET` and `POST /api/v1/users/me/mfa/webauthn`, `POST
    /api/v1/users/me/mfa/webauthn/confirm`, `POST /api/v1/users/me/mfa/webauthn/{id}/remove`
    and `POST /api/v1/auth/login/mfa/webauthn`. `POST /api/v1/auth/login/mfa` and
    `POST /api/v1/oauth/authorize` also accept `webauthn_challenge_id` and
    `webauthn_credential` in place of `mfa_code`; mixing them is `invalid_request`. The
    `mfa_required` answer has `details.webauthn: "true"` when the user has a key for the
    application. `GET /api/v1/users/me/mfa` now returns `webauthn_credentials`. GraphQL has
    `myWebauthnCredentials`, `beginWebauthnRegistration`, `confirmWebauthnRegistration`,
    `removeWebauthnCredential` and `beginWebauthnLogin`, and gRPC has the matching RPCs.
    **GraphQL's `loginMfa(mfaCode:)` changed from `String!` to `String`.** Queries that pass
    a code still work, but generated client types now see it as nullable. New error codes:
    `webauthn_not_configured`, `webauthn_not_available`, `too_many_webauthn_credentials` and
    `webauthn_credential_exists` (409), `invalid_webauthn_credential` (401) and
    `invalid_webauthn_registration` (400). New audit events: `user.mfa.webauthn_added`,
    `user.mfa.webauthn_removed` and `user.mfa.webauthn_clone_suspected`. Users get an email
    when a key is added or removed. See `docs/authentication.md`.
  - **For operators:** new migrations `0008_webauthn.sql` (PostgreSQL and SQLite) and
    `0005_webauthn.sql` (MySQL) add two columns to `applications` and the tables
    `webauthn_credentials` and `webauthn_challenges`; MongoDB gets two collections and
    their indexes. Older servers can keep running during the update. **The cached
    application record is now `application:5`** (it also gains known devices' field,
    below), so a shared Redis cache refills after the upgrade, and servers of different
    versions do not read each other's cached applications. The new `src/webauthn` module is tagged with every release
    (`src/webauthn/vX.Y.Z`).
  - **Limits:** the tests use a software authenticator, not real devices. Chabi accepts any
    RSA key size the library accepts. See `docs/security.md`.
- **Known devices, for applications that turn them on.** An application with the new
  `track_devices` setting (off by default; GraphQL `trackDevices`) opens every session on
  a device, which the user can list, rename and remove; removing a device signs out every
  session on it. A sign-in on a new device, when the user already has one, sends them an
  email ("New sign-in to your account"). Tenants can let users skip the MFA step on a
  device they choose to remember, for up to 30 days. It works through REST, GraphQL and
  gRPC, and with every database. **Existing applications, and the apps in `examples/`,
  need no change:** with `track_devices` off, sign-ins work as before, make no devices and
  send no email. The setting is the application's, so the person signing in cannot turn it
  off; but someone with the password can sign in through a non-tracking application of
  the same tenant without an email (see `docs/security.md`).
  - **For apps that turn it on:** the first sign-in on a device returns `device: {id, token}`. Keep the
    token and send it as `device_token` with `POST /api/v1/auth/login`, `/login/mfa`,
    `/opaque/login/finish` and `POST /api/v1/oauth/authorize`; an unknown or another
    user's token simply makes a new device. **Update your app to keep and send it:** an
    app that does not makes a new device at every sign-in, and from the second one on
    the user gets a new-device email each time. `remember_device: true` at the MFA step (or
    at `authorize` with `mfa_code`), done with a code or a security key, remembers the
    device. New routes:
    `GET /api/v1/users/me/devices`, `PATCH` and `DELETE /api/v1/users/me/devices/{device_id}`,
    `POST /api/v1/users/me/devices/forget-remembered`, and for administrators
    `GET /api/v1/tenants/{tenant_id}/users/{id}/devices` and
    `DELETE …/users/{id}/devices/{device_id}`. Sessions show `device_id` (empty on
    applications that do not track devices). GraphQL has the
    same fields (`myDevices`, `userDevices`, `renameMyDevice`, `removeMyDevice`,
    `forgetRememberedDevices`, `removeUserDevice`); gRPC adds them to `AccountService` and
    a new `DeviceService`. Device tokens do not rotate; see `docs/security.md`.
  - **For operators:** `PATCH /api/v1/tenants/{tenant_id}` takes `mfa_remember_days` (0 to
    30; 0, the default, is off). Remembering needs `CHABI_MFA_KEY`. New migrations add the
    `devices` table and new columns on `tenants` and `sessions` (on MongoDB, a `devices`
    collection and new indexes). **Creating the index `idx_sessions_device` on a large
    `sessions` table can make sign-ins wait on PostgreSQL** while it is built. The
    migrations also add `track_devices` to `applications`. Cached tenants and applications
    move to new cache kinds, so copies cached by older servers are not read. Disabling a
    user also ends the trust of their remembered devices. New
    audit events: `user.device.new`, `user.device.evicted`, `user.device.remembered`,
    `user.mfa.skipped`, `user.devices.forgotten`, `user.device.renamed` and
    `user.device.removed`. A user keeps at most 50 devices; a new one past that replaces
    the least recently seen.
- **More of OpenID Connect:** `at_hash`, `prompt` and `max_age`, through REST, GraphQL and
  gRPC. ID tokens now contain `at_hash`, which ties them to their access token, and the
  `jwt` package has `HalfHash` to check it. At `/api/v1/oauth/authorize`, `prompt=none` always
  answers `login_required` and `prompt=consent` answers `consent_required`, without checking
  the password. Chabi keeps no browser session and has no consent step. `prompt=login`,
  `prompt=select_account` and `max_age` are accepted, because every request signs the
  user in again. RP-initiated logout and certification are still missing.
- **OPAQUE sign-in (experimental, off by default, not independently reviewed).** With
  OPAQUE (RFC 9807), the user's device proves that it knows the password, and the password
  is never sent to Chabi, even at sign-up. It is served over REST, GraphQL and gRPC (see the
  entry above for the last two), and is off unless `CHABI_OPAQUE_KEY` is set: until then its
  routes answer `404 not_found`. MFA follows the proof exactly as it follows a password.
  - **For apps:** new routes `POST /api/v1/auth/opaque/login/start` and `/login/finish`,
    `/api/v1/auth/opaque/register/start` and `/register/finish` (sign-up),
    `/api/v1/auth/opaque/reset/start` and `/reset/finish` (with a reset token), and
    `/api/v1/users/me/opaque/start` and `/finish` (switch a signed-in user to OPAQUE).
    `POST /api/v1/oauth/authorize` also accepts `opaque_login_id` and `ke3` in place of
    `email` and `password`. Binary fields are base64url. The app needs an OPAQUE client
    with Chabi's settings (see `docs/authentication.md`), and must check new passwords for
    strength and breaches itself, because Chabi never sees them. A user with an OPAQUE
    record cannot sign in with a password; setting a password another way (a reset or a
    change) ends the record. Without a password to confirm, such a user changes their
    password or MFA within 5 minutes of signing in. `reset/start` reads the reset token
    without using it up, and answers `400 invalid_verification_token` for one that cannot
    be used. The credential identifier is `tenant_id:user_id`, so it stays the same
    through email changes and new registrations. Starting a reset or a switch counts
    towards the account lock, as a sign-in start does, and a locked account answers
    `423 account_locked` there.
  - **For operators:** new migrations add the `opaque_records` and `opaque_logins` tables
    (on MongoDB, an `opaque` field on user documents and an `opaque_logins` collection).
    Every instance needs the same `CHABI_OPAQUE_KEY`, which **cannot be changed or lost
    while anyone uses OPAQUE sign-in;** back it up apart from the database. Hourly
    cleanup also deletes expired sign-ins in progress. See `docs/security.md` for its limits.
- **Storage for single sign-on, which is not ready to use.** Every database can now store
  shared sign-ins, the links from sessions to them, and which application of a tenant
  holds them. This entry adds only the storage. The calls that create and accept a shared sign-in,
  and the new response fields, are in the entries below.
  - **For operators:** new migrations add the `sso_sessions` table (an `sso_sessions`
    collection on MongoDB), and new columns on `tenants`, `applications` and `sessions`.
    Older servers can keep running during the update. **Creating the index
    `idx_sessions_sso` on a large `sessions` table can make sign-ins wait on
    PostgreSQL** while it is built, so plan the update for a quiet time. Hourly cleanup
    also deletes expired shared sign-ins that no session links to.
- **The rules for single sign-on, which is not ready to use.** The service now has the
  rules for starting, using, renewing and ending a shared sign-in, and for the tenant's
  sign-in app and the applications allowed to use it. The stage-3 API (next entry) now
  serves them. Single sign-on is still not ready to use and makes no OpenID
  certification claim.
  - **For operators:** two new settings, `CHABI_SSO_TTL` (default `8h`, 1 minute to 720
    hours) and `CHABI_SSO_IDLE_TTL` (default `1h`, at least 1 minute and not longer than
    `CHABI_SSO_TTL`). A bad value stops Chabi at startup; setting only `CHABI_SSO_TTL`
    below `1h` is one. See [configuration](docs/configuration.md#single-sign-on-not-ready).
  - **For users:** a password reset or change, turning MFA on or off, and disabling a user
    now also end that user's shared sign-ins. A tenant has none until its sign-in app is set,
    so nothing changes for a tenant without one.
- **Single sign-on calls over REST, GraphQL and gRPC. Not ready to use yet:** mobile examples,
  checks on real devices and an independent review are still to come. `POST /api/v1/sso/authorize`
  and `POST /api/v1/sso/logout` take the tenant's sign-in app and its secret from a
  server; a request with an `Origin` header is refused with `origin_not_allowed`. The
  settings routes are `PUT /api/v1/tenants/{tenant_id}/sso-application` (root only),
  `PUT .../applications/{id}/sso` and `DELETE .../users/{id}/sso-sessions`. Both sign-in
  routes share the rate limit of `/api/v1/auth/`. Session objects gain
  `from_shared_sign_in`, always present. GraphQL serves the same operations (mutations
  `ssoAuthorize`, `ssoLogout`, `setTenantSSOApplication`, `setApplicationSSO` and
  `endUserSSO`; fields `ssoApplicationId`, `ssoEnabled` and `fromSharedSignIn`). gRPC
  serves them too (`SSOService.Authorize` and `Logout`, which count against the
  credential rate limit, and `TenantService.SetTenantSSOApplication`,
  `ApplicationService.SetApplicationSSO` and `UserService.EndUserSSO`; fields
  `sso_application_id`, `sso_enabled` and `from_shared_sign_in`). Not independently
  reviewed, and no OpenID certification claim.
- **Example single sign-on setup (`examples/sso`):** a sign-in app and two web apps.
  Single sign-on is not ready to use, and not independently reviewed. With `prompt=none`, the
  sign-in app sends a failure back to the application, at the `redirect_to` in Chabi's error,
  instead of showing its own error page.
- **An API walk-through of single sign-on (`examples/sso/api`):** one Python file that makes the
  same calls as the example's three servers, over REST or GraphQL, with no browser. Single
  sign-on is not ready to use.
- **Single sign-on errors say where the application expects them.** Single sign-on is not ready
  to use. `login_required`, `account_selection_required` and `consent_required` from
  `/api/v1/sso/authorize` carry `redirect_to` in the error's details: the application's
  redirect URI with `error`, `iss` and, if there was one, `state`. REST has it in
  `error.details`, GraphQL in `extensions.details` and gRPC in the `ErrorInfo` metadata. Chabi
  still redirects nobody. No other error carries it.
- **A threat model and a review checklist for single sign-on**
  ([threat model](docs/design/sso-threat-model.md),
  [checklist](docs/design/sso-review-checklist.md)), written by Chabi's authors for an
  independent reviewer. The review has not been done. Single sign-on is not ready to use. The
  [deployment guide](docs/deployment.md#backup-and-restore) now says how to end shared sign-ins
  that come back with an older database.
- **For contributors: one suite of single sign-on rules on every store,**
  `internal/service/ssotest`, and end-to-end tests that run single sign-on over REST, GraphQL and
  gRPC, and on two servers with and without Redis. Single sign-on is not ready to use.
- **Multi-factor authentication (MFA).** Users can add a second step to sign-in, using an
  authenticator app (TOTP, RFC 6238) or single-use recovery codes. It needs the new
  `CHABI_MFA_KEY`, and works with every database and through REST, GraphQL and gRPC. Chabi
  opens no session, and issues no token or authorization code, until the second step
  succeeds. It never falls back to only the password. Each code works once, even across
  instances, and wrong codes have their own count, with longer and longer locks. An
  administrator can turn it off for a user.
  - **For apps:** when a user turns MFA on, `login` and `authorize` answer `mfa_required`
    until the app sends their code. **Update your sign-in screens before you set
    `CHABI_MFA_KEY`,** or those users cannot sign in. Nothing changes for other users.
    `email` and `password` are now optional in GraphQL's `AuthorizeInput`, and gRPC has new
    methods and fields. Existing requests still work. Legacy sign-in refuses users with MFA.
  - **For operators:** there is a new table, `user_mfa` (not on MongoDB). Every instance
    needs the same key, which **cannot be changed or lost while anyone uses MFA**. Update
    every instance before you set it, because **older versions do not check MFA.** For the
    same reason, do not go back to an older version while anyone uses MFA.
  - **See also:** a tenant can require MFA, and tokens carry `amr` (both above). Passkey
    sign-in (see above) is off unless `CHABI_PASSKEYS` is set. See `docs/security.md` for the limits.
- **A beginner's guide, [Chabi in pictures](docs/design/visual-guide.md),** with 13
  pictures that can be edited in draw.io. There are also editable draw.io copies of every
  Mermaid diagram, and the flowcharts use the same colours as the pictures. Five
  [interactive diagrams](docs/design/archify/README.md), made with Archify, also come as
  light and dark SVGs.
- **The README now explains a design goal:** signing in without sending the password,
  together with MFA. The first stage is OPAQUE sign-in, above (experimental, off by default,
  not independently reviewed). Two new pictures compare it with how sign-in works today.
  This changes only the documentation.
- **MongoDB** (`CHABI_DB_DRIVER=mongodb`) as a main database that several instances can
  share, with or without Redis. It needs a replica set; standalone servers and sharded
  clusters are refused. It passes the same storage tests as the other databases, and is
  tested on 8.0 without TLS. Writes must reach most members, reads use the primary, and
  the DSN cannot weaken either. Chabi does not start if one of its indexes has different
  keys or options, which could allow duplicates or delete records. If the primary changes,
  most requests wait for the new one instead of failing. **Some changes are not saved all
  at once:** ending all of a user's sessions, or deleting a user or an application, can
  stop partway and must be repeated to finish. See `docs/deployment.md` and `deploy/docker-compose.mongodb.yml`. The driver
  is in its own module, so the core still has no dependencies.
- **Redis (optional)**, with any database. `CHABI_REDIS_URL` and `CHABI_REDIS_SECRET`
  turn on two features:
  - **Cached lookups** of the calling application and its tenant, in `cache-aside` or
    `write-through` mode (`CHABI_CACHE_MODE`). Users, sessions, roles, tokens and codes
    are never cached. Copies are encrypted, and a finished change applies to every
    instance at once while Redis is working.
  - **Rate limits shared by all instances** (`CHABI_RATE_LIMIT_SHARED`).

  Chabi keeps working if Redis fails. The rate limit stays on, and old copies are
  ignored or removed, except in rare cases where one can be used until it expires. There
  are new Redis metrics and `deploy/docker-compose.redis.yml`. Redis Cluster and Sentinel
  are not supported. See `docs/deployment.md`. The Redis client is in its own module, so
  the core still has no dependencies.
- **MySQL** (`CHABI_DB_DRIVER=mysql`), version 8.0.17 or later, as a main database that
  several instances can share. MariaDB is not supported. It passes the same storage tests
  as the other databases, compares text exactly, enforces every foreign key, and retries
  deadlocks. Chabi always sets the connection options it depends on, whatever the DSN
  says. See `docs/deployment.md` and `deploy/docker-compose.mysql.yml`.
- **Design documentation** (`docs/design/`): an end-to-end system design, a C4 model, a
  high-level design and a low-level design, all with diagrams. The README is shorter and
  links to them. Its step-by-step API guide is now `docs/walkthrough.md`. In that guide,
  the GraphQL profile example now works after the sign-out step, and the administrator
  role has its correct name, `chabi-admin`.
- **Test levels and a smoke command.** `make test-unit`, `test-integration`,
  `test-functional`, `test-e2e`, `test-browser` and `smoke` run each level of the tests
  (`docs/testing.md`). A new Go module, `src/tests`, holds a smoke command and end-to-end
  tests that start real server processes: the same journey over REST, GraphQL and gRPC, the
  default rate limits, and two servers sharing one PostgreSQL schema. The smoke command
  checks a running server read-only, or, in disposable mode and on a local throwaway server
  only, also runs the journeys with an admin key from the environment. Browser tests
  (Playwright, Chromium) drive the full-stack example. CI now requires the PostgreSQL,
  PgBouncer and two-server tests to pass instead of skipping, runs the end-to-end and
  browser tests, and smoke-tests the container image. The module is not published or
  tagged. There is also a new test for ending a user's session as an administrator over
  REST.
- **Mobile examples:** native apps for Android (Kotlin, Jetpack Compose) and iOS (Swift,
  SwiftUI), and a Flutter app for both. Each signs in through its own screens as a public
  application with PKCE, keeps the refresh token in the platform's secure storage, and
  never runs two refreshes at once. CI builds the apps and runs their sign-in tests
  against a live Chabi.
- **Full-stack example** (`examples/fullstack`): a Next.js (React) front end that is
  also a backend for frontend, and a Go notes API, on Chabi. Tokens never reach the
  browser: the Next.js server signs in with the client secret and keeps them in an
  AES-256-GCM-sealed, httpOnly, SameSite cookie (`__Host-` and `Secure` over HTTPS). It
  covers sign-up, sign-in, transparent refresh (with concurrent refreshes merged so
  rotation's reuse detection does not sign users out), sign-out, session listing and
  revocation, and permission-, role- and ownership-based authorization in the API,
  with a per-request nonce CSP, Origin-checked forms and no open redirects.
  `verify.py` runs 53 end-to-end checks; a new CI job runs them against a production
  build.
- **Getting started guide** (`docs/getting-started.md`): choosing an architecture,
  running the full-stack example, following a request through it, building your own
  app, and a go-live checklist.
- **Security documentation**: a "security by design" summary of what Chabi's design
  rules out and what it does not yet cover, a guide to securing browser applications
  (XSS, token storage, CSRF, CSP, cookies), and release verification.
- **Signed releases with an SBOM.** The release workflow attaches an SPDX SBOM,
  creates Sigstore-signed build-provenance attestations for every archive and the
  checksum file and SBOM attestations for the archives, signs the container image with
  cosign (keyless), and stores provenance and SBOM attestations with the image.
  Verify with `gh attestation verify` or `cosign verify` (see `docs/security.md`).
- **`.env.example` templates** for the examples (`examples/.env.example`) and for both
  apps of the full-stack example (`api/.env.example`, `web/.env.example`). The
  full-stack apps now read `.env` from their own directories (`configure.sh` writes
  `api/.env` and `web/.env`; it used to write `fullstack/.env` and `web/.env.local`).
- **Conditional updates and idempotency keys. New, over REST, GraphQL and gRPC.** Tenants,
  applications, users, roles, identity providers and the signed-in user's profile carry an
  entity tag (`ETag` header, `etag` field). The seven updates (tenant, application, user,
  role, role permissions, `PATCH /users/me`, set identity provider) take `If-Match` (REST
  header, `ifMatch` in GraphQL, `if_match` in gRPC): a stale tag answers `412
  precondition_failed`, and `*` matches any existing resource. Single-resource reads answer
  `304` to a matching `If-None-Match` (REST only), and `If-None-Match: *` on setting an
  identity provider means create only. The five creates (tenant, application, user,
  permission, role) take an `Idempotency-Key` of 1 to 255 visible ASCII characters, kept for
  24 hours per caller, tenant and operation: the same key and body replays the create
  (`Idempotent-Replayed: true`, `replayed` in GraphQL and gRPC; a replayed application has no
  `client_secret`), another body is `422 idempotency_key_reused`, and a key still in use is
  `409 idempotency_key_in_use`. The status codes follow the IETF `Idempotency-Key` draft,
  with no claim of conformance. New error codes: `precondition_failed`,
  `precondition_not_supported`, `idempotency_key_reused`, `idempotency_key_in_use`. Under
  `/api/v1/`, a route that does not take one of these headers refuses it with `400`. CORS
  allows the three request headers and exposes `ETag` and `Idempotent-Replayed`. See
  `docs/api.md`.
- **A profile tag.** The tag of `GET` and `PATCH /api/v1/users/me` (GraphQL `Profile.etag`,
  gRPC `GetMeResponse.etag`) covers the user and their live roles and permissions, so it
  changes when a role is assigned or a role's permissions change, and it differs from the
  tag of the same user in the administration API. A user's tag also changes at sign-in
  (`last_login_at`).

### Changed

- **A password reset removes every linked provider account,** Google and GitHub included, as it
  removes every passkey. This holds for a reset with a password and with OPAQUE (experimental),
  also while social sign-in is off. Before, the links stayed, and so did one that someone else
  had made. The user signs in with the new password and links the accounts again. Until then,
  signing in with the provider answers `external_account_not_linked`. The reset email says so to
  users who have a link; say it on your reset screen too. Each removal is audited as
  `user.external.unlinked` with the reason `password_reset`. MFA stays on, as before.
- **The OpenAPI description no longer lists the providers.** The `provider` of
  `IdentityProvider`, of `ExternalIdentity` and in the paths was an enum of `google` and
  `github`; it is now a string, because a tenant can choose a name. **Regenerate clients that
  were generated from it** before a tenant adds a provider of its own: an old one can fail on
  the new name.
- **The entity tag of every configured identity provider changes once,** because the answers have
  new fields. An `If-Match` with a tag read before the upgrade answers `412`; read the providers
  again.
- **The subject of an email can hold characters other than ASCII.** It is now encoded (RFC 2047)
  and folded. Subjects in plain ASCII are unchanged.
- **Upgrade note: a client-credentials request with a `scope` can now be refused.** The
  parameter was ignored before. It is now read, so an application with no roles that already
  sends one gets `invalid_scope`. Stop sending it, or give the application roles that hold
  those permissions.
- The client-credentials grant now reads the database for the application's roles, so it no
  longer succeeds from cached data while the database is down.
- **Go guard:** an ID token issued for another audience is now refused with
  `guard.ErrIDToken` (before: the audience error).

- **A shared sign-in ends when its new `sso_token` was not delivered.** Single sign-on is not
  ready to use. If a sign-in through the sign-in app fails after it created the shared
  sign-in or replaced its token (the application was changed meanwhile, a database call
  failed, the request was cancelled), or if the database did not say whether the token was
  replaced, the shared sign-in now ends with every session opened from it, and the user signs
  in again. Before, the sessions stayed open and a shared logout with the old token did
  nothing. The audit event is `sso.ended` with the reason `sign_in_not_finished`. Opening an
  application with an existing `sso_token` is unchanged.

- **Writing an audit event now takes at most 20 seconds.** Before, Chabi set no limit on
  SQLite, PostgreSQL and MySQL, so a request could wait much longer for a database that did
  not answer, even after the client had gone. (SQLite itself stops waiting for a lock after 5
  seconds by default.) On MongoDB each database operation already had a limit, 15 seconds by
  default. An event that could not be written in that time is lost: only its type, its tenant
  and the error are logged, not the event itself. The operation does not fail, as for any
  other audit write that fails.

- **A mixed second step has a new message.** The `invalid_request` answer to a second step
  that mixes its fields now names `enrollment_token` too. The code is unchanged.
- **A password reset checks its token before the new password.** The minimum length now
  depends on the token's tenant, so a reset with an unknown or used token answers
  `invalid_verification_token` even when the password is also too short. A password that is
  too short still does not use the token up.
- **Building Chabi now needs Go 1.27 or newer.** Before, the core module needed Go 1.24 and
  the other modules Go 1.26.

- **Writes without a precondition can now answer `409 conflict`.** Every write that reads
  a tenant, application, user, role or identity provider and then changes it is applied
  only to the version it read: the updates of tenants, applications, users, roles and the
  signed-in user's profile, setting a role's permissions (also when a role is created with
  permissions), setting an identity provider, rotating an application's secret, changing
  and resetting a password (OPAQUE sign-up, switch and reset included), and confirming an
  email address. If other writes keep landing in between, it is tried up to 3 times in
  total and then answers `409 conflict` (GraphQL `extensions.code`, gRPC reason
  `conflict`). A password write also answers `409 conflict` if another request changed the
  password in between, rather than overwrite it. Clients should retry a `409 conflict`.
- **Identity provider list items carry their tag.** Each item of
  `GET /api/v1/tenants/{tenant_id}/identity-providers` has an `etag` field, the tag its
  `PUT` answers, so an administrator can list the providers and then `PUT` one with
  `If-Match` (additive; GraphQL and gRPC list items already had it).
- **`PATCH /api/v1/users/me` also returns `roles` and `permissions`**, like `GET` (additive).
- **Setting a role's permissions changes the role's `updated_at`** (and so its tag).
- **An application with no WebAuthn origins shows `"webauthn_origins": []`** on SQLite,
  PostgreSQL, MySQL and MongoDB, where it could show `null` before. Its tag changes once
  after the upgrade, so an `If-Match` with a tag read before the upgrade answers `412`;
  read the application again for the new tag.
- **Breaking: access tokens are signed with RS512 by default.** They were always RS256.
  `CHABI_ACCESS_TOKEN_ALG` chooses RS256, RS384 or RS512. Services that accept only
  RS256, including Go services on the 0.2.0 `guard` or `jwt` package, refuse the new
  tokens. Set it to `RS256` before upgrading, then follow "Changing the signing
  algorithm" in `docs/deployment.md`. ID tokens stay on RS256, which OpenID Connect
  requires; `CHABI_ID_TOKEN_ALG` changes them, and the discovery document lists the
  algorithm in use. The JWKS now lists each key once per algorithm: RS256 keeps the
  key's plain ID, so existing tokens keep working, and the others add `-rs384` or
  `-rs512`. A key ID is refused with any algorithm but its own. The example
  applications accept only `CHABI_ACCESS_TOKEN_ALG` (RS512 by default).
- **Breaking (Go API):** `jwt.KeyFunc` also receives the token's algorithm. A
  `jwt.Signer` with no `Algorithm`, and `jwt.PublicJWK`, use RS512. New:
  `jwt.Algorithm`, `jwt.Signer.Algorithm`, `jwt.Validation.Algorithms` and
  `guard.Config.Algorithms`. By default `guard` accepts all three algorithms, each only
  with a key published for it.
- **Breaking: Keyora is now CHABI (চাবি)**, Bangla for "key". Everything that carried
  the name was renamed: the binary and CLI (`chabi`), the container image
  (`ghcr.io/rabbicse/chabi`), the repository and Go module
  (`github.com/rabbicse/chabi/src`), the gRPC package (`chabi.v1`, Go package
  `chabipb`) and error domain, the Gin adapter package (`chabigin`), Prometheus
  metrics (`chabi_*`), the `WWW-Authenticate` realm, Compose services and volumes,
  and the prefixes of new opaque tokens (`chr_`, `chs_`, `chc_`, `chv_`, `chp_`;
  existing tokens and client secrets keep working). Upgrades are designed to need
  no immediate action:
  - **Settings are `CHABI_*`.** `KEYORA_*` names are still read when the `CHABI_`
    name is not set, and logged as a warning at startup.
  - **Migration `0004_rename_admin_to_chabi`** renames the built-in `keyora:admin`
    permission and `keyora-admin` role to `chabi:admin` and `chabi-admin`. Tenant-made
    permissions starting with `chabi:` and roles named `chabi-admin` are renamed to
    `custom-…` first, so none of them can turn into the administrator permission.
    `keyora:` stays reserved alongside `chabi:`.
  - **SQLite:** when the DSN names `chabi.db` (the new default) and only a
    `keyora.db` exists next to it, that file is used, with a warning.

  A new brand identity (logo, colours, typography, voice; `docs/brand.md`) and a
  step-by-step upgrade guide (`docs/migrating-from-keyora.md`) come with it.
- **Breaking: the Go code moved to `src/`.** The core module path is now
  `github.com/rabbicse/chabi/src`, so imports become
  `github.com/rabbicse/chabi/src/guard`, `…/src/jwt`, `…/src/adapters/gin`,
  `…/src/transport/graphql` and `…/src/transport/grpc`. Module tags gain
  the directory prefix (`src/v0.3.0`, `src/cmd/chabi/v0.3.0`, …); the plain `v0.3.0`
  tag still names the release. Build from the repository root with
  `make -C src build` (the binary is `src/bin/chabi`); `docker build src` builds the
  image. The gRPC `go_package` changed accordingly and the generated code was
  regenerated. The repository root keeps the docs, examples, Compose files and
  `.env.example`.

- The full-stack example's web app is redesigned, and its README shows screenshots.

### Fixed

- Chabi no longer issues a token over 16 KiB, which its own verification refused (a user or
  machine client with very many roles or permissions). The request now fails with
  `token_too_large` (REST `422`, gRPC `INVALID_ARGUMENT`); reduce the roles or permissions.
  The OAuth token endpoint answers `400`. A refused sign-in opens no session and a refused
  refresh does not spend the refresh token. Each refusal is a `token.refused` audit event.
  `jwt.Signer.Sign` returns the new `jwt.ErrTooLarge` for such claims.
  **Before upgrading:** users and machine clients that already hold this much got tokens
  that offline verifiers could read only if they set no size limit; now they get none. One
  large shared role, the built-in admin role included, can stop all its holders signing in;
  `CHABI_ADMIN_KEY` is the way back. See [token size](docs/authorization.md#token-size).
- **A `User-Agent` that is not valid UTF-8 no longer fails a sign-in on PostgreSQL**, over
  REST, GraphQL or gRPC. The database refused it, so the request answered `invalid_input`,
  and the audit event, of a failed attempt too, was not recorded. The same happened when
  cutting a long one to 256 bytes split a character. Invalid bytes are now stored as
  U+FFFD, and a long one is cut between characters.
- **`jwt.Verify` refuses a token that holds a CR or LF**, also after the signature. Go's
  base64 decoder skips them, so one token was accepted under many texts. A caller that
  reads a token from a file or a line must trim the newline first.
- **TypeScript SDK** (new, not independently reviewed, not published yet). A `200` answer of
  Chabi to a refresh without usable tokens ends the session in `Session` and `RefreshGate`, so
  the used token is not sent again. `RefreshGate` counts `rememberSeconds` from the arrival of
  the answer, on a monotonic clock (`now` now defaults to `performance.now`). The verifier names
  an ID token as one also when it is not yet valid, in the Go SDK's claim order.
  `session.fetch` refuses a `Host` header that is not that of the URL.
- **`ListAuditEvents` over gRPC no longer fails on text that is not valid UTF-8.** One stored
  event with such a user agent made every page that held it an `INTERNAL` error. The
  invalid bytes are now answered as U+FFFD.

- **`guard` no longer checks tokens one at a time when Chabi hangs.** It used to fetch
  public keys while holding a lock, so if the keys endpoint accepted connections but never
  answered, each request waited its turn for the full timeout. Requests now share one
  fetch, which runs without the lock. Tokens whose keys are cached and fresh never wait.
  If the cached keys are old, checks wait up to 1 second from the start of the fetch, then
  use the old key. After a failed fetch, `guard` waits 30 seconds before trying again
  (unless it has no keys yet). One cancelled request no longer stops the fetch for the
  others, and every fetch has a time limit.

### Removed

- The Rust (axum) and plain PHP examples. Laravel remains the PHP example.

### Security

- **An `mfa_token` now works once.** The first second step that succeeds with it, with a
  code, a recovery code or a security key, over REST, GraphQL or gRPC, spends it. A second
  exchange answers `401 invalid_mfa_token` (GraphQL `extensions.code`, gRPC reason
  `invalid_mfa_token`), even with a code that was never used. Before, a captured token and
  one later code could open another session within the token's 5 minutes. A wrong code or
  key still spends nothing, so the user can type again. Finishing a sign-in also spends the
  user's other pending `mfa_token`s issued up to then (with clocks that differ between
  instances, also some issued a moment later), so a second device that is waiting at the
  code step must enter the password again. Two exchanges at once with different right codes give
  exactly one success, on every instance and database. The token format, its lifetime and
  the error codes do not change. New migrations add one column to `user_mfa`
  (`0013_mfa_tokens`, MySQL `0010_mfa_tokens`). An `mfa_token` issued by an earlier version
  is refused once, so a sign-in that is at the code step during the upgrade starts again
  with the password. **During a rolling upgrade, instances on the previous version ignore
  the new field and still accept a token more than once; single use holds once every
  instance runs this version.**
- **Dependency updates for published advisories.** `golang.org/x/net` is now v0.64.0
  (GO-2026-7051, GO-2026-7052) in the server, the gRPC transport, the Gin adapter and the
  test module, and the ASP.NET Core example takes `Microsoft.Bcl.Cryptography` 10.0.16
  (CVE-2026-128145). Build Chabi with Go 1.27.5 or later: earlier 1.27 releases have
  standard library advisories in `net/http` and `encoding/json`.
- **Changing a password is now rate limited and uses the account lock,** in REST, GraphQL
  and gRPC. Before, someone with a stolen access token could keep guessing the user's
  current password. Wrong guesses now count towards the same lock as at sign-in, and are
  audited. Apps can now get `423 account_locked` and `429 rate_limited` when a user
  changes their password, or the same errors in GraphQL and gRPC.
- **Common and breached passwords are refused.** About 46,000 passwords of 8 or more
  characters from the NCSC list of the 100,000 most seen in breaches are compiled in
  and checked locally (NIST SP 800-63B); so are the part of the email address before
  the `@` and a single repeated character. Applies to registration, password change,
  password reset and users created by administrators.
- **Registration no longer reveals who has an account** when
  `CHABI_REQUIRE_EMAIL_VERIFICATION=true`: a taken address gets the same `201`
  response as a new one (with a placeholder user that is not stored), and its owner
  receives an email, or a fresh verification email if the account is unverified. The
  attempt is audited as `user.register.duplicate`. Without required verification the
  behaviour is unchanged (`409 email_taken`).
- **Signing keys can be encrypted at rest** with `CHABI_KEYS_ENCRYPTION_KEY`
  (AES-256-GCM, PBKDF2-HMAC-SHA256 key derivation, per-file salt, `kid` bound as
  additional data). Existing plaintext keys are encrypted in place at the next start,
  `chabi keygen` writes encrypted keys, and Chabi refuses to start if encrypted keys
  are found without the secret. Without it, Chabi now warns at startup.

## [0.2.0] - 2026-11-28

### Changed

- **Breaking: Keyora is API only.** The hosted sign-in page is gone: Keyora serves no
  HTML, sets no cookies and never redirects a browser. `GET /api/v1/oauth/authorize`
  is removed (it answers `405`). `POST /api/v1/oauth/authorize` now takes a JSON body —
  the authorization request with its PKCE challenge plus the user's email and
  password — and returns the authorization code as JSON (`code`, `state`,
  `redirect_uri`, `redirect_to`, `expires_in`, `iss`). Codes are redeemed at the token
  endpoint exactly as before. Applications collect credentials in their own interface.
  OAuth client libraries that start the flow with a browser redirect no longer work
  against Keyora; the token, discovery and JWKS endpoints are unchanged.
- The `golang/pkce` example is now a command-line public client that runs the flow
  through the API, instead of a web app with a sign-in page.

### Added

- **GraphQL API** at `POST /graphql` (module `transport/graphql`): the same accounts,
  tenants, applications, users, roles, sessions, audit and OAuth token operations as
  REST, with the same credentials and the same error codes in `extensions.code`.
  `KEYORA_GRAPHQL_ENABLED` (default `true`) and `KEYORA_GRAPHQL_INTROSPECTION`
  (default `true`). See [docs/graphql.md](docs/graphql.md).
- **gRPC API** (module `transport/grpc`): 48 RPCs in nine services generated from
  `keyora.proto`, plus the standard health service and optional reflection. Errors
  carry the REST error code as `ErrorInfo.reason`. Off unless `KEYORA_GRPC_ADDR` is set
  (`:9090` in the container image); `KEYORA_GRPC_REFLECTION` (default `true`). See
  [docs/grpc.md](docs/grpc.md).
- The container image, Compose files, nginx and Caddy examples expose and proxy gRPC on
  port 9090. CI tests both transport modules.
- `internal/access`: one place that decides who is calling (bearer token or admin key,
  application credentials, tenant boundary, credential rate limit), used by every
  transport.
- An end-to-end test that boots the server with all three transports and uses one
  token across REST, GraphQL and gRPC.

### Fixed

- With `KEYORA_TRUSTED_PROXIES`, a request carrying several `X-Forwarded-For` header
  lines had its client address taken from the first line; it is now taken from the
  last line, the one the trusted proxy appended.
- A change to an application's allowed origins took up to 30 seconds to reach CORS
  checks; it now applies to the next request on the instance that made the change
  (other instances still pick it up within 30 seconds).
- The token endpoint reports every unusable code or refresh token as `invalid_grant`,
  in REST, GraphQL and gRPC alike.

- The Spring Boot example said Keyora serves no OpenID Connect discovery document; it
  does. The example still configures the JWKS URL directly, now with the actual reason.

## [0.1.0] - 2026-11-24

First version of Keyora, developed from the
[auth-tutorial](https://github.com/rabbicse/go-projects/tree/main/projects/auth-tutorial)
code. See [docs/assessment.md](docs/assessment.md) for what was kept and replaced.

### Added

- **Identity:** registration, login, profile, password change, email verification,
  password reset, account disable, brute-force lockout and unlock.
- **Tokens and sessions:** RS256 access tokens, JWKS endpoint, rotating opaque refresh
  tokens stored as hashes, refresh-token reuse detection, per-device sessions with
  listing and revocation, logout, signing-key rotation, live token introspection.
- **OAuth 2.0:** authorization code flow with mandatory PKCE (S256 only) and a hosted
  sign-in page; refresh-token and client-credentials grants; authorization server
  metadata (RFC 8414); `iss` in authorization responses (RFC 9207).
- **OpenID Connect** on the authorization code flow: ID tokens with `nonce`, the
  `openid`, `email` and `profile` scopes, a userinfo endpoint and a discovery document.
  ID tokens are marked `token_use: id` and refused as access tokens.
- **Tutorial compatibility mode** (`KEYORA_LEGACY_TUTORIAL_API`, off by default): the
  original auth-tutorial endpoints and challenge-response login, for migration, with a
  step-by-step migration guide.
- **Authorization:** roles and permissions per tenant, carried in access tokens;
  tenant administrators via the `keyora:admin` permission.
- **Multi-tenancy:** tenants, multiple confidential and public applications per tenant
  with their own credentials, allowed origins, redirect URIs and token lifetimes.
- **REST API** under `/api/v1` with a consistent envelope, structured error codes,
  pagination, filtering and request IDs; an OpenAPI 3 description served by the server.
- **Storage adapters:** in-memory, SQLite, and PostgreSQL — directly or through
  PgBouncer in transaction-pooling mode (`KEYORA_DB_PGBOUNCER`) — sharing one
  conformance suite, with embedded forward-only migrations.
- **Security:** PBKDF2-HMAC-SHA256 password hashing with transparent work-factor
  upgrade, per-IP rate limiting, CORS, security headers, strict request validation,
  audit trail.
- **Operations:** structured logging, liveness and readiness probes, Prometheus
  metrics, graceful shutdown, `serve` / `migrate` / `keygen` / `healthcheck` commands,
  a distroless non-root container image, Compose files, nginx and Caddy examples.
- **Go SDK:** the dependency-free `jwt` and `guard` packages, and a Gin adapter in its
  own module.
- **Examples** for Go (net/http, Gin, PKCE browser sign-in), TypeScript (Express, plain
  script), Python (FastAPI, Flask), Java (Spring Boot, plain Java), .NET (ASP.NET
  Core), PHP (plain PHP, Laravel), Rust (axum) and Ruby (Sinatra), with a shared
  verification script. Every example refuses ID tokens as API credentials.
- **Container image** published to `ghcr.io/rabbicse/keyora` for linux/amd64 and
  linux/arm64 on each release tag (and to Docker Hub when credentials are configured).

### Changed (relative to the tutorial)

- **Breaking:** the default login is password verification over TLS with server-side
  hashing. The tutorial's challenge–response login, whose stored verifier is
  password-equivalent, is available only in the opt-in compatibility mode.
- **Breaking:** Keyora's own endpoint paths and payloads are new, versioned and
  enveloped. The tutorial's paths are served in compatibility mode.
- **Breaking:** the authorization code flow now requires PKCE and a registered,
  exactly matching redirect URI.
- The server no longer depends on Gin or any JWT library; the core module has no
  third-party dependencies.

[Unreleased]: https://github.com/rabbicse/chabi/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/rabbicse/chabi/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rabbicse/chabi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rabbicse/chabi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/rabbicse/chabi/releases/tag/v0.1.0
