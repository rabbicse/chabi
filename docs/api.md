# API conventions

The complete reference is the OpenAPI description: [`api/openapi.yaml`](../src/api/openapi.yaml),
also served by a running Chabi at `/api/v1/openapi.yaml`. Load it into Swagger UI,
Redoc, Postman or a client generator. A test keeps it in step with the server's
routes, in both directions.

This page covers what is common to all endpoints.

## Versioning

Everything under `/api/v1` is versioned. Within `v1`, changes are additive: new
endpoints, new optional request fields, new response fields, new error codes. Clients
should ignore response fields they do not know. Anything that would break a client
goes to `/api/v2`.

Until Chabi reaches 1.0 this is a goal, not yet a guarantee; breaking changes are
called out in the [changelog](../CHANGELOG.md).

Operational and discovery endpoints (`/livez`, `/readyz`, `/healthz`, `/metrics`,
`/.well-known/jwks.json`, `/.well-known/oauth-authorization-server`) are unversioned
and do not use the envelope.

## Endpoint map

| Area | Base path | Caller |
|---|---|---|
| Sign-up, sign-in, tokens | `/api/v1/auth/*` | Application credentials |
| OAuth 2.0: authorization code with PKCE, token endpoint, token revocation, introspection without the envelope | `/api/v1/oauth/authorize`, `/api/v1/oauth/token`, `/api/v1/oauth/revoke`, `/api/v1/oauth/introspect` | Application (a confidential one for introspection) |
| [Single sign-on](authentication.md#single-sign-on-not-ready) (**not ready to use**, not independently reviewed) | `/api/v1/sso/authorize`, `/api/v1/sso/logout` | The server of the tenant's sign-in app, with its client secret |
| A user's own account, sessions and [devices](authentication.md#known-devices) | `/api/v1/users/me*` | User access token |
| Security keys (WebAuthn, new, not independently reviewed) | `/api/v1/users/me/mfa/webauthn*` and `/api/v1/auth/login/mfa/webauthn` | User access token, and application credentials for the sign-in start. `404` while the server has no verifier. |
| Passkey sign-in (new, not independently reviewed) | `/api/v1/auth/passkey/*`, `/api/v1/users/me/passkeys*`, `/api/v1/tenants/{tenant_id}/users/{id}/passkeys*` | Application credentials for sign-in, user access token, and tenant administrator. `404` while `CHABI_PASSKEYS` is unset. |
| Sign in with [Google, GitHub](authentication.md#sign-in-with-google-or-github) or an [OpenID Connect provider the tenant names](authentication.md#a-generic-openid-connect-provider) (new, not independently reviewed) | `/api/v1/auth/external/{provider}/*`, `/api/v1/users/me/external-identities*`, `/api/v1/tenants/{tenant_id}/identity-providers*` | Application credentials, user access token and tenant administrator. `404` while `CHABI_SOCIAL_KEY` is unset (administration answers `403 social_login_unavailable`). |
| Tenants | `/api/v1/tenants` | Root admin key |
| A tenant's [policy](authentication.md#tenant-policy) | `/api/v1/tenants/{tenant_id}/policy` | Root admin key or tenant administrator |
| Applications, users and their devices, roles, permissions, sessions, audit | `/api/v1/tenants/{tenant_id}/*` | Root admin key or tenant administrator |
| [Groups](#groups) (new, not independently reviewed) | `/api/v1/tenants/{tenant_id}/groups*`, `/api/v1/tenants/{tenant_id}/users/{id}/groups` | Root admin key or tenant administrator |
| [User fields](#user-fields) (new, not independently reviewed) | `/api/v1/tenants/{tenant_id}/user-fields*`, and `/api/v1/auth/sign-up-fields` for a sign-up form | Root admin key or tenant administrator; application credentials for the form |
| [Invitations](#invitations) (new, not independently reviewed) | `/api/v1/tenants/{tenant_id}/invitations*`; for the invited person `/api/v1/auth/invitations/*` and `/api/v1/auth/opaque/invitation/*` | Root admin key or tenant administrator; application credentials for the person. The OPAQUE pair (experimental) is `404` while `CHABI_OPAQUE_KEY` is unset. |
| [Audit export](#audit-export) as JSON Lines (new, not independently reviewed) | `/api/v1/tenants/{tenant_id}/audit-events/export` | Root admin key or tenant administrator |
| [Webhooks](#webhooks) (new, not independently reviewed) | `/api/v1/tenants/{tenant_id}/webhooks*`, and `/api/v1/webhooks*` for the whole server | Root admin key or tenant administrator; the root admin key for the whole server. `403 webhooks_unavailable` while `CHABI_WEBHOOK_KEY` is unset. |

### Groups

New, not independently reviewed. A group gives its roles to all of its members; what that means
is in [authorization.md](authorization.md#groups). These need the root admin key or an
administrator of the tenant:

| Route (under `/api/v1/tenants/{tenant_id}`) | Answer |
|---|---|
| `POST /groups` | `201` with the group. Takes `name` and an optional `description`. |
| `GET /groups` | The groups, newest first, in [pages](#pagination-and-filtering) |
| `GET /groups/{id}` | One group, without its roles and members |
| `PATCH /groups/{id}` | The changed group. Takes `name`, `description` and [`If-Match`](#conditional-requests). |
| `DELETE /groups/{id}` | `204` |
| `GET /groups/{id}/roles` | The group's roles, sorted by name. At most 50, so no pages |
| `PUT /groups/{id}/roles/{role_id}` | `204`, also if the group has the role |
| `DELETE /groups/{id}/roles/{role_id}` | `204`, or `404 not_found` if the group does not have it |
| `GET /groups/{id}/members` | The users in the group, newest user first, in pages |
| `PUT /groups/{id}/members/{user_id}` | `204`, also if the user is a member |
| `DELETE /groups/{id}/members/{user_id}` | `204`, or `404 not_found` if the user is not a member |
| `GET /users/{id}/groups` | The groups the user is in, sorted by name. At most 50, so no pages |

A group is `id`, `tenant_id`, `name`, `description`, `created_at` and `updated_at`. The errors
include `name_taken`, `group_limit_reached`, `group_role_limit_reached` and
`user_group_limit_reached`. In `GET /users/{id}/effective-permissions`, each role has `direct` and
`groups`, which say [where it comes from](authorization.md#where-a-permission-comes-from).

### User fields

New, not independently reviewed. A tenant declares fields that its users can have a value for;
what that means is in [user-fields.md](user-fields.md). These need the root admin key or an
administrator of the tenant:

| Route (under `/api/v1/tenants/{tenant_id}`) | Answer |
|---|---|
| `POST /user-fields` | `201` with the field. Takes `name`, `label` and `type`, and optionally `options`, `max_length`, `edit`, `visible_to_user` and `required_at_sign_up`. Takes an [`Idempotency-Key`](#idempotency-keys). |
| `GET /user-fields` | All fields, oldest first. A tenant has about 30 at most, so no pages |
| `GET /user-fields/{id}` | One field |
| `PATCH /user-fields/{id}` | The changed field. Takes the same properties except `name` and `type`, which cannot be changed, and [`If-Match`](#conditional-requests). A property that is `null` keeps its value; `"options": []` allows any text again. |
| `DELETE /user-fields/{id}` | `204` |

`GET /api/v1/auth/sign-up-fields?client_id=…` answers the fields that a user fills in, for a sign-up
form: `name`, `label`, `type`, `options`, `max_length` and `required_at_sign_up`. A confidential
application sends its ID and secret as HTTP Basic instead; a secret in the URL is not read. It is
rate limited.

The values are an object, `fields`, with the names as keys:

- **Every answer that shows a user has it**, `{}` when there are no values. The administration operations show every
  value; users see only those of fields with `visible_to_user`.
- **Requests that take it:** `POST /api/v1/auth/register`, `POST /api/v1/auth/opaque/register/start`,
  those that create or accept an [invitation](#invitations),
  `PATCH /api/v1/users/me`, and `POST` and `PATCH` on a tenant's users. A name that is left out keeps
  its value, and `null` clears it. Users can set only fields with `edit: user`.
- **`PATCH /api/v1/users/me`** needs a `name` or a value in `fields`, no longer always a `name`.
- **An error about a value** is `validation_failed` on `fields.<name>`, or on `fields` when a name is
  not valid or the values are too long in all.

An application's `token_fields` lists the names whose values its users' access tokens and userinfo
[carry](user-fields.md#values-in-tokens-and-userinfo), in a claim `fields`. In a `PATCH`, `[]` empties
the list.

### Invitations

New, not independently reviewed. An administrator invites a person by email address, and the person
creates the account; how to use it is in [authentication.md](authentication.md#invitations). These need
the root admin key or an administrator of the tenant:

| Route (under `/api/v1/tenants/{tenant_id}`) | Answer |
|---|---|
| `POST /invitations` | `201` with `invitation`, and `token` only with `send_email: false`. Takes `email`, and optionally `name`, `role_ids`, `group_ids`, `fields`, `expires_in_seconds` and `send_email`. Replaces an open invitation for the same address. |
| `GET /invitations` | The invitations, newest first, in [pages](#pagination-and-filtering). `status` is `pending`, `accepted`, `revoked` or `expired`. |
| `GET /invitations/{id}` | One invitation |
| `POST /invitations/{id}/resend` | `200` with `invitation` and `token` as above. Takes `expires_in_seconds` and `send_email`; the body can be left out. |
| `DELETE /invitations/{id}` | `204`. The invitation is revoked and stays in the list. |

The invited person's application calls these, with its credentials as for registration. They are rate limited:

| Route | Answer |
|---|---|
| `POST /api/v1/auth/invitations/inspect` | `tenant_name`, `email`, `name` and `expires_at`. Takes `token`, and does not use it up. |
| `POST /api/v1/auth/invitations/accept` | `201` with the user, as `POST /api/v1/auth/register`. Takes `token` and `password`, and optionally `name` and `fields`. |
| `POST /api/v1/auth/opaque/invitation/start`, `/finish` | [Accepting with OPAQUE](authentication.md#accepting-with-opaque-experimental) (experimental): the start as `/register/start`, the finish `201` with the user. Both take `token`. |

An invitation is `id`, `tenant_id`, `email`, `name`, `status`, `role_ids`, `group_ids`, `fields`,
`invited_by_type` (`root` or `user`), `invited_by`, `mailed`, `expires_at`, `created_at` and
`updated_at`. `user_id` is there once it is accepted, and `closed_at` once it is accepted or revoked.
`fields` is `{}` unless the status is `pending`.

- **The token is a secret.** It is in the answer of a create or a resend with `send_email: false`, once,
  and in no other answer. Send it in the request body only: Chabi does not read it from the URL.
- **There is no `Idempotency-Key`** (`400 validation_failed`) and no `ETag`. If an answer is lost, create
  again: that replaces the invitation and makes a new token.
- **Roles and groups are given by ID, values by the name of the field.** An ID that is not in the tenant is
  `validation_failed` on `role_ids` or `group_ids`.
- **The errors** include `email_taken`, `invitation_closed`, `invitation_in_progress` and `conflict`, all
  `409`, and `400 invalid_verification_token` for every token that does not work.
  After `email_taken`, [read this](authentication.md#the-page-that-the-link-opens) before you give the
  account any roles: somebody else can have registered the address.

### Machine clients

A confidential application can hold roles of its tenant. These need the root admin key or an
administrator of the tenant:

| Route (under `/api/v1/tenants/{tenant_id}`) | Answer |
|---|---|
| `GET /applications/{id}/roles` | The application's roles |
| `GET /applications/{id}/effective-permissions` | Each permission its tokens can carry, with the roles that grant it |
| `PUT /applications/{id}/roles/{role_id}` | `204` |
| `DELETE /applications/{id}/roles/{role_id}` | `204` |

Their errors include `not_found`, `not_confidential` and `reserved`. At `/api/v1/oauth/token`, the
`client_credentials` grant takes an optional `scope` in the body, permission names that
narrow the token, and answers `400 invalid_scope` for a name the application does not hold.
The rules are in [authorization.md](authorization.md#machine-clients).

## Requests

- Bodies are JSON with `Content-Type: application/json`, at most 1 MiB.
- **Unknown fields are rejected** (`400 invalid_json`), so a misspelt field fails
  loudly instead of being ignored.
- `PATCH` changes only the fields present.
- IDs are UUIDs, except `client_id` (`app_…`).
- Timestamps are RFC 3339 in UTC.

### DPoP proofs

New, not independently reviewed. A request that returns tokens, or that carries an access token
bound to a key, takes a proof in the `DPoP` header. Send a bound token as
`Authorization: DPoP <token>`. How to make a proof, when one is needed and what each `reason`
means is in [sender-constrained tokens](authentication.md#sender-constrained-tokens-dpop).

A refused proof is `401 invalid_dpop_proof` in the usual envelope, with the reason:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: DPoP realm="chabi", error="invalid_dpop_proof", algs="ES256"

{"error":{"code":"invalid_dpop_proof",
          "message":"the DPoP proof is missing, invalid or was already used",
          "details":{"reason":"time"}},
 "meta":{"request_id":"…"}}
```

`POST /api/v1/oauth/token` uses the OAuth 2.0 form instead, with status `400` and no
`WWW-Authenticate`:

```json
{"error":"invalid_dpop_proof",
 "error_description":"the DPoP proof is missing, invalid or was already used (reason: time)"}
```

`/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` list the
accepted algorithm: `"dpop_signing_alg_values_supported": ["ES256"]`.

## Responses

Success:

```json
{ "data": { "id": "…", "email": "ada@example.com" }, "meta": { "request_id": "…" } }
```

A list:

```json
{ "data": [ … ],
  "meta": { "request_id": "…", "pagination": { "limit": 20, "offset": 0, "total": 57 } } }
```

Failure:

```json
{ "error": { "code": "validation_failed", "message": "request validation failed",
             "details": { "password": "must be at least 8 characters" } },
  "meta": { "request_id": "…" } }
```

Operations with nothing to return answer `204 No Content` (or `202 Accepted` for the
email-sending endpoints) with an empty body.

Two groups of endpoints do not use the envelope. A successful
[audit export](#audit-export) is JSON Lines; its errors are the envelope. The endpoints
under `/api/v1/oauth/` use the OAuth 2.0 wire formats (RFC 6749) so that standard OAuth
clients work with them. The token endpoint answers `{"error": "invalid_grant", "error_description": "…"}`, and the
authorization endpoint serves HTML or redirects.

Two more routes there take a form-encoded body and answer without the envelope:

- `POST /api/v1/oauth/revoke` uses the request and answer formats of RFC 7009. Success
  is `200` with an empty body.
- `POST /api/v1/oauth/introspect` uses the request and answer formats of RFC 7662. The
  answer is the same object that `POST /api/v1/auth/introspect` returns in `data`.

Their errors are `{"error", "error_description"}` with `invalid_request` (`400`, no
`token`), `invalid_client` (`401`, with `WWW-Authenticate: Basic realm="chabi"`) or, for
revocation only, `unsupported_token_type` (`400`). Errors other than these three codes
arrive in Chabi's usual envelope, as on the token endpoint: `429 rate_limited` for a
request over the rate limit, `500 internal_error`, and the refusal of a header the route
does not take. Both read the form from the body only, never from the query string. What
they do, and how they differ from the RFCs, is in
[authentication.md](authentication.md#revoking-a-token) and
[security.md](security.md#token-revocation-and-introspection).

## Status codes

| Status | Meaning |
|---|---|
| `200` | Success with a body |
| `201` | Created |
| `202` | Accepted; an email may be sent |
| `204` | Success, no body |
| `304` | Not modified: the `If-None-Match` tag still matches (no body) |
| `400` | Malformed or invalid request |
| `401` | Missing or invalid credentials |
| `403` | Authenticated but not allowed |
| `404` | No such resource in this tenant, or no such route |
| `405` | Method not allowed (`Allow` header lists the valid ones) |
| `409` | Uniqueness conflict, the request does not fit the user's MFA state, an update that kept colliding with other writes, or an idempotency key still in use |
| `412` | The `If-Match` tag no longer matches |
| `422` | An idempotency key was reused with a different request |
| `413` | Body larger than 1 MiB |
| `423` | Account locked (`Retry-After`) |
| `429` | Rate limited (`Retry-After`) |
| `500` | Internal error. The body never contains internals; use the request ID. |
| `503` | From `/readyz` only: the database is unreachable |

## Error codes

`error.code` is the stable contract. Messages are for humans and may change.

| Code | Status | When |
|---|---|---|
| `invalid_json` | 400 | Not JSON, wrong types, unknown field, or more than one JSON value |
| `unsupported_media_type` | 400 | `Content-Type` is not `application/json` |
| `validation_failed` | 400 | A field is invalid; `details` maps field → reason |
| `invalid_input` | 400 | The input contains characters the database cannot store, or an OPAQUE field is malformed or was sent with other credentials, such as an `enrollment_token`, or an OPAQUE `registration_id` is invalid, expired or already used |
| `invalid_verification_token` | 400 | Email-verification or reset token unknown, used or expired. Also every [invitation](#invitations) token that does not work, whatever the reason |
| `not_confidential` | 400 | Secret rotation or role assignment on a public application |
| `invalid_scope` | 400 | The client-credentials `scope` names a permission the application does not hold, or is malformed or over 4096 bytes. The token endpoint reports it as `error`, not `error.code`. |
| `unsupported_token_type` | 400 | A client-credentials token was sent for revocation. It has no session and expires on its own. `POST /api/v1/oauth/revoke` reports it as `error`, not `error.code`. See [revoking a token](authentication.md#revoking-a-token). |
| `invalid_webauthn_registration` | 400 | The security key's registration did not verify, or was used, expired or unknown. Start again. |
| `invalid_passkey_registration` | 400 | The passkey's registration did not verify (or the authenticator did not verify the user), or was used, expired or unknown. Start again. See [passkey sign-in](authentication.md#passkey-sign-in). |
| `passkey_not_discoverable` | 400 | The authenticator did not store a passkey it can offer at sign-in. Use another authenticator. |
| `invalid_external_state` | 400 | The social sign-in or link state is unknown, expired, used, or was started for another application, provider, user or authorization request. Start again. |
| `invalid_redirect_uri` | 400 | The `redirect_uri` is not one of the application's registered ones. At a social sign-in or link it is checked again at the finish, so one taken off the application in between is refused too. |
| `precondition_not_supported` | 400 | `If-Match` or `If-None-Match` sent on a route under `/api/v1/` that does not take it. See [Conditional requests](#conditional-requests). |
| `login_required` | 400 | The user must sign in, because of `prompt` or `max_age`, or because an `sso_token` is missing or cannot be used. At `/api/v1/oauth/authorize`, `prompt=none` always gets this. See [`redirect_to`](#redirect_to-in-single-sign-on-errors-not-ready). |
| `account_selection_required` | 400 | [Single sign-on](authentication.md#single-sign-on-not-ready) (not ready to use): `prompt=select_account` with only an `sso_token`. Has `redirect_to` too. |
| `consent_required` | 400 | `prompt=consent`: Chabi cannot ask for consent. Has `redirect_to` in single sign-on only. |
| `payload_too_large` | 413 | Body over 1 MiB |
| `unauthenticated` | 401 | No access token or admin key |
| `invalid_dpop_proof` | 401 | The DPoP proof is missing, invalid or was already used. `details.reason` says which. `POST /api/v1/oauth/token` reports it as `error` with status 400. See [DPoP proofs](#dpop-proofs). |
| `invalid_token` | 401 | Access token invalid, expired, or its session was revoked or no longer meets the tenant's [MFA rule](authentication.md#what-turning-a-rule-on-does) |
| `invalid_client` | 401 | Application credentials missing or wrong, or application/tenant disabled |
| `invalid_credentials` | 401 | Wrong email or password |
| `mfa_required` | 401 | The password is right, but the user has MFA. `details` has an `mfa_token` and its lifetime in seconds (`expires_in`). See [signing in with MFA](authentication.md#signing-in). |
| `invalid_mfa_token` | 401 | The `mfa_token` expired or cannot be used. Start again with the password. |
| `invalid_mfa_code` | 401 | The MFA code is wrong or already used |
| `mfa_enrollment_required` | 401 | The first step is right, but the tenant requires MFA of this user and the user has none. `details` has an `enrollment_token` and its lifetime in seconds (`expires_in`). See [enrolment at sign-in](authentication.md#enrolment-at-sign-in). |
| `invalid_enrollment_token` | 401 | The `enrollment_token` is unknown, expired, another application's, for a user whose password changed or who is no longer active, or the user's MFA is on already. Sign in again. |
| `invalid_webauthn_credential` | 401 | The security key's answer did not verify: wrong key or origin, an unknown key, a used or expired challenge, or a sign count that did not go up. It counts as a wrong code. See [security keys](authentication.md#security-keys-webauthn). |
| `invalid_passkey` | 401 | The passkey's answer did not verify: wrong origin or relying party ID, an unknown passkey, a used, expired or unknown challenge, no user verification, or a sign count that did not go up. Every cause gives this one error and counts against no user. See [passkey sign-in](authentication.md#passkey-sign-in). |
| `external_sign_in_failed` | 401 | Anything that went wrong at the provider: the code was refused, the ID token did not verify, the email is not verified, the domain is not allowed, the provider was unreachable. At a generic provider, a start can answer it too. The reason is in the audit trail only. See [Sign in with Google or GitHub](authentication.md#sign-in-with-google-or-github). |
| `invalid_refresh_token` | 401 | Refresh token unknown, expired, or from another application |
| `refresh_token_reused` | 401 | Refresh token used twice; the session is now revoked |
| `forbidden` | 403 | Caller lacks the right to do this |
| `origin_not_allowed` | 403 | Public application called from an unregistered origin, or a single sign-on call (not ready to use) with any `Origin` header |
| `sso_not_allowed` | 403 | Single sign-on (not ready to use): the caller is not the tenant's sign-in app, or the application may not use single sign-on |
| `account_disabled` | 403 | The user is disabled |
| `email_not_verified` | 403 | Verification is required and not done |
| `reserved` | 403 | Attempt to alter the built-in admin role or permission, or to assign that role to an application |
| `mfa_unavailable` | 403 | Chabi has no `CHABI_MFA_KEY`. This also answers a policy change that requires MFA, and the sign-in of a user whom the tenant requires to set it up. |
| `mfa_required_by_policy` | 403 | The tenant requires MFA of this user, so it cannot be turned off |
| `social_login_unavailable` | 403 | Chabi has no `CHABI_SOCIAL_KEY`, and a tenant administrator tried to configure a provider. The user routes answer `404 not_found` instead. |
| `webhooks_unavailable` | 403 | Chabi has no `CHABI_WEBHOOK_KEY`. Only a caller who may manage the webhooks is told. |
| `external_account_not_linked` | 403 | The provider account is not linked to a user, and the tenant does not let it sign up or the email already has an account. After a [password reset](authentication.md#password-reset), every provider account answers this until it is linked again, or `sign_up_closed` if the tenant has [closed sign-up](authentication.md#closing-sign-up). See [no linking by email](authentication.md#sign-in-with-google-or-github) and, for generic providers, [signing up](authentication.md#signing-up). |
| `sign_up_closed` | 403 | The tenant has [closed sign-up](authentication.md#closing-sign-up): nobody can create an account by themselves. Registration, OPAQUE sign-up and a sign-in with a provider account that is not linked answer it, also after a [password reset](authentication.md#password-reset) removed the link. |
| `not_found` | 404 | Resource does not exist in this tenant |
| `route_not_found` | 404 | No such endpoint |
| `method_not_allowed` | 405 | Endpoint exists, method does not |
| `email_taken` | 409 | A user with this email exists in the tenant. Inviting that address, sending its [invitation](#invitations) again and accepting it answer this too. Self-registration does not return it when `CHABI_REQUIRE_EMAIL_VERIFICATION=true` (see [security.md](security.md#request-handling)). |
| `slug_taken` | 409 | A tenant with this slug exists |
| `name_taken` | 409 | An application, role, permission, group or user field with this name exists in the tenant |
| `mfa_already_enabled` | 409 | The user already has MFA |
| `mfa_not_enabled` | 409 | The user does not have MFA |
| `mfa_not_started` | 409 | No MFA setup is waiting, or it expired. Start again. |
| `mfa_busy` | 409 | Other requests kept changing the user's MFA record. Try again. |
| `webauthn_not_configured` | 409 | The application has no `webauthn_rp_id` and `webauthn_origins` |
| `webauthn_not_available` | 409 | The user has no security key for this application's relying party. Use a code. |
| `too_many_webauthn_credentials` | 409 | The user already has 10 security keys |
| `webauthn_credential_exists` | 409 | This authenticator is already registered for this relying party |
| `too_many_passkeys` | 409 | The user already has 10 passkeys |
| `passkey_exists` | 409 | This authenticator is already registered for this relying party, as a passkey or a security key |
| `provider_not_configured` | 409 | The tenant has not configured or has turned off this provider, or it is a generic provider and `CHABI_SOCIAL_OIDC` is off |
| `external_identity_in_use` | 409 | The provider account is linked to another user |
| `last_sign_in_method` | 409 | The link is the only way the user can sign in, so it cannot be removed |
| `group_limit_reached` | 409 | The tenant already has 500 groups. This comes before `name_taken`. |
| `group_role_limit_reached` | 409 | The group already has 50 roles |
| `user_group_limit_reached` | 409 | The user is already in 50 groups |
| `user_field_limit_reached` | 409 | The tenant already has 30 [user fields](#user-fields). This comes before `name_taken`. |
| `user_field_in_token` | 409 | The user field cannot be hidden while an application lists it in `token_fields` |
| `invitation_closed` | 409 | Sending again or revoking an [invitation](#invitations) that was accepted or revoked |
| `invitation_in_progress` | 409 | With MongoDB only: another request is accepting the [invitation](#invitations), or was stopped while it did. Try again in a minute. |
| `webhook_limit_reached` | 409 | The tenant, or the server, already has 10 webhook endpoints |
| `webhook_disabled` | 409 | A test event, or sending a delivery again, for a disabled webhook endpoint. Enable it first. |
| `conflict` | 409 | The user has already linked this provider (at the start and at the finish of a link), a webhook delivery to send again is still pending, two calls changed an [invitation](#invitations) or invited one address at the same moment, or an update kept colliding with other writes (see below) |
| `idempotency_key_in_use` | 409 | A request with this `Idempotency-Key` is still running. Try again later. |
| `precondition_failed` | 412 | The resource no longer matches the `If-Match` tag, `If-Match` was sent to set an identity provider that is not configured (412, not 404), or `If-None-Match: *` was sent to set an identity provider that exists |
| `provider_discovery_failed` | 422 | The discovery document of a new [generic provider](authentication.md#a-generic-openid-connect-provider) could not be read or was not accepted. `details.reason` says why. Nothing was stored. |
| `idempotency_key_reused` | 422 | This `Idempotency-Key` was used with a different request body |
| `token_too_large` | 422 | The access token would be over 16 KiB, so none is issued. Reduce the user's or application's roles or permissions, the user's values, or the application's `token_fields`. The token endpoint answers 400 (RFC 6749 section 5.2) and reports it as `error`, not `error.code`. See [token size](authorization.md#token-size). |
| `account_locked` | 423 | Too many wrong passwords or MFA codes |
| `rate_limited` | 429 | Too many requests from this IP, or too many [generic providers](authentication.md#a-generic-openid-connect-provider) being created at the same time |
| `internal_error` | 500 | Unexpected failure |

### `redirect_to` in single sign-on errors (not ready)

Single sign-on is not ready to use. When `POST /api/v1/sso/authorize` answers `login_required`,
`account_selection_required` or `consent_required`, `error.details.redirect_to` is the
application's redirect URI with `error`, `iss` and, if the request had one, `state`. Chabi
redirects nobody: the sign-in app decides whether to send the browser there. Chabi adds it only
after it has accepted the application and its redirect URI, and never to another error.
GraphQL has it in `extensions.details.redirect_to`, and gRPC in the `ErrorInfo` metadata as
`redirect_to`.

## Pagination and filtering

List endpoints take `limit` (1–100, default 20) and `offset` (default 0) and return
newest first. `meta.pagination.total` is the count before paging.

New: **cursor paging.** When another page follows, `meta.pagination.next_cursor` is set.
Send it back as `cursor` to get that page:

```sh
curl "$CHABI/api/v1/tenants/$TENANT/users?limit=50" -H "Authorization: Bearer $TOKEN"
# meta.pagination: {"limit":50,"offset":0,"total":120,"next_cursor":"eyJ2Ijox…"}
curl "$CHABI/api/v1/tenants/$TENANT/users?limit=50&cursor=eyJ2Ijox…" -H "Authorization: Bearer $TOKEN"
```

- The page starts right after the last item of the previous one, so deleting items while
  you page never makes you skip or repeat one. Items created while you page are newer
  than your first page and are not included; start again from the first page for them.
  (With several Chabi instances, this assumes their clocks agree: an item is placed by the
  creation time its instance recorded.)
- `next_cursor` is absent on the last page.
- A cursor works only on the list it came from: the same kind of list, the same tenant
  (and user, for sessions and devices, or group, for its members) and the same filters. Send
  `limit` as you like on each page.
- These answer `400 validation_failed` (field `cursor`): a cursor from another list or
  other filters, a malformed or empty `cursor`, and `cursor` together with a nonzero
  `offset`.
- A cursor is not a secret and not signed: it holds the position (creation time and ID of
  the last item you saw), and the list still returns only what you may read. Treat it as
  opaque; its format may change.
- `total` still counts every match, as with `offset`.

Filters are query parameters and are specific to each list:

| List | Filters |
|---|---|
| Users | `email` (case-insensitive substring), `status` |
| Invitations | `status` |
| Sessions | `user_id`, `active=true` |
| Audit events | `type` (exact), `actor_id` |

## Audit export

New, not independently reviewed. `GET /api/v1/tenants/{tenant_id}/audit-events/export` reads
the audit trail oldest first, for a system that pulls it regularly. A success has the
content type `application/x-ndjson` and one event per line:

```json
{"id":"…","type":"user.login.failed","created_at":"2030-01-01T12:00:00.000Z","tenant_id":"…","actor_type":"anonymous","actor_id":"","target_id":"…","ip":"203.0.113.7","user_agent":"…","request_id":"…","metadata":{"reason":"locked"}}
```

Every key is always present. New keys may be added at the end. An error is the usual
envelope.

| Parameter | Meaning |
|---|---|
| `from`, `to` | RFC 3339 times. `from` is inclusive, `to` is exclusive and must be later than `from`. |
| `type`, `actor_id` | Exact matches, as on the list. |
| `limit` | Lines on a page, 1 to 1000; 500 when left out. |
| `cursor` | The `Next-Cursor` header of an earlier page. |

- **`Next-Cursor`** is the position after the last line. When there are no lines, it is the
  cursor you sent. It is absent only when you sent none and nothing matched. It does not
  mean that another page follows: a page with fewer lines than `limit` is the last one for
  now, and the same cursor returns later what has been added since.
- **Store the cursor only after you have stored every line** of its page.
- **A cursor belongs to its tenant, `type` and `actor_id`.** `from` and `to` may change, but
  with a cursor, `from` cannot go back before it. To read a window again, leave the cursor
  out.
- **Events of the last 10 seconds are held back.** See
  [the audit trail](security.md#audit-trail) for how an event can still be missed.
- An empty `from`, `to` or `cursor`, a cursor from elsewhere (one of the audit list
  included) and a `limit` out of range answer `400 validation_failed`. Leave out what you do
  not use.

[Pulling the audit trail into a SIEM](integration.md#pulling-the-audit-trail-into-a-siem)
has the loop to run. The same read exists as GraphQL `auditExport` and gRPC
`AuditService.ExportAuditEvents`, which return typed events instead of lines.

## Webhooks

New, not independently reviewed, and off until `CHABI_WEBHOOK_KEY` is set. Chabi posts audit
events, signed, to the endpoints that these operations manage.
[Receiving webhooks](integration.md#receiving-webhooks) is the guide for the receiver, and
[security.md](security.md#webhooks) has the rules and the limits.

Every operation exists under two prefixes: `/api/v1/tenants/{tenant_id}/webhooks` for one
tenant's endpoints, and `/api/v1/webhooks` for the server-wide ones, **which receive the events of
every tenant** and need the root admin key.

| Route under either prefix | Answer |
|---|---|
| `POST` | `201` with `webhook` and its signing `secret`, which is not shown again |
| `GET` | A [page](#pagination-and-filtering) of endpoints, newest first |
| `GET /{id}` | One endpoint, with an `ETag` |
| `PATCH /{id}` | The changed endpoint. Takes [`If-Match`](#conditional-requests). |
| `DELETE /{id}` | `204`. Its deliveries are deleted too. |
| `POST /{id}/rotate-secret` | `webhook` and a new `secret`. The old one also signs for 24 hours; a second rotation in that time drops the oldest at once. |
| `POST /{id}/test` | `202` with the delivery of a made-up event of type `webhook.test`, whatever the endpoint's filters are. Rate limited. |
| `GET /{id}/deliveries` | A page of deliveries, newest first; `state` is `pending`, `delivered` or `failed` |
| `POST /{id}/deliveries/{delivery_id}/redeliver` | `202` with the delivery, pending again with 10 new attempts and the same IDs. Rate limited. |

The body of a create or an update:

| Field | Rule |
|---|---|
| `url` | An `https` URL of at most 2048 bytes, without a user name, password or fragment. An IP address must be public; what a name resolves to is checked at each attempt. |
| `event_types` | 1 to 50 filters of at most 100 characters each: `*`, an event type such as `user.login.failed`, or a prefix such as `user.*`. Whether a type exists is not checked. |
| `description` | Optional, at most 200 **bytes**, so fewer characters if some are not ASCII |
| `enabled` | `true` when left out of a create. Disabling ends the pending deliveries as failed; enabling, or changing the URL, forgets the failures. |

- **There can be about 10 endpoints** for each tenant and for the server. Endpoints created at
  the same moment can exceed it by a few.
- **`disabled_reason`** is `admin`, or `failures` when Chabi disabled the endpoint because it had
  only failed for 24 hours.
- **The `ETag`** leaves out the counters and times that deliveries change, so a delivery does not
  make an update fail. A read takes no `If-None-Match`.
- **`last_error`** of a delivery is `dns`, `connect`, `tls`, `timeout`, `redirect`, `status`,
  `endpoint_not_active`, `secret_unreadable` or `blocked_address`. For a tenant's endpoint, a
  refused address reads `dns`: there, `dns` means that the name does not resolve **or** that it
  leads to an address that is not public.
- **Kept:** delivered deliveries for about 7 days, failed ones for about 30. The clean-up removes them up to a
  day later.

GraphQL has the same operations as [fields](graphql.md#webhooks) and gRPC as
[`WebhookService`](grpc.md#webhookservice). **There, leaving out the tenant means the server-wide
endpoints.**

## Request correlation

Every response has an `X-Request-ID` header, repeated as `meta.request_id` and in
Chabi's access log. Send your own `X-Request-ID` (letters, digits, `.`, `_`, `-`; up
to 64 characters) and Chabi uses it, so one ID follows a request across your services
and Chabi. Anything else is replaced with a generated ID.

## Conditional requests

New. Single resources carry an entity tag, so a client can update only the version it
read, and skip a download it already has. The tag is a strong `ETag` such as
`"q1Xc3aFv0mD8b2kR7nTzLw"`. It changes whenever the resource's JSON representation
changes.

**Where the tag is.** `ETag` is on `GET` of one tenant, application, user, role, group or user field, on
`GET /api/v1/users/me`, on `GET` and `PATCH` of a tenant's policy (which carry the
tenant's own tag, so one value works for both), on the `201` of the creates of tenants,
applications, users, roles, groups and user fields, and on the `200` of their updates, of `PUT` on the
permissions of a role and of
`PUT` on an identity provider (which answers `200` whether it creates or replaces). Lists carry no
`ETag` header, and the creation of a permission has no tag. An identity provider has no
single `GET`, so each item of `GET /api/v1/tenants/{tenant_id}/identity-providers`
carries its tag in an `etag` field, the same tag its `PUT` answers: an administrator can
list the providers, then `PUT` one with `If-Match` set to that item's `etag`. No other
list's items carry tags.

**`If-Match` on updates.** These eleven kinds of operation accept it:

- `PATCH` on a tenant, an application, a user, a role, a group or a user field,
- `PATCH /api/v1/tenants/{tenant_id}/policy`, with the tenant's tag,
- `PUT /api/v1/tenants/{tenant_id}/roles/{id}/permissions`,
- `PATCH /api/v1/users/me`,
- `PUT /api/v1/tenants/{tenant_id}/identity-providers/{provider}`,
- `PATCH` on a [webhook endpoint](#webhooks), of a tenant or server-wide.

The update happens only if the resource's current tag is in the list you send (strong
comparison, so a weak tag, `W/"…"`, never matches). `*` matches any existing resource.
A stale tag answers `412 precondition_failed`; the check and the write are one atomic
step, so two clients holding the same tag cannot both succeed. An empty or malformed
value answers `400 validation_failed`. `If-Match` on an identity provider that is not configured
answers `412 precondition_failed`, not `404`: the `PUT` would create it, and no current
tag can match.

A webhook endpoint has an `ETag` on every answer that shows one endpoint, but its `GET` takes no `If-None-Match`, because
its tag leaves out the counters that deliveries change.

**`If-None-Match` on reads.** The same single-resource `GET`s answer `304` with the
`ETag` and no body when the tag in `If-None-Match` matches (weak comparison; `*`
matches any existing resource). Setting an identity provider with `If-None-Match: *`
means create only: it answers `412 precondition_failed` if the provider is already
configured.

```sh
curl -si "$CHABI/api/v1/tenants/$T/roles/$R" -H "Authorization: Bearer $KEY"
# HTTP/1.1 200 OK
# ETag: "q1Xc3aFv0mD8b2kR7nTzLw"
curl -si -X PATCH "$CHABI/api/v1/tenants/$T/roles/$R" -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -H 'If-Match: "q1Xc3aFv0mD8b2kR7nTzLw"' \
  -d '{"description":"Billing"}'
# 200 with a new ETag, or 412 if someone else changed the role first
```

**Routes that do not take a header refuse it.** Under `/api/v1/`, a route that does not
support `If-Match` or `If-None-Match` answers `400 precondition_not_supported`, and one
that does not support `Idempotency-Key` answers `400 validation_failed`, so an ignored
condition is never mistaken for a checked one. A header that is sent but empty is also
refused, never treated as absent. Outside `/api/v1/` (`/.well-known/*`, the health
checks, `/graphql`) these headers are ignored.

**What changes a tag**

- The tag of `/users/me` covers the user and their roles and permissions, read live. It
  changes when a role is assigned or removed, a role's permissions change, or a
  [group](#groups) gives the user other roles or permissions, and it
  differs from the tag the administrator's `GET` of the same user returns. Use the
  `/users/me` tag for `PATCH /users/me`. That `PATCH` now also returns `roles` and
  `permissions`, like `GET`.
- A user's tag also changes when the user signs in, because `last_login_at` is part of
  the representation. A client that read a user before a sign-in and updates it with
  `If-Match` afterwards gets `412` and should read it again.
- Setting a role's permissions also sets the role's `updated_at`, so it changes the
  role's tag.
- Giving a group a role or a member, or taking one away, changes neither the group's
  `updated_at` nor its tag.
- A user's tag covers the values of the [user fields](#user-fields) that its reader sees. Deleting a field
  changes the tag of the users who have a value for it. Showing or hiding one changes only their tag of
  `/users/me`, as administrators see every field. A
  change of a value that the user cannot see changes `updated_at`, and with it the tag of
  `/users/me`.

**Updates without a precondition.** An update that sends no `If-Match` is applied to the
latest version, so it never fails for a stale read. If other writes to the same record
keep landing between its read and its write, Chabi repeats it on a fresh read, up to 3
times in total, and then answers `409 conflict`. This is new. Clients should retry a `409 conflict`. (An update that can
break a uniqueness rule can also answer `name_taken`.)

CORS allows the `If-Match`, `If-None-Match` and `Idempotency-Key` request headers and
exposes `ETag` and `Idempotent-Replayed` to browser code. The same conditions exist in
[GraphQL](graphql.md#conditional-updates-and-idempotency-keys) and
[gRPC](grpc.md#conditional-updates-and-idempotency-keys).

## Idempotency

- `PUT` and `DELETE` are idempotent by construction: assigning an assigned role, or
  setting the same permissions twice, changes nothing.
- `POST /api/v1/auth/logout` with a refresh token always answers `204`.
- `POST /api/v1/oauth/revoke` always answers `200` for a token it does not know, for an
  expired access token, for a token that belongs to another application, and for a
  session that is already revoked. Sending the same revocation twice is safe.
- Creation with a natural key (tenant slug, user email, application/role/permission/group/user field
  name) is safe to retry: the second attempt gets `409`, not a duplicate.
- `POST /api/v1/auth/refresh` is deliberately **not** safe to retry with the same
  token — see [reuse detection](authentication.md#refresh).
- A retry of a request with a DPoP proof
  [needs a new proof](authentication.md#every-retry-needs-a-new-proof), whatever the operation.

### Idempotency keys

New. The six creates (tenant, application, user, permission, role, [user field](#user-fields)) also take an
`Idempotency-Key` header, so a retry after a lost response does not depend on a natural
key. The status codes follow the IETF `Idempotency-Key` header draft; Chabi makes no
claim of conformance with it. The creation of a group takes no key and answers
`400 validation_failed` to one: a retry of a create that worked gets `409`. Creating an
[invitation](#invitations) or sending it again takes none either: a retry makes a new token.

- The key is 1 to 255 visible ASCII characters (`0x21` to `0x7E`, no spaces).
- It is scoped to the caller, the tenant and the operation, so the same string from
  another caller or on another route is a different key. Chabi keeps it for 24 hours.
- **Same key, same body:** a replay. It answers `201` with the resource's current state,
  its `ETag` and `Idempotent-Replayed: true`, and writes no new audit event.
- **Same key, different body:** `422 idempotency_key_reused`. For a user, the password is
  not compared: a retry that differs only in the password replays (`201`, the original
  user, the password unchanged).
- **Same key while the first request is still running:** `409 idempotency_key_in_use`.
  Try again shortly.
- A create that fails releases its key, so you can retry it with the same key.
- If the resource was deleted since, the replay answers `404 not_found`.
- **A replayed confidential application has no `client_secret`.** The secret is shown
  once, with the first response. If you lost it, rotate the secret.
- A user's password is never part of what is stored for a key.

```sh
curl -si -X POST "$CHABI/api/v1/tenants/$T/roles" -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -H 'Idempotency-Key: 7b1f0c52-role-billing' \
  -d '{"name":"billing"}'
# Repeat the same request: 201, same role, "Idempotent-Replayed: true"
```

## Rate limits and CORS

`/api/v1/auth/*`, `/api/v1/oauth/*`, `/api/v1/sso/*` (single sign-on, not ready to use), `/api/v1/users/me/password`,
`/api/v1/users/me/mfa/*`, `/api/v1/users/me/opaque/*`, `/api/v1/users/me/passkeys` (and below) and `/api/v1/users/me/external-identities/*` are limited per client IP; a `429` carries `Retry-After`.
That includes the security-key routes, and the list of keys (`GET /api/v1/users/me/mfa/webauthn`).
`GET /api/v1/users/me/mfa` and the list of linked accounts (`GET /api/v1/users/me/external-identities`) are not limited. If the legacy API is on, its endpoints are
limited too, except `GET /health`. Chabi does not limit other endpoints.

Cross-origin browser requests are allowed from origins listed in
`CHABI_CORS_ALLOWED_ORIGINS` and from every active application's `allowed_origins`.
Credentials mode is never enabled — tokens travel in the `Authorization` header, not
in cookies — which is also why the API needs no CSRF tokens. Chabi sets no cookies
and serves no HTML.
