# GraphQL API

Chabi serves the operations of the versioned REST API (`/api/v1`) as GraphQL too.
Both run on the same service, identify callers the same way and report the same error
codes; pick whichever fits your client.

The schema is [`transport/graphql/schema.graphql`](../src/transport/graphql/schema.graphql).
Every type and field in it is described, and a running server answers introspection
queries unless that is switched off.

Not available over GraphQL: the health and metrics endpoints, the `/.well-known`
documents (JWKS, OAuth and OpenID Connect metadata) and the OpenAPI description. Fetch
those over plain HTTP.

## Endpoint

```
POST /graphql
Content-Type: application/json

{"query": "...", "operationName": "...", "variables": { ... }}
```

- Only `POST` with a JSON body is served. The `Content-Type` header is required.
- `operationName` and `variables` are optional.
- One request carries one document. A JSON array of requests is refused.
- There are no subscriptions and no file uploads.
- Chabi serves no pages, so there is no query editor at this address. Point a GraphQL
  client at the endpoint instead.

The response is `application/json` with the usual `data` and `errors` members.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `CHABI_GRAPHQL_ENABLED` | `true` | Serve `POST /graphql` on the HTTP listener. `false` removes the route. |
| `CHABI_GRAPHQL_INTROSPECTION` | `true` | Answer schema introspection (`__schema`, `__type`). |

With introspection off, `__schema` and `__type` are left out of the result (a query for
nothing else returns `{"data":{}}`), and error messages no longer suggest field or
argument names. `__typename` keeps working. This reduces what the endpoint volunteers;
it does not make the schema secret, since the schema file is public.

The GraphQL transport is a separate Go module. The official binary links it; a custom
build may leave it out, in which case these variables have no effect.

## Authentication

Credentials travel in HTTP headers, exactly as for REST.

| Fields | Credential |
|---|---|
| Self-service: `me`, `mySessions`, `updateMe`, `changePassword`, `revokeMySession`, `userinfo`, `myMfa`, `beginTotp`, `confirmTotp`, `regenerateRecoveryCodes`, `disableMfa`, `myWebauthnCredentials`, `beginWebauthnRegistration`, `confirmWebauthnRegistration`, `removeWebauthnCredential`, `myPasskeys`, `beginPasskeyRegistration`, `confirmPasskeyRegistration`, `removePasskey`, `myExternalIdentities`, `startExternalLink`, `finishExternalLink`, `unlinkExternalIdentity`, `myDevices`, `renameMyDevice`, `removeMyDevice`, `forgetRememberedDevices`, `startOpaqueSwitch`, `finishOpaqueSwitch` (OPAQUE is experimental) | `Authorization: Bearer <access token>` |
| Management: tenants, applications, users, roles, permissions, sessions, audit events | `Authorization: Bearer <root admin key>`, or the access token of a user who administers the tenant named in `tenantId`. `tenants`, `createTenant`, `updateTenant` and `setTenantSSOApplication` need the root admin key. |
| Application: `register`, `login`, `loginMfa`, `beginMfaEnrollment`, `beginWebauthnLogin`, `beginPasskeyLogin`, `finishPasskeyLogin`, `startExternalLogin`, `finishExternalLogin`, `refresh`, `logout`, `introspectToken`, `requestEmailVerification`, `forgotPassword`, `token`, `revokeToken`, and the OPAQUE fields (experimental) `startOpaqueLogin`, `finishOpaqueLogin`, `startOpaqueRegister`, `finishOpaqueRegister`, `startOpaqueReset` | HTTP Basic `client_id:client_secret`, or the `clientId` and `clientSecret` arguments. HTTP Basic wins when both are present. Public applications send only the client ID. |
| Social sign-in administration: `identityProviders`, `setIdentityProvider`, `deleteIdentityProvider` | As for management: the root admin key, or the access token of an administrator of the tenant. |
| [Webhooks](#webhooks): `webhooks`, `webhook`, `webhookDeliveries`, `createWebhook`, `updateWebhook`, `deleteWebhook`, `rotateWebhookSecret`, `testWebhook`, `redeliverWebhook` (new, not independently reviewed) | With `tenantId`, as for management. **Without it, the root admin key: it then means the server-wide endpoints.** |
| `ssoAuthorize`, `ssoLogout` ([single sign-on](authentication.md#single-sign-on-not-ready), not ready to use) | HTTP Basic with the client ID and secret of the tenant's sign-in app, or the `signInClientId` and `signInClientSecret` arguments (inside `input` for `ssoAuthorize`). A request with an `Origin` header is refused. |
| `confirmEmail`, `resetPassword`, `finishOpaqueReset` | None; the emailed token is the credential. |
| `authorize` | The application's `clientId` and the user's email and password, in the input. For the second step of MFA, `mfaToken` and `mfaCode` (or `webauthnChallengeId` and `webauthnCredential`) replace the email and password. For a user who [has to set up MFA first](#tenant-policy-and-enrolment-at-sign-in), `enrollmentToken` and `mfaCode` replace them. For a [social sign-in](#sign-in-with-google-or-github), `externalState` and `externalCode` replace them. For an [OPAQUE sign-in](#opaque-sign-in-experimental) (experimental), `opaqueLoginId` and `ke3` replace them. |

An OpenID Connect ID token is not accepted as a bearer credential.

`logout` works two ways: with a refresh token and application credentials, or with no
arguments and the bearer access token of the session to end.

The request's `Origin` header, when present, is checked against the application's
allowed origins by the same rules as for REST.

A request carries one `Authorization` header, so it cannot hold both a bearer token and
HTTP Basic credentials. To combine application fields and self-service fields in one
document, send the bearer token in the header and the application's credentials as
arguments.

### DPoP proofs

New, not independently reviewed. A proof goes in the `DPoP` header of `POST /graphql`, as for
REST. It names the method `POST` (`htm`) and the issuer followed by `/graphql` (`htu`), for
example `https://id.example.com/graphql`. Send a bound access token as
`Authorization: DPoP <access token>`, wherever the table above says `Bearer <access token>`.
The rest is in [sender-constrained tokens](authentication.md#sender-constrained-tokens-dpop).

- **One proof covers the whole document,** every field in it. If the document has a field that
  needs a bound access token, the proof needs `ath`, also when another field signs in.
- **The next request needs a new proof,** a retry included.
- `tokenType` is `"DPoP"` for bound tokens.
- A refused proof is `invalid_dpop_proof`, with the reason in `extensions.details.reason`. Like
  every field error it is `200`, without a `WWW-Authenticate` header.
- `Application.requireDpop`, and `requireDpop` in `ApplicationInput`, is the setting that
  [requires proofs](authentication.md#requiring-proofs). An update that leaves it out, or sends
  `null`, keeps its value.
- `TokenIntrospection.confirmationJkt` is the thumbprint of the key that an active token is bound
  to, and `null` for a bearer token. Introspection
  [checks no proof](integration.md#accepting-tokens-bound-to-a-key).

## Conventions

- **Fields are nullable at the root.** A field that fails resolves to `null` and adds an
  entry to `errors`; the other fields of the same request are unaffected.
- **Mutations with nothing to return** (`logout`, `deleteUser`, `assignRole`, …) resolve
  to `true`.
- **The fields of a mutation run in order, one at a time**, and each one identifies the
  caller again. After `logout`, later fields of the same document that need the access
  token fail with `invalid_token`.
- **Lists** take `limit` (1 to 100, default 20) and `offset` (default 0) and return
  `{ items, total, limit, offset, nextCursor }`. `total` counts all matching records.
  New: `nextCursor` is set when another page follows; pass it as the `cursor` argument
  for that page. The rules are those of REST ([API reference](api.md#pagination-and-filtering)):
  an empty, malformed or foreign cursor, or one together with a nonzero `offset`, is
  `validation_failed`.
- **`auditExport`** (new, not independently reviewed) is not such a list. It reads the audit
  trail oldest first, for [pulling it into another system](integration.md#pulling-the-audit-trail-into-a-siem):
  `auditExport(tenantId, type, actorId, from, to, cursor, limit) { items { … } nextCursor }`,
  with a `limit` of 1 to 1000 (default 500) and no `offset` or `total`. `nextCursor` is
  `null` only when no cursor was sent and nothing matched. Unlike a list's, it does not say
  that another page follows: a page with fewer items than `limit` is the last one for now.
  The rules are those of the [REST export](api.md#audit-export); an empty `cursor` or a
  `limit` below 1 is `validation_failed`, and `null` means not sent. `from` and `to` are
  `String` arguments: anything but an RFC 3339 time is `validation_failed` on that argument,
  and a number, such as Unix milliseconds, is refused as `invalid_query`. **One request may
  contain one `auditExport` field.** If it has more, under aliases, one of them is answered
  and the others fail with `validation_failed`.
- **Updates** change only the arguments or input fields that are present. `null` is the
  same as leaving the value out.
- **Timestamps** are the `Time` scalar: RFC 3339 strings in UTC.
- **Durations and counts** are GraphQL `Int` (32-bit).
- **Names** are camelCase versions of the REST names: `tenant_id` is `tenantId`,
  `access_token_ttl_seconds` is `accessTokenTtlSeconds`.

## Errors

Every error has `extensions.code`, the same machine-readable code REST puts in
`error.code`, and `extensions.request_id`, which also appears in the server's logs and
in the `X-Request-ID` response header. Validation failures add `extensions.details`
with one message per field; the keys are the REST field names. `ssoAuthorize` (single
sign-on, not ready to use) puts `redirect_to` there for `login_required`,
`account_selection_required` and `consent_required`; see
[API conventions](api.md#redirect_to-in-single-sign-on-errors-not-ready).

```json
{
  "errors": [
    {
      "message": "request validation failed",
      "path": ["register"],
      "extensions": {
        "code": "validation_failed",
        "details": { "email": "must be a valid email address" },
        "request_id": "2579cf15-c1ef-4ca5-8c48-7c42630ea5e5"
      }
    }
  ],
  "data": { "register": null }
}
```

`path` names the field that failed, by its alias if it has one.

### HTTP status

| Status | When |
|---|---|
| `200` | The request was a JSON object with a `query`. This includes documents that fail to parse or validate, and fields that fail: look at `errors`, not at the status. |
| `400` | The body is not a single JSON object (`invalid_json`), or has no `query` (`validation_failed`). |
| `413` | The body is larger than 1 MiB (`payload_too_large`). |
| `415` | `Content-Type` is not `application/json` (`unsupported_media_type`). |
| `405` | Any method other than `POST`. The HTTP router answers this one, in the REST error envelope. |

The `400`, `413` and `415` responses have the GraphQL shape, without `data`:

```
HTTP/1.1 415 Unsupported Media Type
Content-Type: application/json; charset=utf-8

{"errors":[{"message":"Content-Type must be application/json","extensions":{"code":"unsupported_media_type","request_id":"e0fd8668-861f-4c67-8f3a-be1172a12f08"}}]}
```

Because field errors are `200`, the `WWW-Authenticate` and `Retry-After` headers of the
REST API are not sent. A rate-limited field carries the wait in
`extensions.details.retry_after_seconds`.

### Codes

Fields report the codes of the REST API: `unauthenticated`, `invalid_token`,
`forbidden`, `not_found`, `validation_failed`, `invalid_credentials`, `invalid_client`,
`account_locked`, `rate_limited`, `invalid_grant` and so on. Two cases are specific to
GraphQL:

| Code | Meaning |
|---|---|
| `invalid_query` | The document was refused before execution: a syntax error, an unknown field or argument, a value of the wrong type, or one of the limits below. `message` says which. The response has no `data`. |
| `internal_error` | Something failed inside Chabi. The message is always `an internal error occurred`; the cause is in the server log under the same request ID. |

An `invalid_query` message does not repeat what was sent: no value, variable, unknown name or
`operationName`. It is made of fixed text and names of the schema, and `locations`, when there is
one, says where to look. With introspection on, it can suggest a name that you may have meant.

A document that is refused looks like this:

```json
{
  "errors": [
    {
      "message": "Unknown field on type \"User\".",
      "locations": [{ "line": 1, "column": 15 }],
      "extensions": {
        "code": "invalid_query",
        "request_id": "d5cebddb-8787-4ab4-99bf-3667f319d8a0"
      }
    }
  ]
}
```

## Conditional updates and idempotency keys

New. They work as in the [REST API](api.md#conditional-requests), with arguments instead
of headers. There is no `304` in GraphQL: `If-None-Match` on reads has no counterpart.

- **`etag: String!`** is a field of `Tenant`, `Application`, `User`, `Role`, `Group`,
  `UserField`, `IdentityProvider`, `Webhook` and `Profile`, including the items of lists. It is a
  quoted string.
- **`ifMatch`** is an argument of `updateTenant`, `updateApplication`, `updateUser`, `updateRole`,
  `updateGroup`, `updateUserField`, `setRolePermissions`, `updateMe`, `updateWebhook` and
  `setIdentityProvider`. Pass
  an `etag` you read, a comma-separated list of them, or `"*"` for any existing resource. A stale
  tag fails the field with `precondition_failed`. Weak tags never match.
- **`ifNoneMatch`** is an argument of `setIdentityProvider` only, and only `"*"` is
  useful: it means create only, and fails with `precondition_failed` if the provider
  exists.
- **`idempotencyKey`** is an argument of `createTenant`, `createApplication`,
  `createUser`, `createPermission`, `createRole` and `createUserField`. The rules (1 to 255 visible ASCII
  characters, 24 hours, scoped to the caller, tenant and operation) are those of
  [REST idempotency keys](api.md#idempotency-keys). A retry with the same body returns
  the resource as it is now. The password of `createUser` is not compared, so a retry that differs only in it replays
  (the original user, the password unchanged). The same key with another body fails with
  `idempotency_key_reused`; while the first request runs it fails with
  `idempotency_key_in_use`.
- **`ApplicationWithSecret.replayed: Boolean!`** is `true` when `createApplication`
  answered a key it had already seen. `clientSecret` is then `null`; rotate the secret
  if you lost the first response. The other creates have no `replayed` field.
- **Empty or null.** An argument that is sent but empty (`ifMatch: ""`) fails with
  `validation_failed`. `null`, or leaving the argument out, means no condition.
- **Errors** are the codes of REST in `extensions.code`: `precondition_failed`,
  `idempotency_key_reused`, `idempotency_key_in_use`, `validation_failed`, and `conflict`
  when an update without `ifMatch` keeps colliding with other writes (retry it).

The tag of `me` is the profile's: it covers the user and their live roles and
permissions, and changes when a role is assigned, a role's permissions change, or a group
gives the user other roles or permissions. It is
`Profile.etag`. `updateMe` returns a `User`, and only there `User.etag` is the profile
tag, so you can pass it back as `ifMatch`. The `etag` in the answer of `finishOpaqueRegister`
(experimental) is that of the answer, not of the stored user: read the user before a
conditional update. Everywhere else `User.etag` is the plain user
tag, the one `updateUser` compares. A user's tag also changes when they sign in
(`lastLoginAt` is part of it), and setting a role's permissions changes the role's
`updatedAt` and tag.

```graphql
mutation {
  updateRole(tenantId: "…", id: "…", description: "Billing", ifMatch: "\"q1Xc3aFv0mD8b2kR7nTzLw\"") {
    id description etag
  }
}
```

## Limits

| Limit | Value | When exceeded |
|---|---|---|
| Request body | 1 MiB | `413 payload_too_large` |
| Document (`query`) length | 16 KiB | `invalid_query` |
| Nesting depth | 16 levels | `invalid_query` |
| Fields after fragments are expanded | 2,000 | `invalid_query` |
| Resolvers of one query running at once | 4 | The rest wait. |
| `auditExport` fields in one request | 1 | `validation_failed` for each further one |

The API's own types nest at most three levels. The depth allowance is for introspection
queries.

### Rate limiting

The fields that take credentials are rate limited per client address, with the budget
set by `CHABI_RATE_LIMIT_PER_MINUTE` and `CHABI_RATE_LIMIT_BURST`: `register`, `signUpFields`,
`login`, `loginMfa`, `beginMfaEnrollment`, `refresh`, `logout`, `introspectToken`,
`requestEmailVerification`, `confirmEmail`, `forgotPassword`, `resetPassword`,
`authorize`, `token`, `revokeToken`, `userinfo`, `changePassword`, `beginTotp`, `confirmTotp`,
`regenerateRecoveryCodes`, `disableMfa`, `beginWebauthnLogin`, `myWebauthnCredentials`,
`beginWebauthnRegistration`, `confirmWebauthnRegistration`, `removeWebauthnCredential`,
`beginPasskeyLogin`, `finishPasskeyLogin`, `myPasskeys`, `beginPasskeyRegistration`,
`confirmPasskeyRegistration`, `removePasskey`, `startExternalLogin`, `finishExternalLogin`,
`startExternalLink`, `finishExternalLink`, `unlinkExternalIdentity`, `startOpaqueLogin`,
`finishOpaqueLogin`, `startOpaqueRegister`, `finishOpaqueRegister`, `startOpaqueReset`,
`finishOpaqueReset`, `startOpaqueSwitch`, `finishOpaqueSwitch`, `testWebhook`, `redeliverWebhook`,
`inspectInvitation`, `acceptInvitation`, `startOpaqueInvitation`, `finishOpaqueInvitation`,
and `ssoAuthorize` and
`ssoLogout` (single sign-on, not ready to use).
`myExternalIdentities` is not limited, and neither are the administrator's `userPasskeys` and
`removeUserPasskey`.

The limit is counted **per field, not per HTTP request**. A document that repeats
`login` under 25 aliases spends 25 units, and the budget is shared with the REST API.
Once it is spent, the remaining fields fail without looking at their arguments:

```json
{
  "message": "too many requests",
  "path": ["a25"],
  "extensions": {
    "code": "rate_limited",
    "details": { "retry_after_seconds": "1" },
    "request_id": "a41400a2-4e3e-43c2-a30b-fd768664b4a5"
  }
}
```

The lockouts after repeated wrong passwords or MFA codes apply as well, as they do for
REST.

## Examples

The examples assume Chabi on `localhost:8080` and `CHABI_ADMIN_KEY` in the
environment. Responses are formatted for reading and long tokens are cut with `...`.

### Create a tenant and an application

```sh
curl -s localhost:8080/graphql \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"query": "mutation { createTenant(slug: \"acme\", name: \"Acme\") { id slug name status createdAt } }"}'
```

```json
{
  "data": {
    "createTenant": {
      "id": "50acb8fe-8e52-488c-97a9-da945b22bb38",
      "slug": "acme",
      "name": "Acme",
      "status": "active",
      "createdAt": "2026-11-28T02:10:22.892Z"
    }
  }
}
```

Put the tenant ID in `TENANT_ID`, then register a server-side application. Values go in
`variables`, which keeps the document itself free of quoting.

```sh
curl -s localhost:8080/graphql \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"query": "mutation($t: ID!, $in: ApplicationInput!) { createApplication(tenantId: $t, input: $in) { application { id clientId type status } clientSecret } }",
       "variables": {"t": "'$TENANT_ID'", "in": {"name": "backend"}}}'
```

```json
{
  "data": {
    "createApplication": {
      "application": {
        "id": "878a00ef-ce44-4333-a44c-42944bea8afe",
        "clientId": "app_0d9513e9c4f94021bf6ad6cf5ab6fdfd",
        "type": "confidential",
        "status": "active"
      },
      "clientSecret": "chs_6y4asKSazRSpg4abkTXnxVpGiTFdKCw7rRe-0OUlxks"
    }
  }
}
```

`clientSecret` is returned here and by `rotateApplicationSecret`, and nowhere else.
Chabi stores only a hash of it. Put the two values in `CLIENT_ID` and `CLIENT_SECRET`.

### Register and sign in

```sh
curl -s localhost:8080/graphql -u "$CLIENT_ID:$CLIENT_SECRET" -H "Content-Type: application/json" \
  -d '{"query": "mutation($email: String!, $password: String!) { register(email: $email, password: $password, name: \"Ada\") { id email emailVerified } }",
       "variables": {"email": "ada@example.com", "password": "correct horse battery"}}'
```

```json
{
  "data": {
    "register": {
      "id": "623b83bf-0eb4-412c-a868-c25126bf865e",
      "email": "ada@example.com",
      "emailVerified": false
    }
  }
}
```

```sh
curl -s localhost:8080/graphql -u "$CLIENT_ID:$CLIENT_SECRET" -H "Content-Type: application/json" \
  -d '{"query": "mutation($email: String!, $password: String!) { login(email: $email, password: $password) { tokens { accessToken tokenType expiresIn refreshToken refreshExpiresIn sessionId } user { id email } } }",
       "variables": {"email": "ada@example.com", "password": "correct horse battery"}}'
```

```json
{
  "data": {
    "login": {
      "tokens": {
        "accessToken": "eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6...",
        "tokenType": "Bearer",
        "expiresIn": 900,
        "refreshToken": "chr_1g57LV7o87D3knGU...",
        "refreshExpiresIn": 2592000,
        "sessionId": "5b460ac4-72cf-452f-a2a7-97f62f275ed1"
      },
      "user": {
        "id": "623b83bf-0eb4-412c-a868-c25126bf865e",
        "email": "ada@example.com"
      }
    }
  }
}
```

The same call with the credentials as arguments instead of HTTP Basic:

```sh
curl -s localhost:8080/graphql -H "Content-Type: application/json" \
  -d '{"query": "mutation($id: String, $secret: String) { login(email: \"ada@example.com\", password: \"correct horse battery\", clientId: $id, clientSecret: $secret) { tokens { tokenType expiresIn } } }",
       "variables": {"id": "'$CLIENT_ID'", "secret": "'$CLIENT_SECRET'"}}'
```

```json
{
  "data": {
    "login": {
      "tokens": {
        "tokenType": "Bearer",
        "expiresIn": 900
      }
    }
  }
}
```

### Sign in with MFA

For a user with [MFA](authentication.md#multi-factor-authentication), `login` and
`authorize` fail with `mfa_required`. The `mfa_token` is in `extensions.details`:

```json
{ "code": "mfa_required", "details": { "mfa_token": "…", "expires_in": "300" } }
```

Send it with a code, and the same application's credentials:

```graphql
mutation {
  loginMfa(mfaToken: "…", mfaCode: "123456") {
    tokens { accessToken refreshToken }
    user { id }
  }
}
```

For `authorize`, send the same input again, with `mfaToken` and `mfaCode` in place of
`email` and `password`.

Signed-in users manage their own MFA with `myMfa`, `beginTotp`, `confirmTotp`,
`regenerateRecoveryCodes` and `disableMfa`. Administrators use `resetUserMfa`.

### Tenant policy and enrolment at sign-in

The same as the [REST flow](authentication.md#tenant-policy). Root and the tenant's
administrators read the policy with `tenantPolicy(tenantId)` and change it with
`updateTenantPolicy(tenantId, input, ifMatch)`; `ifMatch` takes the tenant's `etag`.
`Tenant` has the five stored values too (`mfaRequired`, `passwordMinLength`,
`maxFailedLogins`, `lockoutSeconds`, `signUp`). While `signUp` is `invited` (new, not
independently reviewed), signing up fails with `sign_up_closed`; see
[closing sign-up](authentication.md#closing-sign-up).

```graphql
mutation {
  updateTenantPolicy(tenantId: "…", input: { mfaRequired: "all", passwordMinLength: 12 }) {
    mfaRequired passwordMinLength
    effective { passwordMinLength maxFailedLogins lockoutSeconds }
    limits { passwordMinLength { min max } }
    etag
  }
}
```

When the tenant requires MFA of a user who has none, `login`, `authorize`, `ssoAuthorize`
(single sign-on, not ready), the social sign-in and the
[OPAQUE sign-in](#opaque-sign-in-experimental) (experimental) fail with `mfa_enrollment_required`, with `enrollment_token` and
`expires_in` in `extensions.details`. Set up the authenticator app, then send its first
code with the same token:

```graphql
mutation { beginMfaEnrollment(enrollmentToken: "…") { secret otpauthUri expiresIn } }

mutation {
  loginMfa(enrollmentToken: "…", mfaCode: "123456") {
    tokens { accessToken refreshToken }
    recoveryCodes
  }
}
```

`authorize` and `ssoAuthorize` take `enrollmentToken` and `mfaCode` in their input, and
their results carry `recoveryCodes` the same way. `loginMfa`'s `mfaToken` is now optional
(`String`, not `String!`); a call with neither token fails with `invalid_mfa_token`. The
errors are the same as on REST: `invalid_enrollment_token`, `invalid_mfa_code`,
`invalid_mfa_token` (an `enrollmentToken` sent as `mfaToken`), `mfa_not_started`,
`mfa_busy`, `mfa_unavailable`, and `invalid_request` for a mix of tokens. `disableMfa`
fails with `mfa_required_by_policy` while the rule covers the user.

### Security keys (WebAuthn)

**New, not independently reviewed.** The same as the [REST flow](authentication.md#security-keys-webauthn):
a second factor only, for users who already have MFA, and only for applications that have
both `webauthnRpId` and `webauthnOrigins` (set on `createApplication` and `updateApplication`).
While the server has no verifier, these fields and arguments fail with `not_found`.

- `beginWebauthnRegistration(password, mfaCode)` returns `registrationId`, `publicKey`
  (the creation options as a JSON string) and `expiresIn`. Pass the parsed options to
  `navigator.credentials.create`, then call
  `confirmWebauthnRegistration(registrationId, name, credential)` with `credential.toJSON()`
  as a JSON string.
- `myWebauthnCredentials` lists the keys, and `removeWebauthnCredential(id, password)`
  removes one. `myMfa { webauthnCredentials }` counts them.
- To sign in, `login` or `authorize` fails with `mfa_required`. Call
  `beginWebauthnLogin(mfaToken)` with the application's credentials, which returns
  `challengeId` and `publicKey` (request options as a JSON string). After
  `navigator.credentials.get`, send `loginMfa(mfaToken, webauthnChallengeId, webauthnCredential)`,
  or the same fields to `authorize`. Send a code, or both WebAuthn arguments, not a mix
  (`invalid_request`). `loginMfa`'s `mfaCode` is now optional (`String`, not `String!`), so
  generated client types see it as nullable.

The errors are the same as on REST: `invalid_webauthn_credential`,
`invalid_webauthn_registration`, `webauthn_not_configured`, `webauthn_not_available`,
`too_many_webauthn_credentials` and `webauthn_credential_exists`.

### Passkeys

**New, not independently reviewed.** Sign-in with a passkey, as in the
[REST flow](authentication.md#passkey-sign-in). It is off unless the server has
`CHABI_PASSKEYS`: every field and argument below then fails with `not_found`. It needs an
application with both `webauthnRpId` and `webauthnOrigins`. A passkey satisfies MFA, so a
sign-in with one never fails with `mfa_required`. Security keys and passkeys are separate
lists.

- `beginPasskeyLogin(clientId, clientSecret)` returns `challengeId`, `publicKey` (the request
  options as a JSON string) and `expiresIn`. After `navigator.credentials.get`, call
  `finishPasskeyLogin(challengeId, credential, clientId, clientSecret, deviceToken)` with
  `credential.toJSON()` as a JSON string. It answers as `login` does. Or send
  `passkeyChallengeId` and `passkeyCredential` in the input of `authorize`, with none of the
  other credential fields (a mix is `invalid_request`).
- `beginPasskeyRegistration(password, mfaCode)` returns `registrationId`, `publicKey` (the
  creation options as a JSON string) and `expiresIn`. Finish with
  `confirmPasskeyRegistration(registrationId, name, credential)`.
- `myPasskeys` lists a user's passkeys (`id`, `name`, `createdAt`, `lastUsedAt`, `backedUp`)
  and `removePasskey(id, password)` removes one. Administrators use
  `userPasskeys(tenantId, userId)` and `removeUserPasskey(tenantId, userId, passkeyId)`.
- The new errors are `invalid_passkey`, `invalid_passkey_registration`,
  `passkey_not_discoverable`, `too_many_passkeys` and `passkey_exists`, and
  `webauthn_not_configured` for an application with no relying party.

### OPAQUE sign-in (experimental)

**Experimental, off by default, not independently reviewed.** Sign-up, sign-in, reset and
switch with OPAQUE, with the rules of the
[REST flow](authentication.md#opaque-sign-in-experimental). It is off unless the server has
`CHABI_OPAQUE_KEY`: every mutation and argument below then fails with `not_found`.

- **Sign up:** `startOpaqueRegister(email, name, registrationRequest)`, then
  `finishOpaqueRegister(registrationId, record)`, which returns the user. A `registrationId` works
  once, whether the address was new or taken; after that it is `invalid_input`.
- **Sign in:** `startOpaqueLogin(email, ke1)` returns `loginId`, `ke2` and `expiresIn`.
  `finishOpaqueLogin(loginId, ke3, deviceToken)` answers as `login` does. Or send
  `opaqueLoginId` and `ke3` in the input of `authorize`, in place of `email` and `password`
  (mixing them with `email`, `password`, `mfaToken`, `mfaCode` or `enrollmentToken`, or
  sending one without the other, is `invalid_input`; mixing them with passkey, social or
  security-key fields is
  `invalid_request`, or `not_found` when that feature is off).
- **Reset:** with the token from `forgotPassword`,
  `startOpaqueReset(token, registrationRequest)`, then
  `finishOpaqueReset(token, registrationId, record)`, which takes no application
  credentials.
- **Switch** (a signed-in user, within 5 minutes of signing in):
  `startOpaqueSwitch(registrationRequest)`, then `finishOpaqueSwitch(registrationId, record)`.

The first five also take `clientId` and `clientSecret`, or HTTP Basic. Protocol messages and
records (`ke1`, `ke2`, `ke3`, `registrationRequest`, `registrationResponse`, `record`) are
`String`s holding base64url without padding, as in REST. An argument may carry correct
padding; anything else is `invalid_input`. The error codes and the rate limit are those of
REST, and MFA follows the proof: `finishOpaqueLogin` fails with `mfa_required` and an
`mfa_token`, or, when the [tenant requires MFA](#tenant-policy-and-enrolment-at-sign-in) of a
user who has none, with `mfa_enrollment_required` and an `enrollment_token`, as `login` does.
Single sign-on does not take OPAQUE.

The tests in this module use a stand-in protocol. One end-to-end test,
`TestOPAQUEOverGraphQLAndGRPC`, uses the OPAQUE library's own client.

### Sign in with Google or GitHub

**New, not independently reviewed.** The same as the [REST flow](authentication.md#sign-in-with-google-or-github),
with the same rules and the same error codes (`invalid_external_state`,
`external_sign_in_failed`, `external_account_not_linked`, `sign_up_closed`, `external_identity_in_use`,
`last_sign_in_method`, `provider_not_configured`, `invalid_redirect_uri`, `conflict`,
`social_login_unavailable`). While the server has no `CHABI_SOCIAL_KEY`, every field below
fails with `not_found`, except the administration fields, which fail with
`social_login_unavailable`.

- **Administration** (`identityProviders(tenantId)`, `setIdentityProvider(tenantId, provider,
  input)`, `deleteIdentityProvider(tenantId, provider)`): `IdentityProviderInput` has
  `clientId`, `clientSecret`, `enabled`, `allowSignUp` and `allowedDomains`. Fields left out keep
  their value. The type has no field for the secret, only `clientSecretSet`.
- **[Generic OpenID Connect providers](authentication.md#a-generic-openid-connect-provider)**
  (new, not independently reviewed; off unless `CHABI_SOCIAL_OIDC` is set) use the same fields
  with the name you gave the provider. `IdentityProviderInput` also has `issuer`, `scopes`,
  `claimMapping` (`email`, `emailVerified`, `name`), `trustEmailVerified` and `displayName`, for
  these providers only, and `IdentityProvider` returns them. If the discovery document of a new
  provider is not accepted, `setIdentityProvider` fails with `provider_discovery_failed` and a
  `reason` in `extensions.details`.
- **Sign-in:** `startExternalLogin(provider, redirectUri, clientId, clientSecret, authorize)`
  returns `authorizationUrl`, `state` and `expiresIn`. Send the browser to the URL, and
  when the provider sends it back to `redirectUri`, call
  `finishExternalLogin(provider, state, code, clientId, clientSecret, deviceToken)`. The
  answer is a `LoginResult`, as `login` returns, or `mfa_required`; a remembered device
  skips MFA as after a password.
- **With the authorization code flow,** pass `authorize` (an `ExternalAuthorizeInput`: the
  authorization request without credentials) to the start, and finish with `authorize`, sending
  `externalState` and `externalCode` with the same request fields and none of `email`,
  `password`, `mfaToken`, `mfaCode` or the WebAuthn fields (`invalid_request`).
- **Linking:** `myExternalIdentities` lists the linked accounts, `startExternalLink(provider,
  redirectUri, password)` and `finishExternalLink(provider, state, code)` link one, and
  `unlinkExternalIdentity(id, password)` removes one.

```graphql
mutation {
  setIdentityProvider(tenantId: "…", provider: "acme-sso", input: {
    issuer: "https://login.example.com", clientId: "chabi", clientSecret: "…",
    claimMapping: { email: "upn" }
  }) { provider issuer scopes claimMapping { email emailVerified name } displayName etag }
}
```

```graphql
mutation {
  startExternalLogin(provider: "google", redirectUri: "https://app.example.com/social",
                     clientId: "app_…", clientSecret: "…") {
    authorizationUrl state expiresIn
  }
}
```

### Webhooks

New, not independently reviewed, and `webhooks_unavailable` until the server has
`CHABI_WEBHOOK_KEY`. The fields do what the [REST routes](api.md#webhooks) do, and
[Receiving webhooks](integration.md#receiving-webhooks) is the guide for the receiver.

```graphql
mutation ($tenant: ID!) {
  createWebhook(
    tenantId: $tenant
    input: { url: "https://hooks.example.com/chabi", eventTypes: ["user.login.*"] }
  ) {
    secret
    webhook { id tenantId status etag }
  }
}
```

> **Warning: leaving out `tenantId`, or sending `null`, means the server-wide endpoints.** With
> the root admin key, `createWebhook` then registers an endpoint that **receives the events of
> every tenant**, with no error. Declare the variable as `ID!`, as above, so that a forgotten value
> is refused, and check that `webhook.tenantId` of the answer is the tenant you meant: it is `null`
> for a server-wide endpoint. An empty `tenantId` fails with `validation_failed`.

- `secret` is only in the answers of `createWebhook` and `rotateWebhookSecret`, once.
- `updateWebhook` changes the input fields that are present and takes `ifMatch`.
- `webhooks` and `webhookDeliveries` are ordinary lists with `limit`, `offset` and `cursor`.
- `testWebhook` and `redeliverWebhook` are rate limited, as they make Chabi call out.

### Read the signed-in user

With the access token in `ACCESS_TOKEN`, one request can read the profile and the
sessions:

```sh
curl -s localhost:8080/graphql -H "Authorization: Bearer $ACCESS_TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "{ me { user { id email name emailVerified lastLoginAt } roles permissions } mySessions { total items { id ip createdAt } } }"}'
```

```json
{
  "data": {
    "me": {
      "user": {
        "id": "623b83bf-0eb4-412c-a868-c25126bf865e",
        "email": "ada@example.com",
        "name": "Ada",
        "emailVerified": false,
        "lastLoginAt": "2026-11-28T02:10:23.287Z"
      },
      "roles": [],
      "permissions": []
    },
    "mySessions": {
      "total": 2,
      "items": [
        {
          "id": "12880486-08f1-48fd-bd8d-6455a7eb3ffd",
          "ip": "127.0.0.1",
          "createdAt": "2026-11-28T02:10:23.287Z"
        },
        {
          "id": "5b460ac4-72cf-452f-a2a7-97f62f275ed1",
          "ip": "127.0.0.1",
          "createdAt": "2026-11-28T02:10:23.159Z"
        }
      ]
    }
  }
}
```

There are two sessions because the user signed in twice above.

### Authorization code with PKCE

This flow is for public applications, which hold no secret. Register one with the
redirect URI it uses:

```sh
curl -s localhost:8080/graphql \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"query": "mutation($t: ID!, $in: ApplicationInput!) { createApplication(tenantId: $t, input: $in) { application { clientId type redirectUris allowedOrigins } clientSecret } }",
       "variables": {"t": "'$TENANT_ID'", "in": {"name": "web-app", "type": "public",
         "redirectUris": ["https://app.example.com/callback"], "allowedOrigins": ["https://app.example.com"]}}}'
```

```json
{
  "data": {
    "createApplication": {
      "application": {
        "clientId": "app_290edd5fbf8a4d6a8f255fa2d59b507a",
        "type": "public",
        "redirectUris": ["https://app.example.com/callback"],
        "allowedOrigins": ["https://app.example.com"]
      },
      "clientSecret": null
    }
  }
}
```

Put its client ID in `PUBLIC_CLIENT_ID`. The application makes a random code verifier
and sends its SHA-256 digest as the challenge:

```sh
VERIFIER=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=\n')
```

`authorize` takes the authorization request together with the user's email and
password, and returns the code:

```sh
curl -s localhost:8080/graphql -H "Content-Type: application/json" \
  -d '{"query": "mutation($in: AuthorizeInput!) { authorize(input: $in) { code state redirectUri redirectTo expiresIn iss } }",
       "variables": {"in": {"clientId": "'$PUBLIC_CLIENT_ID'", "redirectUri": "https://app.example.com/callback",
         "state": "af0ifjsldkj", "scope": "openid profile",
         "codeChallenge": "'$CHALLENGE'", "codeChallengeMethod": "S256",
         "email": "ada@example.com", "password": "correct horse battery"}}}'
```

```json
{
  "data": {
    "authorize": {
      "code": "chc_SCAWrWA8LJKxL9HoI2NUuPL60-gHz77j0hbgTqZDMFA",
      "state": "af0ifjsldkj",
      "redirectUri": "https://app.example.com/callback",
      "redirectTo": "https://app.example.com/callback?code=chc_SCAWrWA8LJKxL9HoI2NUuPL60-gHz77j0hbgTqZDMFA&iss=http%3A%2F%2Flocalhost%3A8080&state=af0ifjsldkj",
      "expiresIn": 60,
      "iss": "http://localhost:8080"
    }
  }
}
```

The code is valid for 60 seconds and for one use. With it in `CODE`, exchange it and the
verifier for tokens:

```sh
curl -s localhost:8080/graphql -H "Content-Type: application/json" \
  -d '{"query": "mutation($in: TokenInput!) { token(input: $in) { accessToken tokenType expiresIn refreshToken idToken scope } }",
       "variables": {"in": {"grantType": "AUTHORIZATION_CODE", "clientId": "'$PUBLIC_CLIENT_ID'", "code": "'$CODE'",
         "redirectUri": "https://app.example.com/callback", "codeVerifier": "'$VERIFIER'"}}}'
```

```json
{
  "data": {
    "token": {
      "accessToken": "eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6...",
      "tokenType": "Bearer",
      "expiresIn": 900,
      "refreshToken": "chr_xJDxGrhlzJd2aztC...",
      "idToken": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6...",
      "scope": "openid profile"
    }
  }
}
```

`idToken` is present because the `openid` scope was requested. Sending the same request
again fails, and revokes the tokens issued from the code:

```json
{
  "errors": [
    {
      "message": "authorization code is invalid, expired, already used, or does not match this request",
      "path": ["token"],
      "extensions": {
        "code": "invalid_grant",
        "request_id": "84d9f7cf-6a15-47d4-8e29-fbdb77fabc9e"
      }
    }
  ],
  "data": { "token": null }
}
```

`token` also takes `grantType: REFRESH_TOKEN` with `refreshToken`, and
`grantType: CLIENT_CREDENTIALS` with the credentials of a confidential application.

With `CLIENT_CREDENTIALS`, `scope` narrows the token to the named permissions, and the
answer's `scope` is what it carries. A name the application does not hold fails with
`invalid_scope`. Give an application roles with the mutations `assignApplicationRole` and
`unassignApplicationRole`; read them with the queries `applicationRoles` and
`applicationEffectivePermissions`. Their errors include `not_found`, `not_confidential`
and `reserved`. See [machine clients](authorization.md#machine-clients).

### Groups

New, not independently reviewed. A [group](authorization.md#groups) gives its roles to all of its
members. Every field needs the root admin key or an administrator of the tenant.

| Field | REST, under `/api/v1/tenants/{tenant_id}` |
|---|---|
| `groups(tenantId, limit, offset, cursor)` | `GET /groups` |
| `group(tenantId, id)` | `GET /groups/{id}` |
| `groupRoles(tenantId, groupId)` | `GET /groups/{id}/roles` |
| `groupMembers(tenantId, groupId, limit, offset, cursor)` | `GET /groups/{id}/members` |
| `userGroups(tenantId, userId)` | `GET /users/{id}/groups` |
| `createGroup(tenantId, name, description)` | `POST /groups` |
| `updateGroup(tenantId, id, name, description, ifMatch)` | `PATCH /groups/{id}` |
| `deleteGroup(tenantId, id)` | `DELETE /groups/{id}` |
| `assignGroupRole(tenantId, groupId, roleId)`, `unassignGroupRole` | `PUT`, `DELETE /groups/{id}/roles/{role_id}` |
| `addGroupMember(tenantId, groupId, userId)`, `removeGroupMember` | `PUT`, `DELETE /groups/{id}/members/{user_id}` |

The errors include `name_taken`, `group_limit_reached`, `group_role_limit_reached` and
`user_group_limit_reached`. `createGroup` has no `idempotencyKey`. In `effectivePermissions`, each
role has `direct` and `groups`, which say
[where it comes from](authorization.md#where-a-permission-comes-from):

```sh
curl -s localhost:8080/graphql \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"query\": \"{ effectivePermissions(tenantId: \\\"$TENANT_ID\\\", userId: \\\"$USER_ID\\\") { permission roles { name direct groups { name } } } }\"}"
```

### User fields

New, not independently reviewed. [User fields](user-fields.md) are fields that a tenant declares for
its users.

| Field | REST |
|---|---|
| `userFields(tenantId)` | `GET /api/v1/tenants/{tenant_id}/user-fields` |
| `userField(tenantId, id)` | `GET …/user-fields/{id}` |
| `createUserField(tenantId, name, label, type, options, maxLength, edit, visibleToUser, requiredAtSignUp, idempotencyKey)` | `POST …/user-fields` |
| `updateUserField(tenantId, id, label, options, maxLength, edit, visibleToUser, requiredAtSignUp, ifMatch)` | `PATCH …/user-fields/{id}` |
| `deleteUserField(tenantId, id)` | `DELETE …/user-fields/{id}` |
| `signUpFields(clientId, clientSecret)` | `GET /api/v1/auth/sign-up-fields` |

`signUpFields` takes the application's credentials; the others need the root admin key or an
administrator of the tenant. `tokenFields` of an application lists the names whose values go into its
users' access tokens and `userinfo`.

**Values** are the scalar `UserFields`, a JSON object with the names as keys. `User`, `Profile` and
`UserInfo` have it as `fields`, and `register`, `startOpaqueRegister`, `updateMe`, `createUser` and
`updateUser` take it, and so do `createInvitation`, `acceptInvitation` and `startOpaqueInvitation`.
Send it as one variable:

```sh
curl -s localhost:8080/graphql -H "Authorization: Bearer $ACCESS_TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "mutation($f: UserFields) { updateMe(fields: $f) { fields } }",
       "variables": {"f": {"department": "Sales", "badge": null}}}'
```

- The example needs `department` and `badge` to be declared with `edit: user`. If one name is refused, nothing
  is stored, also when its value is `null`.
- `null` clears a value, and a name that is left out keeps it. **A variable inside the object that the
  request does not set counts as `null`**, so `fields: {badge: $badge}` without a `badge` clears it.
- **A decimal is read as a 64-bit float**, rounded to the nearest one, and accepted when that is a
  whole number in the field's range: `1.0` is `1`. REST refuses `1.0`.
- A number out of the field's range is `validation_failed` on `fields.<name>`. A number written in
  the document that does not fit in 64 bits is `invalid_query`, and so is a `fields` that is not an
  object.
- `updateMe` needs a `name` or a value in `fields`.
- The errors include `name_taken`, `user_field_limit_reached` and `user_field_in_token`. `name` and
  `type` are not arguments of `updateUserField`, so sending one is `invalid_query`.

### Invitations

New, not independently reviewed. An administrator [invites a person](authentication.md#invitations) by
email address, and the person creates the account. The rules and the error codes are those of REST.
After `email_taken`, [read this](authentication.md#the-page-that-the-link-opens) before you give the account
any roles: somebody else can have registered the address.

| Field | REST |
|---|---|
| `invitations(tenantId, status, limit, offset, cursor)` | `GET /api/v1/tenants/{tenant_id}/invitations` |
| `invitation(tenantId, id)` | `GET …/invitations/{id}` |
| `createInvitation(tenantId, email, name, roleIds, groupIds, fields, expiresInSeconds, sendEmail)` | `POST …/invitations` |
| `resendInvitation(tenantId, id, expiresInSeconds, sendEmail)` | `POST …/invitations/{id}/resend` |
| `revokeInvitation(tenantId, id)` | `DELETE …/invitations/{id}` |
| `inspectInvitation(token, clientId, clientSecret)` | `POST /api/v1/auth/invitations/inspect` |
| `acceptInvitation(token, password, name, fields, clientId, clientSecret)` | `POST /api/v1/auth/invitations/accept` |
| `startOpaqueInvitation(token, name, fields, registrationRequest, clientId, clientSecret)` (experimental) | `POST /api/v1/auth/opaque/invitation/start` |
| `finishOpaqueInvitation(token, registrationId, record, clientId, clientSecret)` (experimental) | `POST /api/v1/auth/opaque/invitation/finish` |

The first five need the root admin key or an administrator of the tenant. The others take the
application's credentials, as `register` does. The OPAQUE pair is `not_found` unless the server has
`CHABI_OPAQUE_KEY`.

```sh
curl -s localhost:8080/graphql -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "mutation($t: ID!, $email: String!) { createInvitation(tenantId: $t, email: $email, sendEmail: false) { invitation { id status expiresAt } token } }",
       "variables": {"t": "'$TENANT_ID'", "email": "grace@example.com"}}'
```

- **`token` is a secret.** `createInvitation` and `resendInvitation` answer it only with
  `sendEmail: false`, once; otherwise it is `null`.
- **Send the token and the password as variables,** never inside the document, which clients and proxies are
  more likely to keep. An `invalid_query` message does not repeat either.
- `inspectInvitation` changes nothing. It is a mutation to keep the token out of addresses and caches.
- `createInvitation` and `resendInvitation` have no `idempotencyKey`, and `Invitation` has no `etag`.
- **What the engine refuses is `invalid_query`,** where REST answers another code: a missing `email`,
  `token` or `password`, and an `expiresInSeconds` that is not a 32-bit whole number.

### List users

```sh
curl -s localhost:8080/graphql \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"query": "query($t: ID!) { users(tenantId: $t, limit: 10) { items { id email status emailVerified } total limit offset } }",
       "variables": {"t": "'$TENANT_ID'"}}'
```

```json
{
  "data": {
    "users": {
      "items": [
        {
          "id": "623b83bf-0eb4-412c-a868-c25126bf865e",
          "email": "ada@example.com",
          "status": "active",
          "emailVerified": false
        }
      ],
      "total": 1,
      "limit": 10,
      "offset": 0
    }
  }
}
```

### A partial result

The same query sent with an ordinary user's access token, together with `me`. The user
may read their own profile but not the tenant's users, so one field has data and the
other an error. The status is `200`.

```sh
curl -s -i localhost:8080/graphql -H "Authorization: Bearer $ACCESS_TOKEN" -H "Content-Type: application/json" -H "X-Request-ID: demo-1" \
  -d '{"query": "query($t: ID!) { me { user { email } } users(tenantId: $t) { total } }", "variables": {"t": "'$TENANT_ID'"}}'
```

```
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
Content-Type: application/json; charset=utf-8
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-Request-Id: demo-1
Content-Length: 214

{"errors":[{"message":"you do not have permission to perform this action","path":["users"],"extensions":{"code":"forbidden","request_id":"demo-1"}}],"data":{"me":{"user":{"email":"ada@example.com"}},"users":null}}
```

## Differences from REST

The operations and their rules are the same. The wire format differs in these ways:

- **Status codes.** Field errors are `200` with an `errors` entry; REST uses `4xx`.
- **Token errors.** REST's `/api/v1/oauth/token` uses the OAuth 2.0 error format. The
  `token` field uses GraphQL errors, with the same codes: `invalid_client` when the
  application cannot be authenticated, and `invalid_grant` for every unusable code or
  refresh token, without saying why. A good request whose access token would be over
  16 KiB is `token_too_large`.
- **Token revocation.** REST's `/api/v1/oauth/revoke` takes a form and answers `200` with
  an empty body or the OAuth 2.0 error format. `revokeToken` takes arguments, resolves to
  `true`, and uses GraphQL errors with the same codes: `invalid_request` without a token,
  `invalid_client` when the application cannot be identified, whatever the reason, and
  `unsupported_token_type` for a client-credentials token. `tokenTypeHint` is a string,
  not an enum, so an unknown hint is ignored as in REST. `true` does not say that a
  session was ended; see [revoking a token](authentication.md#revoking-a-token).
- **Unknown input.** REST answers `invalid_json` for an unknown body field. GraphQL
  refuses an unknown argument or input field with `invalid_query`, and nothing in the
  document runs.
- **OPAQUE while it is off.** A document that the engine refuses (a missing argument, a
  wrong type) is `invalid_query` whether OPAQUE is on or off. Otherwise, once the rate limit
  allows the request (`rate_limited` if not), the
  [OPAQUE](#opaque-sign-in-experimental) mutations and arguments answer `not_found` while it
  is off.
- **What cannot be changed.** REST rejects `email` and `password` in a user update and
  `slug` in a tenant update. `updateUser` and `updateTenant` have no such arguments.
- **Content type.** A wrong `Content-Type` is `415` here and `400` for REST, and here
  the header may not be omitted.
- **Token introspection.** `introspectToken` returns `subject`, `tenantId`,
  `sessionId`, `issuer`, `expiresAt`, `issuedAt`, `audience`, `notBefore`, `tokenId`,
  `tokenType` and `authTime` (times as `Time`) where REST returns `sub`, `tid`, `sid`,
  `iss`, `exp`, `iat`, `aud`, `nbf`, `jti`, `token_type` and `auth_time` (times as Unix
  seconds). `amr` has the same name and the same values in both. When the token is not
  active, `audience` is an empty list, and `notBefore`, `tokenId`, `tokenType`, `amr` and
  `authTime` are null. `confirmationJkt` is REST's `cnf.jkt`. `scope` is set only for a
  client-credentials token that still has permissions. REST serves this check on two routes,
  `POST /api/v1/auth/introspect` and `POST /api/v1/oauth/introspect` (a form in, no
  envelope); `introspectToken` is the one field for both.
- **Pagination.** `limit`, `offset` and `total` are fields of the list result; REST puts
  them in `meta.pagination`.
- **Conditional requests.** Tags and conditions are fields and arguments, not headers;
  there is no `304` and no `Idempotent-Replayed` header (only
  `ApplicationWithSecret.replayed`).

## References

- [OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)
- [JSON Web Token (JWT)](https://datatracker.ietf.org/doc/html/rfc7519)
- [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html)
