# gRPC API

Chabi serves the operations of the versioned REST API (`/api/v1`) over gRPC too. Both
run on the same service, identify callers the same way and report the same error
codes; pick whichever fits your client.

The API is defined in the proto files under
[`transport/grpc/proto/chabi/v1`](../src/transport/grpc/proto/chabi/v1), package
`chabi.v1`. Every service, RPC and non-obvious field is described there; those files
are the reference. This page covers what is common to all RPCs.

Not available over gRPC: the readiness and metrics endpoints, the `/.well-known`
documents (JWKS, OAuth and OpenID Connect metadata), the OpenAPI description and the
tutorial-compatibility API. Fetch those over plain HTTP.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `CHABI_GRPC_ADDR` | *(empty)* | Listen address, for example `:9090` or `127.0.0.1:9090`. Empty switches the gRPC API off. |
| `CHABI_GRPC_REFLECTION` | `true` | Serve gRPC server reflection, so that generic tools can list the services and call them without the proto files. |

The gRPC API has a listener of its own, separate from the HTTP one. When it starts,
Chabi logs the address:

```json
{"time":"2026-11-28T08:12:14.063376+06:00","level":"INFO","msg":"grpc is listening","addr":"127.0.0.1:19090","reflection":true}
```

These settings of the HTTP API apply to gRPC as well:

- `CHABI_ADMIN_KEY`: the root credential.
- `CHABI_RATE_LIMIT_PER_MINUTE` and `CHABI_RATE_LIMIT_BURST`: the limit on RPCs that
  take credentials. REST, GraphQL and gRPC calls from one address share one budget.
- `CHABI_TRUST_PROXY_HEADERS`: take the client address from `x-forwarded-for` (see
  below).
- `CHABI_SHUTDOWN_TIMEOUT`: on shutdown, no new RPCs are accepted and those in
  progress get this long to finish. Whatever is still open afterwards, including a
  health `Watch` stream a client has not closed, is cut off.

The gRPC transport is a separate Go module. The official binary links it; a custom
binary built from the core module alone does not, and logs a warning if
`CHABI_GRPC_ADDR` is set.

### TLS and the reverse proxy

The listener is plaintext HTTP/2. This is the same deployment model as Chabi's HTTP
listener: bind it to localhost or a private network, and put a reverse proxy in front
that terminates TLS and forwards gRPC to it. There are no TLS settings in Chabi.
Passwords, client secrets and tokens travel in these RPCs, so do not expose the
plaintext listener to a network you do not control.

With `CHABI_TRUST_PROXY_HEADERS=true`, Chabi takes the client address from the
right-most entry of the last `x-forwarded-for` metadata value, and falls back to the
address of the connection if that is not an IP address. The proxy must set or overwrite
that header with the address it saw. Without the setting the header is ignored. The
client address is used for rate limiting and recorded in sessions and audit events.

### Limits

- A request message may be at most 1 MiB. A larger one is refused with
  `RESOURCE_EXHAUSTED` before any RPC runs.
- Request metadata may be at most 64 KiB.
- All RPCs are unary. There is no streaming in the Chabi services.
- Clients may send HTTP/2 keepalive pings, also while no RPC is in progress, but not
  more often than every 30 seconds. A client that pings more often is disconnected.
- Chabi pings a connection that has been quiet for 2 minutes and closes it if there is
  no answer within 20 seconds. A connection that has carried no RPC for 15 minutes is
  closed; clients reconnect on their next call.

## Authentication

Credentials travel in request metadata, in the same form as the REST API's
`Authorization` header.

| Caller | Metadata | Used by |
|---|---|---|
| An application | `authorization: Basic base64(client_id:client_secret)`, or the `client_id` and `client_secret` fields of the request | `AuthService`, `OAuthService.Token` |
| The tenant's sign-in app (single sign-on, not ready to use) | `authorization: Basic base64(client_id:client_secret)`, or the `sign_in_client_id` and `sign_in_client_secret` fields of the request. A call with an `origin` key is refused | `SSOService` |
| A signed-in user | `authorization: Bearer <access token>` | `AccountService`, `OAuthService.UserInfo`, `AuthService.Logout` without a refresh token |
| The root administrator | `authorization: Bearer <CHABI_ADMIN_KEY>` | `TenantService` and all management services |
| A tenant administrator | `authorization: Bearer <access token>` of a user who holds the `chabi:admin` permission | `TenantService.GetTenant`, `GetTenantPolicy` and `UpdateTenantPolicy` (not `UpdateTenant`), and the other management services, for the administrator's own tenant |

- When an application sends both the `Basic` metadata and the request fields, the
  metadata is used.
- A public application has no secret and sends its `client_id` alone.
- `AuthService.ConfirmEmail` and `AuthService.ResetPassword` take no application
  credentials: the emailed token is the credential.
- `OAuthService.Authorize` names the application in its `client_id` field and takes no
  client secret.
- An OpenID Connect ID token is not an access token and is refused
  (`UNAUTHENTICATED`, reason `invalid_token`).
- Every management RPC names the tenant in `tenant_id`. **In [`WebhookService`](#webhookservice) an
  unset `tenant_id` means the server-wide endpoints**, for the root administrator. A tenant administrator who
  names another tenant gets `PERMISSION_DENIED`. An ID of another tenant's resource,
  sent together with the administrator's own `tenant_id`, gets `NOT_FOUND`.

Two more metadata keys are read:

| Key | Meaning |
|---|---|
| `origin` | The origin of the browser page the call is made for, when a gateway forwards browser calls. If present, it must be one of the application's `allowed_origins` for a public application's `AuthService` and `OAuthService.Token` calls and for every `OAuthService.Authorize` call; otherwise the call fails with `PERMISSION_DENIED`, reason `origin_not_allowed`. |
| `x-request-id` | See [request IDs](#request-ids). |

### DPoP proofs

New, not independently reviewed. A call can carry one proof in the `dpop` metadata key. The
rules are in [sender-constrained tokens](authentication.md#sender-constrained-tokens-dpop);
this is what differs in gRPC.

- **`htm` is `POST`, and `htu` is the issuer followed by the full method name,** for example
  `https://id.example.com/chabi.v1.AuthService/Login`, whatever address the call goes to. No
  standard covers DPoP over gRPC: this is Chabi's own convention.
- Send a bound access token as `authorization: DPoP <access token>`, with a proof that has
  `ath`. This applies to **every RPC whose comment in the proto files says
  `authorization: Bearer`**, although most of those comments do not mention DPoP.
- `token_type` is `DPoP` for bound tokens.
- A refused proof is `UNAUTHENTICATED` with reason `invalid_dpop_proof`, from
  `OAuthService.Token` too. The key `reason` in the `ErrorInfo` metadata says why.
- gRPC has no `Date` header to correct a wrong clock with. Use the time of an HTTP answer.
- Each call needs a new proof, a retry included. Turn off automatic retries in the client for
  calls that carry one, or make the proof again for each attempt.

```go
proof, err := jwt.SignDPoP(key, jwt.DPoPClaims{
	ID: rand.Text(), Method: "POST", IssuedAt: time.Now().Unix(),
	URL:             "https://id.example.com/chabi.v1.AccountService/GetMe",
	AccessTokenHash: jwt.AccessTokenHash(accessToken),
})
// ...
ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "DPoP "+accessToken, "dpop", proof)
```

## Request IDs

Every RPC has a request ID. Send your own in the `x-request-id` metadata key (1 to 64
characters from `A-Z a-z 0-9 . _ -`); anything else is replaced by an ID Chabi
generates. The ID is returned in the response header metadata under the same key, is
part of every error (below), and appears in Chabi's log and in the audit events the
RPC causes.

Chabi logs one line per RPC, with the method, status code, duration, request ID and
client address. Messages and metadata are never logged.

```json
{"time":"2026-11-28T08:12:15.367696+06:00","level":"INFO","msg":"grpc request","request_id":"93d32b7d-4892-412f-8941-d302b923f2c9","method":"/chabi.v1.AuthService/Login","code":"Unauthenticated","duration_ms":144,"ip":"127.0.0.1"}
```

## Errors

A failed RPC returns a gRPC status. Its code tells the kind of failure:

| gRPC code | REST status | Meaning |
|---|---|---|
| `INVALID_ARGUMENT` | 400, 422 | The request is invalid, an idempotency key was reused with a different request (`idempotency_key_reused`), a new generic provider's discovery document was not accepted (`provider_discovery_failed`), or the access token would be too large to issue (`token_too_large`). These three codes are REST `422`, except that the OAuth token endpoint answers `400` for `token_too_large`. Check the `reason`. |
| `UNAUTHENTICATED` | 401 | Credentials are missing or wrong. |
| `PERMISSION_DENIED` | 403 | The caller is known but may not do this. |
| `NOT_FOUND` | 404 | No such resource in this tenant. |
| `ALREADY_EXISTS` | 409 | A resource with this name, slug or email exists, the request does not fit the user's MFA state, for example `mfa_not_enabled`, an update kept colliding with other writes (`conflict`), or an idempotency key is still in use (`idempotency_key_in_use`). Check the `reason`. |
| `FAILED_PRECONDITION` | 423, 412 | The account is locked, or the `if_match` tag is stale (`precondition_failed`, REST `412`). Check the `reason`. |
| `RESOURCE_EXHAUSTED` | 429 | Rate limited. |
| `INTERNAL` | 500 | An error inside Chabi. The message is always `an internal error occurred`; the cause is in Chabi's log under the request ID. |

The status also carries one detail of type `google.rpc.ErrorInfo`:

| ErrorInfo field | Content |
|---|---|
| `reason` | The stable error code, for example `invalid_credentials`. These are the codes of the REST API (`error.code`); they are listed in [API conventions](api.md). |
| `domain` | Always `chabi`. |
| `metadata` | `request_id`, plus the details of the error. A `validation_failed` error has one entry per rejected field, such as `password: must be at least 8 characters`. `account_locked` and `rate_limited` have `retry_after_seconds`. `mfa_required` has `mfa_token` and `expires_in`; `mfa_enrollment_required` has `enrollment_token` and `expires_in`. `invalid_dpop_proof` has `reason`. In `SSOService.Authorize` (not ready to use), `login_required`, `account_selection_required` and `consent_required` have [`redirect_to`](api.md#redirect_to-in-single-sign-on-errors-not-ready). |

Branch on `reason`, not on the status message: messages may be reworded, reasons are
part of the API.

Errors produced by gRPC itself, before an RPC of Chabi runs, have no `ErrorInfo`:
a message over the size limit (`RESOURCE_EXHAUSTED`), an unknown method
(`UNIMPLEMENTED`), a call that ran past its deadline (`DEADLINE_EXCEEDED`).

`OAuthService.Token` is deliberately coarse, like the REST token endpoint. It reports
`UNAUTHENTICATED` with reason `invalid_client` when the application cannot be
authenticated, `INVALID_ARGUMENT` with reason `unsupported_grant_type` for a grant it
does not serve, and `INVALID_ARGUMENT` with reason `invalid_grant` whenever the
authorization code or refresh token cannot be used. It gives no hint about the cause:
an unknown, expired or replayed code, a wrong verifier or redirect URI and a reused
refresh token all get the same answer. A good request whose access token would be over
16 KiB is `INVALID_ARGUMENT` with reason `token_too_large`. `AuthService.Refresh`, like
`POST /api/v1/auth/refresh`, does name the reason (`invalid_refresh_token`,
`refresh_token_reused`).

For the `client_credentials` grant, `TokenRequest.scope` narrows the token to the named
permissions, and `TokenResponse.scope` is what it carries. A name the application does not
hold, or a malformed one, is `INVALID_ARGUMENT` with reason `invalid_scope`.

### Rate limiting

Every RPC of `AuthService`, `OAuthService` and `SSOService` (single sign-on, not ready to use)
counts against the per-address limit on requests that take credentials, like the REST routes
under `/api/v1/auth`, `/api/v1/oauth` and `/api/v1/sso`. So do `ChangePassword`, `BeginTOTP`, `ConfirmTOTP`,
`RegenerateRecoveryCodes`, `DisableMFA`, the four WebAuthn RPCs and the four passkey RPCs of `AccountService` (the list included), and
`StartExternalLink`, `FinishExternalLink` and `UnlinkExternalIdentity`, and `StartOPAQUESwitch`
and `FinishOPAQUESwitch`, and `TestWebhook` and `RedeliverWebhook` of `WebhookService`. Over the limit, an RPC
fails with `RESOURCE_EXHAUSTED`, reason `rate_limited`, and `retry_after_seconds` in the
error metadata. `StartExternalLogin` and `FinishExternalLogin` are `AuthService` RPCs, so
they are limited too. `ListMyExternalIdentities` and the other RPCs are not limited.

## Services

Each RPC does what the REST route next to it does.

### AuthService

Registration, sign-in and tokens. Caller: an application.

| RPC | REST |
|---|---|
| `Register` | `POST /api/v1/auth/register` |
| `ListSignUpFields` (new, not independently reviewed) | `GET /api/v1/auth/sign-up-fields` |
| `Login` | `POST /api/v1/auth/login` |
| `LoginMFA` | `POST /api/v1/auth/login/mfa` |
| `BeginMFAEnrollment` | `POST /api/v1/auth/login/mfa/enroll` |
| `BeginWebAuthnLogin` | `POST /api/v1/auth/login/mfa/webauthn` |
| `BeginPasskeyLogin` | `POST /api/v1/auth/passkey/start` |
| `FinishPasskeyLogin` | `POST /api/v1/auth/passkey/finish` |
| `StartOPAQUELogin` | `POST /api/v1/auth/opaque/login/start` |
| `FinishOPAQUELogin` | `POST /api/v1/auth/opaque/login/finish` |
| `StartOPAQUERegister` | `POST /api/v1/auth/opaque/register/start` |
| `FinishOPAQUERegister` | `POST /api/v1/auth/opaque/register/finish` |
| `InspectInvitation` (new, not independently reviewed) | `POST /api/v1/auth/invitations/inspect` |
| `AcceptInvitation` (new, not independently reviewed) | `POST /api/v1/auth/invitations/accept` |
| `StartOPAQUEInvitation` (experimental) | `POST /api/v1/auth/opaque/invitation/start` |
| `FinishOPAQUEInvitation` (experimental) | `POST /api/v1/auth/opaque/invitation/finish` |
| `StartOPAQUEReset` | `POST /api/v1/auth/opaque/reset/start` |
| `FinishOPAQUEReset` | `POST /api/v1/auth/opaque/reset/finish` |
| `StartExternalLogin` | `POST /api/v1/auth/external/{provider}/start` |
| `FinishExternalLogin` | `POST /api/v1/auth/external/{provider}/finish` |
| `Refresh` | `POST /api/v1/auth/refresh` |
| `Logout` | `POST /api/v1/auth/logout` |
| `Introspect` | `POST /api/v1/auth/introspect` and `POST /api/v1/oauth/introspect` |
| `RequestEmailVerification` | `POST /api/v1/auth/email-verification/request` |
| `ConfirmEmail` | `POST /api/v1/auth/email-verification/confirm` |
| `ForgotPassword` | `POST /api/v1/auth/password/forgot` |
| `ResetPassword` | `POST /api/v1/auth/password/reset` |

`Logout` works in two ways: with a refresh token and application credentials, or with
an empty `refresh_token` and the user's access token as bearer credential.

`Introspect` is the one operation behind both REST introspection routes; the second
route is only another REST encoding of it (form in, no envelope), so there is no second
RPC. An active answer also carries `audience`, `not_before`, `token_id` and `token_type`
(`Bearer`), for a user's token `amr` and `auth_time` (below), and for a client-credentials token
`scope`, the permissions it still has. For a token bound to a key, `token_type` is `DPoP` and
`confirmation_jkt` is the key's thumbprint; Chabi
[checks no proof here](integration.md#accepting-tokens-bound-to-a-key). When `active` is false,
every other field is unset.

**Enrolment at sign-in.** When the tenant's [policy](authentication.md#tenant-policy)
requires MFA of a user who has none, `Login`, `OAuthService.Authorize`,
`SSOService.Authorize` (single sign-on, not ready), the social sign-in and
`FinishOPAQUELogin` (experimental) fail with `UNAUTHENTICATED`, reason
`mfa_enrollment_required`, and `enrollment_token` and `expires_in` in the error metadata.
`BeginMFAEnrollment` (with the same application's credentials and the `enrollment_token`)
returns `secret`, `otpauth_uri` and `expires_in`. Then send the app's first code with
`enrollment_token` in place of `mfa_token`: `LoginMFARequest.enrollment_token`,
`AuthorizeRequest.enrollment_token` or `SSOAuthorizeRequest.enrollment_token`, each with
`mfa_code`. The answer (`LoginMFAResponse`, `AuthorizeResponse`, `SSOAuthorizeResponse`)
then carries `recovery_codes`, shown only this once. The reasons are those of REST:
`invalid_enrollment_token`, `invalid_mfa_code`, `invalid_mfa_token` (an
`enrollment_token` sent as `mfa_token`), `mfa_not_started`, `mfa_busy`, `mfa_unavailable`,
and `invalid_request` for a mix of tokens. `AccountService.DisableMFA`
fails with `PERMISSION_DENIED`, reason `mfa_required_by_policy`, while the rule covers the
user.

`IntrospectResponse` has `amr` and `auth_time` (a `Timestamp`): how and when the user
signed in, read from the session. Chabi puts these values in `amr`: `pwd`, `otp`, `user`
and `mfa`; see [`amr` and `auth_time`](authentication.md#how-the-user-signed-in-amr-and-auth_time).

### OAuthService

The OAuth 2.0 authorization code flow with PKCE, the token endpoint, token revocation
and OpenID Connect userinfo.

| RPC | REST |
|---|---|
| `Authorize` | `POST /api/v1/oauth/authorize` |
| `Token` | `POST /api/v1/oauth/token` |
| `Revoke` | `POST /api/v1/oauth/revoke` |
| `UserInfo` | `GET /api/v1/oauth/userinfo` |

`Authorize` takes the authorization request (`client_id`, `redirect_uri`,
`code_challenge` with method `S256`, and optionally `state`, `scope`, `nonce`, `prompt` and `max_age`)
together with the user's email and password, and returns the authorization code. For a
user with [MFA](authentication.md#multi-factor-authentication), send it again with
`mfa_token` and `mfa_code` (or `webauthn_challenge_id` and `webauthn_credential_json`) in
place of the email and password. To finish a [social sign-in](#sign-in-with-google-or-github),
send `external_state` (field 19) and `external_code` (field 20) in place of them.
`device_token` (field 17) and `remember_device` (field 18) work as in `Login` and
`LoginMFA`: if the application tracks devices, the response's `device` names the device
the code's session is on ([known devices](authentication.md#known-devices)).
`Token` redeems it with `grant_type` `authorization_code` and the `code_verifier`; it
also serves the `refresh_token` and `client_credentials` grants.

### SSOService (not ready)

**Single sign-on is not ready to use and has not been independently reviewed.** Only the
tenant's sign-in app calls these RPCs, from its server. The rules are in
[single sign-on](authentication.md#single-sign-on-not-ready).

| RPC | REST |
|---|---|
| `Authorize` | `POST /api/v1/sso/authorize` |
| `Logout` | `POST /api/v1/sso/logout` |

The settings are `TenantService.SetTenantSSOApplication`, `ApplicationService.SetApplicationSSO`
and `UserService.EndUserSSO`.

### AccountService

A user's own account. Caller: the user.

| RPC | REST |
|---|---|
| `GetMe` | `GET /api/v1/users/me` |
| `UpdateMe` | `PATCH /api/v1/users/me` |
| `ChangePassword` | `POST /api/v1/users/me/password` |
| `StartOPAQUESwitch` | `POST /api/v1/users/me/opaque/start` |
| `FinishOPAQUESwitch` | `POST /api/v1/users/me/opaque/finish` |
| `GetMyMFA` | `GET /api/v1/users/me/mfa` |
| `BeginTOTP` | `POST /api/v1/users/me/mfa/totp` |
| `ConfirmTOTP` | `POST /api/v1/users/me/mfa/totp/confirm` |
| `RegenerateRecoveryCodes` | `POST /api/v1/users/me/mfa/recovery-codes` |
| `DisableMFA` | `POST /api/v1/users/me/mfa/disable` |
| `ListMyWebAuthnCredentials` | `GET /api/v1/users/me/mfa/webauthn` |
| `BeginWebAuthnRegistration` | `POST /api/v1/users/me/mfa/webauthn` |
| `ConfirmWebAuthnRegistration` | `POST /api/v1/users/me/mfa/webauthn/confirm` |
| `RemoveWebAuthnCredential` | `POST /api/v1/users/me/mfa/webauthn/{id}/remove` |
| `ListMyPasskeys` | `GET /api/v1/users/me/passkeys` |
| `BeginPasskeyRegistration` | `POST /api/v1/users/me/passkeys` |
| `ConfirmPasskeyRegistration` | `POST /api/v1/users/me/passkeys/confirm` |
| `RemovePasskey` | `POST /api/v1/users/me/passkeys/{id}/remove` |
| `ListMyExternalIdentities` | `GET /api/v1/users/me/external-identities` |
| `StartExternalLink` | `POST /api/v1/users/me/external-identities/{provider}/start` |
| `FinishExternalLink` | `POST /api/v1/users/me/external-identities/{provider}/finish` |
| `UnlinkExternalIdentity` | `POST /api/v1/users/me/external-identities/{id}/remove` |
| `ListMySessions` | `GET /api/v1/users/me/sessions` |
| `RevokeMySession` | `DELETE /api/v1/users/me/sessions/{session_id}` |
| `ListMyDevices` | `GET /api/v1/users/me/devices` |
| `RenameMyDevice` | `PATCH /api/v1/users/me/devices/{device_id}` |
| `RemoveMyDevice` | `DELETE /api/v1/users/me/devices/{device_id}` |
| `ForgetRememberedDevices` | `POST /api/v1/users/me/devices/forget-remembered` |

#### Security keys (WebAuthn)

**New, not independently reviewed.** The rules are those of the
[REST flow](authentication.md#security-keys-webauthn): a second factor only, for users who
have MFA, and only for applications with both `webauthn_rp_id` and `webauthn_origins`. While
the server has no verifier, the four `AccountService` RPCs, `BeginWebAuthnLogin` and the
WebAuthn fields answer `NOT_FOUND`.

`BeginWebAuthnRegistration` returns a `registration_id` and the creation options as a JSON
string; pass the answer of `navigator.credentials.create` (its `toJSON()` form, as a string)
to `ConfirmWebAuthnRegistration`. At sign-in, call `BeginWebAuthnLogin` with the `mfa_token`
and the application's credentials, then send `webauthn_challenge_id` and
`webauthn_credential_json` to `LoginMFA` or `Authorize`, in place of `mfa_code`. Mixing the
two answers `INVALID_ARGUMENT`, reason `invalid_request`. `GetMyMFA` also returns
`webauthn_credentials`, the number of keys. The error reasons are the REST codes.

#### Passkeys

**New, not independently reviewed.** The rules are those of
[passkey sign-in](authentication.md#passkey-sign-in). It is off unless the server has
`CHABI_PASSKEYS`: the eight RPCs below, and the passkey fields of `Authorize`, answer
`NOT_FOUND` while it is unset. It needs an application with both `webauthn_rp_id` and
`webauthn_origins`. A passkey satisfies MFA, and security keys and passkeys are separate lists.

`AuthService.BeginPasskeyLogin` takes the application's credentials and returns a
`challenge_id` and the request options as `public_key_json`. After `navigator.credentials.get`,
send `challenge_id` and `credential_json` (the `toJSON()` form, as a string) to
`FinishPasskeyLogin`, which returns tokens and the user as `Login` does, or send
`passkey_challenge_id` (field 21) and `passkey_credential_json` (field 22) in
`AuthorizeRequest`, with none of the other credential fields (a mix is `INVALID_ARGUMENT`,
reason `invalid_request`). `AccountService.BeginPasskeyRegistration` (password, and `mfa_code`
if the user has MFA) returns a `registration_id` and `public_key_json`;
`ConfirmPasskeyRegistration` takes the `registration_id`, a `name` and the `credential_json`.
`ListMyPasskeys` and `RemovePasskey` list and remove. Administrators use
`UserService.ListUserPasskeys` and `RemoveUserPasskey`. The new error reasons are
`invalid_passkey`, `invalid_passkey_registration`, `passkey_not_discoverable`,
`too_many_passkeys` and `passkey_exists`.

#### OPAQUE sign-in (experimental)

**Experimental, off by default, not independently reviewed.** The rules are those of
[OPAQUE sign-in](authentication.md#opaque-sign-in-experimental). It is off unless the server
has `CHABI_OPAQUE_KEY`: the eight RPCs above, and the OPAQUE fields of `Authorize`, answer
`NOT_FOUND` while it is unset.

- **Sign up:** `StartOPAQUERegister`, then `FinishOPAQUERegister`. A `registration_id` works once,
  whether the address was new or taken; after that it is `INVALID_ARGUMENT`, reason `invalid_input`.
- **Sign in:** `StartOPAQUELogin` (`email`, `ke1`) returns `login_id`, `ke2` and
  `expires_in`. `FinishOPAQUELogin` (`login_id`, `ke3`, `device_token`) answers as `Login`
  does. Or send `opaque_login_id` (field 24) and `ke3` (field 25) in `AuthorizeRequest`, in
  place of `email` and `password` (mixing them with `email`, `password`, `mfa_token`,
  `mfa_code` or `enrollment_token`, or sending one without the other, is `INVALID_ARGUMENT`, reason
  `invalid_input`; mixing them with passkey, social or security-key fields is
  `INVALID_ARGUMENT`, reason `invalid_request`, or `NOT_FOUND` when that feature is off).
- **Reset:** with the token from `ForgotPassword`, `StartOPAQUEReset`, then
  `FinishOPAQUEReset`, which takes no application credentials.
- **Switch** (a signed-in user, within 5 minutes of signing in): `StartOPAQUESwitch`, then
  `FinishOPAQUESwitch`.

Protocol messages and records are `bytes`, with no text encoding. The error reasons and the
rate limit are those of REST, and MFA follows the proof: `FinishOPAQUELogin` fails with
`mfa_required` and an `mfa_token`, or, when the tenant requires MFA of a user who has none
(see enrolment at sign-in under [AuthService](#authservice)), with `mfa_enrollment_required`
and an `enrollment_token`, as `Login` does. Single sign-on does not take OPAQUE.

The tests in this module use a stand-in protocol. One end-to-end test,
`TestOPAQUEOverGraphQLAndGRPC`, uses the OPAQUE library's own client.

#### Sign in with Google or GitHub

**New, not independently reviewed.** The rules are those of the
[REST flow](authentication.md#sign-in-with-google-or-github), and the error reasons are the REST
codes. The status of each: `social_login_unavailable`, `external_account_not_linked` and
`sign_up_closed` are `PERMISSION_DENIED`, `external_sign_in_failed` is `UNAUTHENTICATED`, `invalid_external_state`
and `invalid_redirect_uri` are `INVALID_ARGUMENT`, and `provider_not_configured`,
`external_identity_in_use`, `last_sign_in_method` and `conflict` are `ALREADY_EXISTS`, as for
the REST `409`. While the server has no `CHABI_SOCIAL_KEY`, the user
RPCs and the external fields of `Authorize` answer `NOT_FOUND`, and `IdentityProviderService`
answers `PERMISSION_DENIED`, reason `social_login_unavailable`.

- **Sign-in:** `StartExternalLogin(client_id, client_secret, provider, redirect_uri, authorize)`
  returns `authorization_url`, `state` and `expires_in`. Send the browser to the URL, and when
  the provider sends it back to `redirect_uri`, call `FinishExternalLogin(client_id,
  client_secret, provider, state, code, device_token)`. It returns `tokens`, `user` and
  `device`, as `Login` does, or fails with `mfa_required`; a remembered device skips MFA as
  after a password. With `authorize` (an `ExternalAuthorizeParams`), only `client_id` is used,
  and the sign-in finishes with `OAuthService.Authorize` sending `external_state` and
  `external_code` with the same request fields, and none of `email`, `password`,
  `mfa_token`, `mfa_code` or the security key fields (`INVALID_ARGUMENT`, reason `invalid_request`).
- **Linking:** `ListMyExternalIdentities`, `StartExternalLink(provider, redirect_uri, password)`,
  `FinishExternalLink(provider, state, code)` and `UnlinkExternalIdentity(id, password)`.
- **Administration:** `IdentityProviderService` has `SetIdentityProvider`,
  `ListIdentityProviders` and `DeleteIdentityProvider`, which do what the REST routes under
  `/api/v1/tenants/{tenant_id}/identity-providers` do. The messages have no field for the
  secret, only `client_secret_set`. `SetIdentityProviderRequest` changes only the fields that
  are set.
- **[Generic OpenID Connect providers](authentication.md#a-generic-openid-connect-provider)**
  (new, not independently reviewed; off unless `CHABI_SOCIAL_OIDC` is set) use the same RPCs
  with the name you gave the provider. `issuer`, `scopes`, `claim_mapping`,
  `trust_email_verified` and `display_name` (fields 10 to 14 of `SetIdentityProviderRequest`
  and of `IdentityProvider`) are for these providers only. In the request, `scopes` is a
  message: set it with an empty list for `openid` alone. If the discovery document of a new
  provider is not accepted, `SetIdentityProvider` fails with `INVALID_ARGUMENT`, reason
  `provider_discovery_failed`, and the cause is under `reason` in the `ErrorInfo` metadata.

### TenantService

Caller: the root administrator; `GetTenant`, `GetTenantPolicy` and `UpdateTenantPolicy`
also a tenant administrator.

| RPC | REST |
|---|---|
| `CreateTenant` | `POST /api/v1/tenants` |
| `ListTenants` | `GET /api/v1/tenants` |
| `GetTenant` | `GET /api/v1/tenants/{tenant_id}` |
| `UpdateTenant` | `PATCH /api/v1/tenants/{tenant_id}` |
| `GetTenantPolicy` | `GET /api/v1/tenants/{tenant_id}/policy` |
| `UpdateTenantPolicy` | `PATCH /api/v1/tenants/{tenant_id}/policy` |

`Tenant` has the five stored policy values (`mfa_required`, `password_min_length`,
`max_failed_logins`, `lockout_seconds`, fields 10 to 13, and `sign_up`, field 14). While
`sign_up` is `invited` (new, not independently reviewed), signing up answers
`PERMISSION_DENIED` with the reason `sign_up_closed`; see
[closing sign-up](authentication.md#closing-sign-up). The policy RPCs return
`GetTenantPolicyResponse` and `UpdateTenantPolicyResponse`, each with a `TenantPolicy` in
`policy`: the stored values, `effective` (`TenantPolicyValues`), `limits`
(`TenantPolicyLimits`, one `PolicyRange` for each number) and the tenant's `etag`. In
`UpdateTenantPolicyRequest` every field is `optional`: only those set change, 0 follows the
server, and `if_match` takes the tenant's `etag`.

### ApplicationService

Caller: the root administrator or a tenant administrator. The REST paths below, and
those of the following services, start with `/api/v1/tenants/{tenant_id}`.

| RPC | REST |
|---|---|
| `CreateApplication` | `POST …/applications` |
| `ListApplications` | `GET …/applications` |
| `GetApplication` | `GET …/applications/{id}` |
| `UpdateApplication` | `PATCH …/applications/{id}` |
| `DeleteApplication` | `DELETE …/applications/{id}` |
| `RotateApplicationSecret` | `POST …/applications/{id}/rotate-secret` |
| `ListApplicationRoles` | `GET …/applications/{id}/roles` |
| `ListApplicationEffectivePermissions` | `GET …/applications/{id}/effective-permissions` |
| `AssignApplicationRole` | `PUT …/applications/{id}/roles/{role_id}` |
| `UnassignApplicationRole` | `DELETE …/applications/{id}/roles/{role_id}` |

The client secret is returned only by `CreateApplication` and
`RotateApplicationSecret`. No other RPC can read it; Chabi stores a hash.

The last four give a confidential application roles of its tenant
([machine clients](authorization.md#machine-clients)). A public application fails with reason
`not_confidential`, and assigning the built-in admin role with `reserved`.

`require_dpop` in `CreateApplicationRequest` and `UpdateApplicationRequest` makes the
application [need a DPoP proof](authentication.md#requiring-proofs) for every access token.
Leaving it unset in an update keeps the stored value. `Application` reports it.

### UserService

| RPC | REST |
|---|---|
| `CreateUser` | `POST …/users` |
| `ListUsers` | `GET …/users` |
| `GetUser` | `GET …/users/{id}` |
| `UpdateUser` | `PATCH …/users/{id}` |
| `DeleteUser` | `DELETE …/users/{id}` |
| `UnlockUser` | `POST …/users/{id}/unlock` |
| `ResetUserMFA` | `DELETE …/users/{id}/mfa` |
| `ListUserPasskeys` | `GET …/users/{id}/passkeys` |
| `RemoveUserPasskey` | `DELETE …/users/{id}/passkeys/{passkey_id}` |
| `ListUserRoles` | `GET …/users/{id}/roles` |
| `AssignUserRole` | `PUT …/users/{id}/roles/{role_id}` |
| `UnassignUserRole` | `DELETE …/users/{id}/roles/{role_id}` |
| `ListEffectivePermissions` | `GET …/users/{id}/effective-permissions` |

`ListUserRoles` returns the roles assigned to the user directly. `ListEffectivePermissions` counts
the user's [groups](#groupservice) too, and each `RoleRef` in it has `direct` and `groups`, which
say [where the role comes from](authorization.md#where-a-permission-comes-from).

**`ListEffectivePermissions` has no pages, and in extreme cases its response is larger than a client
accepts.** It repeats a role, with the names of the groups that give it, under every permission
that the role grants. For a user in many groups that share roles with many permissions, that can
pass the 4 MiB that many gRPC libraries receive by default. The call then fails in the client with
`RESOURCE_EXHAUSTED`, without `ErrorInfo`. Raise the client's limit (in Go,
`grpc.MaxCallRecvMsgSize` as a call option), or read the parts with `ListUserRoles`,
`ListUserGroups` and `ListGroupRoles`, which return each role once per list. Chabi sets no limit
of its own on what it sends.

### RoleService

| RPC | REST |
|---|---|
| `CreatePermission` | `POST …/permissions` |
| `ListPermissions` | `GET …/permissions` |
| `DeletePermission` | `DELETE …/permissions/{id}` |
| `CreateRole` | `POST …/roles` |
| `ListRoles` | `GET …/roles` |
| `GetRole` | `GET …/roles/{id}` |
| `UpdateRole` | `PATCH …/roles/{id}` |
| `DeleteRole` | `DELETE …/roles/{id}` |
| `SetRolePermissions` | `PUT …/roles/{id}/permissions` |

### GroupService

New, not independently reviewed. A [group](authorization.md#groups) gives its roles to all of its
members.

| RPC | REST |
|---|---|
| `CreateGroup` | `POST …/groups` |
| `ListGroups` | `GET …/groups` |
| `GetGroup` | `GET …/groups/{id}` |
| `UpdateGroup` | `PATCH …/groups/{id}` |
| `DeleteGroup` | `DELETE …/groups/{id}` |
| `AssignGroupRole` | `PUT …/groups/{id}/roles/{role_id}` |
| `UnassignGroupRole` | `DELETE …/groups/{id}/roles/{role_id}` |
| `ListGroupRoles` | `GET …/groups/{id}/roles` |
| `AddGroupMember` | `PUT …/groups/{id}/members/{user_id}` |
| `RemoveGroupMember` | `DELETE …/groups/{id}/members/{user_id}` |
| `ListGroupMembers` | `GET …/groups/{id}/members` |
| `ListUserGroups` | `GET …/users/{id}/groups` |

A taken name and the three limits are `ALREADY_EXISTS`, with the reasons `name_taken`,
`group_limit_reached`, `group_role_limit_reached` and `user_group_limit_reached`. `CreateGroup` has
no `idempotency_key`.

### UserFieldService

New, not independently reviewed. [User fields](user-fields.md) are fields that a tenant declares for
its users.

| RPC | REST |
|---|---|
| `CreateUserField` | `POST …/user-fields` |
| `ListUserFields` | `GET …/user-fields` (all at once, no pages) |
| `GetUserField` | `GET …/user-fields/{id}` |
| `UpdateUserField` | `PATCH …/user-fields/{id}` |
| `DeleteUserField` | `DELETE …/user-fields/{id}` |

A taken name, the limit and hiding a field that an application lists are `ALREADY_EXISTS`, with the
reasons `name_taken`, `user_field_limit_reached` and `user_field_in_token`.

**Values** are a `map<string, FieldValue>` with the names as keys, in `fields` of `User` and
`UserInfoResponse`, and of the requests `Register`, `StartOPAQUERegister`, `UpdateMe`, `CreateUser` and
`UpdateUser`. [Invitations](#invitationservice) have them too: `Invitation`, and the requests
`CreateInvitation`, `AcceptInvitation` and `StartOPAQUEInvitation`. A `FieldValue` is a
`string_value`, an `integer_value` or a `boolean_value`. In a
request, `null_value` clears the value, and a name that is left out keeps it. A `FieldValue` with
nothing set is `INVALID_ARGUMENT` (`validation_failed`) on `fields.<name>`.

`token_fields` of an `Application` lists the names whose values go into its users' access tokens and
`UserInfo`. `UpdateApplicationRequest` takes it as a `StringList`.

### InvitationService

New, not independently reviewed. An administrator [invites a person](authentication.md#invitations) by
email address. The person's side is in [AuthService](#authservice).

| RPC | REST |
|---|---|
| `CreateInvitation` | `POST …/invitations` |
| `ListInvitations` | `GET …/invitations` |
| `GetInvitation` | `GET …/invitations/{id}` |
| `ResendInvitation` | `POST …/invitations/{id}/resend` |
| `RevokeInvitation` | `DELETE …/invitations/{id}` |

- **`token` is a secret.** It is set only in the responses of `CreateInvitation` and `ResendInvitation`,
  only if `send_email` was `false`, and once. Do not log or cache these responses.
- **Leaving out `send_email` means `true`,** and leaving out `expires_in_seconds` means 7 days. An
  `expires_in_seconds` of 0 is refused.
- `name` in `AcceptInvitationRequest` is `optional`: unset keeps the name in the invitation, and `""`
  removes it.
- `email_taken`, `invitation_closed`, `invitation_in_progress` and `conflict` are `ALREADY_EXISTS`. Every
  token that does not work is `INVALID_ARGUMENT` with the reason `invalid_verification_token`.
- After `email_taken`, [read this](authentication.md#the-page-that-the-link-opens) before you give the
  account any roles: somebody else can have registered the address.
- `CreateInvitation` and `ResendInvitation` have no `idempotency_key`, and `Invitation` has no `etag`.

### SessionService

| RPC | REST |
|---|---|
| `ListSessions` | `GET …/sessions` |
| `RevokeSession` | `DELETE …/sessions/{id}` |

### DeviceService

| RPC | REST |
|---|---|
| `ListUserDevices` | `GET …/users/{id}/devices` |
| `RemoveUserDevice` | `DELETE …/users/{id}/devices/{device_id}` |

### AuditService

| RPC | REST |
|---|---|
| `ListAuditEvents` | `GET …/audit-events` |
| `ExportAuditEvents` (new, not independently reviewed) | `GET …/audit-events/export` |

`ExportAuditEvents` reads the trail oldest first, for
[pulling it into another system](integration.md#pulling-the-audit-trail-into-a-siem). It is a
unary call that returns `events` and `next_cursor`, not JSON Lines. `limit` is 1 to 1000 (0
or unset means 500); there is no `offset` or `total`. `next_cursor` is empty only when no
cursor was sent and nothing matched; a page with fewer events than the limit is the last one
for now. Leave `cursor`, `from` and `to` unset when you do not use them: a `cursor` that is
set but empty is `INVALID_ARGUMENT` (`validation_failed`). The rules are those of the
[REST export](api.md#audit-export).

One response holds a whole page. A client that gets `RESOURCE_EXHAUSTED` because the page is
larger than its receive limit (4 MiB by default in many gRPC libraries) should ask again
with a lower `limit` and the same `cursor`, or raise that limit.

### WebhookService

New, not independently reviewed. Every RPC fails with `PERMISSION_DENIED`, reason
`webhooks_unavailable`, until the server has `CHABI_WEBHOOK_KEY`.

| RPC | REST |
|---|---|
| `CreateWebhook` | `POST …/webhooks` |
| `ListWebhooks` | `GET …/webhooks` |
| `GetWebhook` | `GET …/webhooks/{id}` |
| `UpdateWebhook` | `PATCH …/webhooks/{id}` |
| `DeleteWebhook` | `DELETE …/webhooks/{id}` |
| `RotateWebhookSecret` | `POST …/webhooks/{id}/rotate-secret` |
| `TestWebhook` | `POST …/webhooks/{id}/test` |
| `ListWebhookDeliveries` | `GET …/webhooks/{id}/deliveries` |
| `RedeliverWebhook` | `POST …/webhooks/{id}/deliveries/{delivery_id}/redeliver` |

> **Warning: an unset `tenant_id` means the server-wide endpoints.** With the root admin key,
> `CreateWebhook` then registers an endpoint that **receives the events of every tenant**, with no
> error. Check that `webhook.tenant_id` of the response is the tenant you meant: it is empty for a
> server-wide endpoint. A `tenant_id` that is set but empty is `INVALID_ARGUMENT`
> (`validation_failed`).

`secret` is only in the responses of `CreateWebhook` and `RotateWebhookSecret`, once. The rules are
those of the [REST routes](api.md#webhooks), and
[Receiving webhooks](integration.md#receiving-webhooks) is the guide for the receiver.

## Message conventions

- **Lists** take `limit` (1 to 100; 0 or unset means 20) and `offset`, and return the
  page together with `total`, the number of matching items across all pages. New: each
  list response has `next_cursor` when another page follows; send it as the request's
  `optional string cursor` for that page. The rules are those of REST
  ([API reference](api.md#pagination-and-filtering)): an empty, malformed or foreign
  cursor, or one together with a nonzero `offset`, is `INVALID_ARGUMENT` (`validation_failed`). The
  filters are those of the REST API: `email` and `status` for users, `user_id` and
  `active_only` for sessions, `status` for invitations, `type` and `actor_id` for audit events.
- **Partial updates** (`UpdateTenant`, `UpdateApplication`, `UpdateUser`, `UpdateRole`,
  `UpdateGroup`, `UpdateUserField`, `UpdateWebhook`) change only the fields that are set in the
  request. Scalar fields
  are declared `optional`, so that setting a field to `""` or `false` is different from leaving it
  out. `UpdateMe` has one such field, `name`, which is required unless `fields` has a value. The list
  fields of `UpdateApplication` (`redirect_uris`, `allowed_origins`, `token_fields`) and `options` of
  `UpdateUserField` are wrapped in a `StringList` message:
  leave the field unset to keep the stored list, set it to replace the list, set it with no values
  to clear it. `event_types` of `UpdateWebhook` is one too, but it cannot be cleared.
- **Timestamps** are `google.protobuf.Timestamp`. A timestamp that does not apply, such
  as `revoked_at` of a session that is not revoked, is unset.
- **Lifetimes** (`expires_in`, `access_token_ttl_seconds` and the like) are whole
  seconds.
- **Status and type values** are the strings of the REST API: `active`, `disabled`,
  `suspended`, `confidential`, `public`.
- **IDs** are UUIDs, except `client_id` (`app_…`).

## Conditional updates and idempotency keys

New. They work as in the [REST API](api.md#conditional-requests), with fields instead of
headers.

- **`etag`** is a field of `Tenant`, `Application`, `User`, `Role`, `Group`, `UserField`, `Webhook` and
  `IdentityProvider`, a quoted string. In the answer of `FinishOPAQUERegister` (experimental) it is
  that of the answer, not of the stored user: read the user before a conditional update.
- **`optional string if_match`** is on `UpdateTenant`, `UpdateApplication`, `UpdateUser`,
  `UpdateRole`, `UpdateGroup`, `UpdateUserField`, `SetRolePermissions`, `UpdateMe`, `UpdateWebhook` and
  `SetIdentityProvider`. Send an `etag` you read, a comma-separated list, or `"*"`. A stale tag
  fails with `FAILED_PRECONDITION` and reason `precondition_failed`. Weak tags never match.
- **`optional string if_none_match`** is on `SetIdentityProvider` only; `"*"` means create
  only.
- **`optional string idempotency_key`** is on `CreateTenant`, `CreateApplication`,
  `CreateUser`, `CreatePermission`, `CreateRole` and `CreateUserField`. The rules are those of
  [REST idempotency keys](api.md#idempotency-keys). For `CreateUser` the password is not compared, so a retry that differs only in it replays
  (the original user, the password unchanged). The same key with another request
  fails with `INVALID_ARGUMENT` and reason `idempotency_key_reused`; while the first
  call runs it fails with `ALREADY_EXISTS` and reason `idempotency_key_in_use`.
- **`bool replayed`** is in the six create responses. It is `true` when the response is
  the earlier call's, in its current state. A replayed `CreateApplication` has no
  `client_secret`; rotate the secret if you lost the first response.
- **Set but empty** (`if_match: ""`) fails with `INVALID_ARGUMENT` and reason
  `validation_failed`. Unset means no condition.
- **`GetMe` and `UpdateMe`** carry the profile's tag (user, roles and permissions) in the
  response's own `etag` field, while the nested `user.etag` is the plain user tag. Pass
  the response-level `etag` as the `if_match` of `UpdateMe`.
- A user's tag also changes when the user signs in (`last_login_at` is part of it).
- An update without `if_match` that keeps colliding with other writes is retried and may
  fail with reason `conflict` (`ALREADY_EXISTS`); retry it.

## A Go client

Go clients import the generated package
`github.com/rabbicse/chabi/src/transport/grpc/chabipb`. It depends on gRPC and protobuf
only.

The program below signs a user in, calls an RPC with the access token, and shows how
to read an error. It expects an application and a user to exist; the
[integration guide](integration.md) explains how to create them.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func main() {
	// Plaintext, for a Chabi on this machine. Through a TLS-terminating
	// proxy, use credentials.NewTLS instead.
	conn, err := grpc.NewClient(os.Getenv("CHABI_GRPC_TARGET"),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Sign in. The application identifies itself with its credentials.
	auth := chabipb.NewAuthServiceClient(conn)
	login, err := auth.Login(ctx, &chabipb.LoginRequest{
		ClientId:     os.Getenv("CHABI_CLIENT_ID"),
		ClientSecret: os.Getenv("CHABI_CLIENT_SECRET"),
		Email:        "ada@example.com",
		Password:     "correct horse battery",
	})
	if err != nil {
		log.Fatal(describe(err))
	}
	tokens := login.GetTokens()
	fmt.Printf("signed in as %s, session %s\n", login.GetUser().GetEmail(), tokens.GetSessionId())
	fmt.Printf("%s token, valid for %d seconds: %.16s...\n", tokens.GetTokenType(), tokens.GetExpiresIn(), tokens.GetAccessToken())

	// 2. Call an RPC as the user: the access token goes in the metadata.
	asUser := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tokens.GetAccessToken())
	var header metadata.MD
	me, err := chabipb.NewAccountServiceClient(conn).GetMe(asUser, &chabipb.GetMeRequest{}, grpc.Header(&header))
	if err != nil {
		log.Fatal(describe(err))
	}
	fmt.Printf("profile: %s <%s>, status %s, roles %v\n",
		me.GetUser().GetName(), me.GetUser().GetEmail(), me.GetUser().GetStatus(), me.GetRoles())
	if id := header.Get("x-request-id"); len(id) > 0 {
		fmt.Printf("request id: %s\n", id[0])
	}

	// 3. A failure: branch on the reason, not on the message.
	_, err = auth.Login(ctx, &chabipb.LoginRequest{
		ClientId:     os.Getenv("CHABI_CLIENT_ID"),
		ClientSecret: os.Getenv("CHABI_CLIENT_SECRET"),
		Email:        "ada@example.com",
		Password:     "not the password",
	})
	fmt.Println(describe(err))
}

// describe renders a Chabi error: the gRPC status plus the stable reason
// from its ErrorInfo detail.
func describe(err error) string {
	st := status.Convert(err)
	for _, detail := range st.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok {
			return fmt.Sprintf("%s: %s (reason=%s domain=%s request_id=%s)",
				st.Code(), st.Message(), info.GetReason(), info.GetDomain(), info.GetMetadata()["request_id"])
		}
	}
	return fmt.Sprintf("%s: %s", st.Code(), st.Message())
}
```

Run against a local Chabi with `CHABI_GRPC_ADDR=127.0.0.1:19090`, and with
`CHABI_GRPC_TARGET=127.0.0.1:19090` and the application's credentials in the
program's environment, it prints:

```
signed in as ada@example.com, session 5192f563-acb6-4b4b-8bb1-35b73901b21c
Bearer token, valid for 900 seconds: eyJhbGciOiJSUzUx...
profile: Ada Lovelace <ada@example.com>, status active, roles []
request id: 8e7d48c8-ab08-4bb2-ac71-135e404732f8
Unauthenticated: invalid email or password (reason=invalid_credentials domain=chabi request_id=93d32b7d-4892-412f-8941-d302b923f2c9)
```

The access token is the same signed JWT the REST API issues. Your own services verify
it as described in [Authentication](authentication.md), without calling Chabi.

## Health checking and reflection

Chabi serves the standard gRPC health service, `grpc.health.v1.Health`. `Check` with
an empty service name, or with the full name of a Chabi service such as
`chabi.v1.AuthService`, answers `SERVING` from the moment the listener is up. A
client following the status with `Watch` is told `NOT_SERVING` when shutdown begins.
The health service reports that the process is serving gRPC; it does not probe the
database. Use `GET /readyz` on the HTTP listener for that.

With `CHABI_GRPC_REFLECTION=true`, Chabi serves gRPC server reflection, and generic
gRPC tools can list the services and call them without the proto files. Reflection
describes the API and nothing else; the proto files are public anyway. Set it to
`false` to serve only the Chabi services and the health service.

## Clients in other languages

The proto files are all a code generator needs. They import nothing outside the
`chabi/v1` directory except `google/protobuf/timestamp.proto` and `google/protobuf/struct.proto`, which
ship with
`protoc`.

```sh
protoc --proto_path=src/transport/grpc/proto \
       --<language>_out=<directory> \
       src/transport/grpc/proto/chabi/v1/*.proto
```

- That command generates the message types. The service stubs come from the gRPC
  plugin of your language, which adds its own `--…_out` option to the same command;
  see the documentation of your language's gRPC library for its name.
- The files use proto3 `optional` fields. `protoc` accepts those without extra flags
  from version 3.15.
- Error details are `google.rpc.ErrorInfo` messages. Most gRPC libraries have a
  package with the `google.rpc` types; the Go one is used in the example above.

The Go code in `chabipb` is generated with `src/transport/grpc/generate.sh`; the
[module's README](../src/transport/grpc/README.md) lists the tool versions. Of the other
languages, only message generation for Python and Java has been run against these
files (with `protoc` 3.15.8); no client in another language is part of Chabi's test
suite.

## Differences from the REST API

The operations and their rules are the same. The wire formats differ in these ways:

- **Unknown fields.** The REST API rejects a JSON body with an unknown field. Protobuf
  ignores fields it does not know, so a message from a newer client is accepted and
  the extra fields are dropped.
- **Fields that cannot be changed** are absent from the update messages instead of
  being rejected: a tenant's `slug`, an application's `type`, a user field's `name` and `type`, a user's `email` and
  password.
- **OPAQUE messages** are `bytes`, where REST uses base64url strings
  ([OPAQUE sign-in](#opaque-sign-in-experimental)). A request that protobuf cannot decode is
  refused by gRPC whether OPAQUE is on or off. An invalid OPAQUE message in a request that
  can be decoded is reason `not_found` while OPAQUE is off.
- **`limit`.** `0` means the default page size. REST rejects `limit=0`.
- **`SetRolePermissions`.** An empty `permissions` list removes all permissions from
  the role. REST requires the `permissions` member to be present, to tell an empty
  list from a forgotten one; protobuf cannot tell them apart.
- **OAuth RPCs.** `OAuthService.Token` and `OAuthService.UserInfo` return ordinary
  messages and report errors as every other RPC does, with a status and `ErrorInfo`.
  The REST endpoints use the OAuth 2.0 and OpenID Connect JSON formats instead.
- **Field names.** Token introspection and userinfo use descriptive names
  (`subject`, `tenant_id`, `session_id`, `issuer`, `expires_at`, `issued_at`,
  `audience`, `not_before`, `token_id`) where REST uses the claim names (`sub`, `tid`,
  `sid`, `iss`, `exp`, `iat`, `aud`, `nbf`, `jti`), and the times, `auth_time` among them,
  are timestamps rather than Unix seconds.
- **`Retry-After`.** The value of that REST header is `retry_after_seconds` in the
  error metadata.
- **CORS** does not exist in gRPC. Browser calls reach Chabi through a gateway, which
  passes the page's origin in the `origin` metadata key.
