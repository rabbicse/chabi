# Integration guide

How to add Chabi to an application, in any language. For complete programs, see
[`examples/`](../examples).

## The six steps

1. **Run Chabi** — [README quick start](../README.md#quick-start).
2. **Create a tenant** (once per organisation or environment).
3. **Register your application** and note its `client_id` and `client_secret`.
4. **Configure your application** with four values (below).
5. **Wire up sign-in**: your backend forwards credentials to Chabi and returns tokens.
6. **Protect endpoints**: verify the access token and check permissions.

## What you configure

| Setting | Value |
|---|---|
| Chabi URL | Where your application reaches Chabi, e.g. `https://id.example.com`. |
| Issuer | Chabi's `CHABI_ISSUER`. Usually the same as the URL. |
| Client ID | From step 3. Not secret. |
| Client secret | From step 3. **Server-side only.** Keep it in your secret store. |

## Which side does what

| Operation | Where | Needs the client secret |
|---|---|---|
| Register, login, refresh, logout | Your server → Chabi | Yes (confidential apps) |
| Password reset, email verification | Your server → Chabi | Request: yes. Confirm: no. |
| Verify an access token | **Inside your application** | No |
| Check roles and permissions | **Inside your application** | No |
| Introspect a token (optional) | Your server → Chabi | Yes |
| Manage users, roles, applications | Admin tooling → Chabi | Admin credential |

## SDKs (not published yet)

There are SDKs for Go, for TypeScript and JavaScript, and for Python in the repository. They are
**new, not independently reviewed, and not published yet**: install them from a checkout, as the
READMEs of the [Go SDK](../sdk/go/README.md), the
[TypeScript SDK](../sdk/typescript/sdk/README.md) and the
[Python SDK](../sdk/python/sdk/README.md) say. You do not need them: steps 5 and 6 below
work with any HTTP client and JWT library, and a Go service can also use
[`guard`](../src/guard).

Sign-in from your server (step 5):

```go
client, err := chabi.NewConfidentialClient(
	chabi.ClientConfig{BaseURL: "https://id.example.com", ClientID: "app_..."},
	chabi.NewSecret(os.Getenv("CHABI_CLIENT_SECRET")))
// ...
tokens, err := client.Login(ctx, chabi.Credentials{Email: email, Password: chabi.NewSecret(password)})
if errors.Is(err, chabi.ErrMFARequired) {
	// Ask the user for a code, then: client.LoginMFA. Error.MFA has the token that it needs.
}
```

```ts
import { MfaRequiredError } from "@chabi/sdk";
import { ConfidentialClient } from "@chabi/sdk/server";

const chabi = new ConfidentialClient({ baseUrl: "https://id.example.com", clientId: "app_...", clientSecret });
try {
  const tokens = await chabi.login({ email, password });
} catch (error) {
  if (!(error instanceof MfaRequiredError)) throw error;
  // Ask the user for a code, then: chabi.loginMfa({ mfaToken: error.mfaToken, mfaCode })
}
```

```python
from chabi import MfaEnrollmentRequiredError, MfaRequiredError
from chabi.client import ConfidentialClient

client = ConfidentialClient("https://id.example.com", client_id, client_secret)
try:
    tokens = client.login(email, password)
except MfaRequiredError as need:
    tokens = client.login_mfa(need.mfa_token, mfa_code)
except MfaEnrollmentRequiredError as need:  # the tenant requires MFA: set it up first
    setup = client.begin_mfa_enrollment(need.enrollment_token)  # show setup.otpauth_uri
    tokens = client.login_mfa(enrollment_token=need.enrollment_token, mfa_code=first_code)
tokens = client.refresh(tokens.refresh_token)  # each refresh token works once
client.logout(tokens.refresh_token)
```

Protecting an endpoint (step 6):

```go
verifier, err := chabi.NewVerifier(chabi.VerifierConfig{
	Issuer: "https://id.example.com", Audience: []string{"app_..."},
})
// ... It answers 401, 403 or 503 itself; the handler reads chabi.ClaimsFrom(r.Context()).
mux.Handle("GET /notes", verifier.Middleware(verifier.RequirePermissions("notes:read")(listNotes)))
```

```ts
import { createVerifier } from "@chabi/sdk/verify";

const verifier = createVerifier({ issuer: "https://id.example.com", audience: "app_..." });

// In a request handler. Each error has the status to answer with: 401, 403 or 503.
const claims = await verifier.authenticate(request.headers.get("authorization"));
claims.requirePermissions("notes:read");
const author = claims.email;
```

```python
from chabi import ForbiddenError, KeysUnavailableError, TokenError
from chabi.verify import Verifier

verifier = Verifier("https://id.example.com", client_id)  # one for the process
try:
    claims = verifier.authenticate(authorization_header)
    claims.require_permissions("notes:read")
except (TokenError, ForbiddenError, KeysUnavailableError) as error:
    status, code = error.status, error.code  # 401, 403 or 503
```

[Invitations](authentication.md#invitations) (new, not independently reviewed) have these methods:

| | Go | TypeScript | Python |
|---|---|---|---|
| For the person's page, on every client | `InspectInvitation`, `AcceptInvitation` | `inspectInvitation`, `acceptInvitation` | `inspect_invitation`, `accept_invitation` |
| For administrators, on `ConfidentialClient` only (in Python also on `AsyncConfidentialClient`) | `CreateInvitation`, `GetInvitation`, `ListInvitations`, `ResendInvitation`, `RevokeInvitation` | `createInvitation`, `getInvitation`, `listInvitations`, `resendInvitation`, `revokeInvitation` | `create_invitation`, `get_invitation`, `list_invitations`, `resend_invitation`, `revoke_invitation` |

The methods for administrators take an administrator's access token or the root key, and do not send the
client secret. `acceptInvitation` of the experimental
[OPAQUE package](../sdk/typescript/opaque/README.md) accepts without sending the password. The READMEs of
the SDKs have the details.

## Step 5: sign-in

Your backend exposes its own `/login` and forwards to Chabi with its credentials:

```http
POST /api/v1/auth/login HTTP/1.1
Host: id.example.com
Authorization: Basic base64(client_id:client_secret)
Content-Type: application/json

{"email": "ada@example.com", "password": "correct horse battery"}
```

```json
{
  "data": {
    "access_token": "eyJhbGciOiJSUzUxMiIs…",
    "token_type": "Bearer",
    "expires_in": 900,
    "refresh_token": "chr_…",
    "refresh_expires_in": 2592000,
    "session_id": "c2a1…",
    "user": { "id": "8fa1…", "email": "ada@example.com", "name": "Ada", "email_verified": false }
  },
  "meta": { "request_id": "…" }
}
```

Client credentials may go in the JSON body (`client_id`, `client_secret`) instead of
the `Authorization` header.

Then:

- Give the **access token** to the client to send as `Authorization: Bearer …`. (If you sign in
  with a [DPoP proof](authentication.md#sender-constrained-tokens-dpop), whoever sends the token
  needs the same key.)
- Keep the **refresh token** somewhere safer than the access token — for a web app,
  an `HttpOnly`, `Secure`, `SameSite` cookie set by *your* backend is a good choice;
  for mobile, the platform keystore.
- When a request fails with an expired token, call `/api/v1/auth/refresh`, **store the
  new refresh token**, and retry. Never reuse a refresh token: see
  [reuse detection](authentication.md#refresh).

## Step 6: protect endpoints

On every request to a protected endpoint:

1. Read the token from `Authorization: Bearer <token>`. None → `401`.
2. Verify it:
   - algorithm is **RS512**, or whatever `CHABI_ACCESS_TOKEN_ALG` is (pin it; do not
     trust the token's own `alg`),
   - signature against the JWKS key with the token's `kid`,
   - `exp` in the future,
   - `iss` equals your issuer,
   - **`aud` equals your client ID**,
   - there is no `cnf` claim. A token with one is not a bearer token: refuse it, or check it as
     in [accepting tokens bound to a key](#accepting-tokens-bound-to-a-key).

   Any failure → `401`.

   To accept [machine tokens](authorization.md#verifying-a-machine-token) of other
   applications, a token with no `sid` whose `sub`, `client_id` and only `aud` are the same may
   also pass, but only if its `tid` is your tenant. Then every endpoint needs the check in
   step 3. A client-credentials token of your own application passes the list above; it has no
   user.
3. Check `permissions` or `roles` for what the endpoint needs. Missing → `403`.

Fetch `GET /.well-known/jwks.json` once and cache it (the response allows five
minutes). On an unknown `kid`, refetch — at most once every 30 seconds.

Use an established JWT library; do not write the verification yourself unless you have
to. Ones used in the examples:

| Language | Library | Note |
|---|---|---|
| Go | `github.com/rabbicse/chabi/src/guard` | No dependencies. Handles JWKS caching and rotation. Or `chabi.Verifier` of the Go SDK, from a checkout (not published yet), see [SDKs](#sdks-not-published-yet). |
| TypeScript / JavaScript | `jose` | `createRemoteJWKSet` + `jwtVerify` with `issuer`, `audience`, `algorithms`; or `@chabi/sdk/verify` from a checkout (not published), see [SDKs](#sdks-not-published-yet). |
| Python | `PyJWT[crypto]` | `PyJWKClient`; pass `algorithms=["RS512"]`, `audience`, `issuer`; or `chabi.verify` of the Python SDK from a checkout (not published), see [SDKs](#sdks-not-published-yet). |
| Java | Spring Security resource server (Nimbus) | Add an audience validator; it is not checked by default. |
| .NET | `Microsoft.AspNetCore.Authentication.JwtBearer` | Supply the JWKS keys yourself; lower `ClockSkew` from its 5-minute default. |
| PHP | `firebase/php-jwt` | Check `iss` and `aud` yourself; the library does not. |

> When verifying **access tokens**, configure the JWKS URL, issuer and audience
> explicitly, and reject tokens whose `token_use` claim is `id`: ID tokens are signed by
> the same keys. OpenID Connect and OAuth client libraries can discover Chabi through
> `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`.
> Both documents name the token revocation endpoint (`revocation_endpoint`,
> `/api/v1/oauth/revoke`) and the introspection endpoint (`introspection_endpoint`,
> `/api/v1/oauth/introspect`), which use the request and answer formats of RFC 7009 and
> RFC 7662. See [revoking a token](authentication.md#revoking-a-token) for what they do
> and where they differ.

### Accepting tokens bound to a key

New, not independently reviewed. A client can bind its tokens to a key with
[DPoP](authentication.md#sender-constrained-tokens-dpop). Such a token has the claim
`cnf.jkt`, and it must come with a proof made with that key. **Your service has to check the
proof. If it ignores `cnf`, a stolen bound token works there as a bearer token.**

JWT libraries generally verify the signature and the standard claims and leave `cnf` to you.
The example services that do not use `guard` ignore it too.

In any language, for a request with `Authorization: DPoP <token>` and one `DPoP` header:

1. Verify the access token as above.
2. If it has no `cnf`, it is a bearer token: accept it only under the `Bearer` scheme.
3. If it has one, refuse it under `Bearer`, and refuse a request that does not have exactly one
   `DPoP` header. Then verify the proof: `typ` is `dpop+jwt`, `alg` is `ES256`, `jwk` is a public
   P-256 key and the signature verifies with it, `htm` is the request's method, `htu` is the
   request's URL without its query, and `iat` is recent (`guard` takes 60 seconds back and 10
   seconds ahead).
4. The RFC 7638 SHA-256 thumbprint of the proof's key equals `cnf.jkt`.
5. The proof's `ath` equals the SHA-256 of the access token, in base64url without padding.
6. Remember `jti` together with the thumbprint until the proof is too old, and refuse a second
   use. Without this step, whoever copies a request can repeat it until then.

Answer a failure with `401` and `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256"`.

**With introspection** you still do steps 2 to 6. Chabi answers `active: true` for a bound token
and checks no proof. Compare the proof's key with `cnf.jkt` from the answer.

**In Go,** `guard.Middleware` and the Gin adapter do steps 1 to 5, and step 6 if you set
`DPoPReplay`:

```go
g, err := guard.New(guard.Config{
	Issuer:   "https://id.example.com",
	Audience: os.Getenv("CHABI_CLIENT_ID"),
	// The address that clients use for this service.
	DPoPURL: func(r *http.Request) string {
		return "https://api.example.com" + r.URL.EscapedPath()
	},
	// func(ctx context.Context, id string, expires time.Time) bool
	DPoPReplay: seen.FirstUse,
})
```

- **`DPoPURL`** is the URL a proof must name. A fixed public address, as above, is the safe
  choice. Set it when a proxy in front ends TLS, or when `guard` runs inside `http.StripPrefix`
  (then add the prefix back): otherwise good proofs are refused. **Never join `r.Host` to the
  path unchecked.** Over HTTP/2 it can hold a `/`, `?` or `#`, and a proof for one path then
  passes on another.
- **The default** is `https` for a TLS connection and `http` otherwise, then the `Host` header
  and the path. It takes only a plain host with an optional port, and refuses every proof for
  anything else, such as an empty port, an IPv6 zone or a host that is not ASCII.
- **`DPoPReplay`** has to record `id` and return `true`, or return `false` if it was recorded
  before, in one atomic step. It should return `false` when it cannot tell. `id` can be forgotten
  after `expires`. Several instances of a service need one shared record. **Without
  `DPoPReplay`, a proof can be used again until it is too old.**
- **`guard.Verify` refuses a bound token** with `ErrProofRequired`, because it does not see the
  request. If you call it yourself, call `VerifyRequest(r)` instead.
- A bearer token under the `DPoP` scheme is `invalid_dpop_proof` here; Chabi's own API answers
  `invalid_token`.

**The Go, Python and TypeScript [SDK](#sdks-not-published-yet) verifiers refuse every token
with `cnf`** (`invalid_token`), because they check no proof. Do not bind tokens that are meant
for a service that uses them.

## Browser-only and mobile applications

If there is no backend to hold a secret, register a **public** application and use the
[authorization code flow with PKCE](authentication.md#authorization-code-flow-with-pkce):
your app requests a one-time code from Chabi with the user's credentials and a PKCE
challenge, and exchanges the code for tokens. No client
secret is involved. This is the recommended setup for single-page and mobile apps.
There are complete mobile apps for [Android](../examples/kotlin/android),
[iOS](../examples/swift/ios) and [Flutter](../examples/dart/flutter).

```sh
curl -X POST localhost:8080/api/v1/tenants/$TENANT_ID/applications \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "web-app", "type": "public",
       "redirect_uris": ["https://app.example.com/callback"],
       "allowed_origins": ["https://app.example.com"]}'
```

`redirect_uris` lists the callback addresses a code may be issued for;
`allowed_origins` lets the page's JavaScript call the authorization and token
endpoints. For a native app, use a claimed `https`
link or a private-use scheme such as `com.example.app:/callback`.

A public application can also call the direct login endpoint with only its
`client_id`, if you prefer your own login form:

```js
const res = await fetch("https://id.example.com/api/v1/auth/login", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ client_id: "app_…", email, password }),
});
```

Rules that follow from having no secret:

- **Never put a `client_secret` in frontend code, a mobile binary or a public
  repository.** Anything shipped to a user's device is public.
- Chabi enforces `allowed_origins` on the server for requests that carry an `Origin`
  header, and sets CORS headers only for those origins.
- A public application cannot introspect tokens or use the client-credentials grant.
- Tokens held in browser JavaScript are exposed to any XSS in the page. Prefer the
  backend-holds-the-refresh-token arrangement when you have a backend at all.

## Several applications, one identity

Register each application separately in the same tenant. A user registered through
one can sign in through any of them with the same password. Each application:

- has its own `client_id`, so its tokens have their own `aud` and are not accepted by
  the others;
- can have its own token lifetimes;
- gets its own sessions, visible and revocable individually.

If service A calls service B on a user's behalf, B must accept A's audience
explicitly, or A should authenticate to B as itself with a
[client-credentials token](authentication.md#service-to-service-tokens).

## Pulling the audit trail into a SIEM

New, not independently reviewed. Another system, such as a SIEM, can pull a tenant's audit
events oldest first, one JSON object per line, and come back for what is new:

```sh
curl -i "https://id.example.com/api/v1/tenants/$TENANT_ID/audit-events/export?limit=1000" \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY"
```

```
HTTP/1.1 200 OK
Content-Type: application/x-ndjson
Next-Cursor: eyJ2Ijox…

{"id":"…","type":"tenant.created","created_at":"2030-01-01T12:00:00.000Z","tenant_id":"…",…}
{"id":"…","type":"user.registered","created_at":"2030-01-01T12:00:04.120Z","tenant_id":"…",…}
```

The loop:

1. Ask for a page. Send the cursor you stored, or no `cursor` at all the first time (an
   empty one is refused).
2. Store every line.
3. **Only then** store `Next-Cursor`. If you stop between 2 and 3, the page comes again. The
   other way round, its lines would be lost.
4. If the page had as many lines as your `limit`, ask for the next one at once. If it had
   fewer, it is the last one for now: wait, then start again with the same cursor.

This script does that for a scheduler such as cron. Run one copy at a time. It keeps its
cursor in the current directory and puts each page in a file of its own in `pages/`, where
another program can pick it up:

```bash
#!/usr/bin/env bash
# Needs CHABI (the server's URL), TENANT_ID and TOKEN.
set -euo pipefail
limit=1000
n=0
mkdir -p pages
while :; do
  query=(--data-urlencode "limit=$limit")
  if [ -s cursor ]; then query+=(--data-urlencode "cursor=$(cat cursor)"); fi
  # A failed download or a full disk stops the script here, with nothing stored.
  curl -sS --fail -G "$CHABI/api/v1/tenants/$TENANT_ID/audit-events/export" \
    -H "Authorization: Bearer $TOKEN" "${query[@]}" -D headers -o page.part
  lines=$(wc -l < page.part)
  next=$(tr -d '\r' < headers | awk 'tolower($1) == "next-cursor:" { print $2 }')
  if [ "$lines" -gt 0 ] && [ -z "$next" ]; then echo "no Next-Cursor" >&2; exit 1; fi

  # Store the page first: under its final name it is always complete.
  if [ "$lines" -gt 0 ]; then
    n=$((n + 1))
    mv page.part "pages/$(date -u +%Y%m%dT%H%M%SZ)-$$-$(printf %05d "$n").jsonl"
  fi
  # Only then advance the cursor.
  if [ -n "$next" ]; then printf %s "$next" > cursor.part; mv cursor.part cursor; fi

  if [ "$lines" -lt "$limit" ]; then break; fi
done
```

What to know:

- **Drop duplicates by `id`.** The same event can come more than once: after a failure
  between steps 2 and 3, or when you read a time window again.
- **An event can be missed.** The export holds back the events of the last 10 seconds,
  because an event is stored a little after the time it carries. The difference between two
  Chabi instances' clocks and the time a write takes count together against those 10
  seconds. Instances with clocks more than 10 seconds apart can cause a missed event even
  when writes are fast. If that matters, read a window that you have already passed again,
  from time to time, with `from` and `to` and **without** your stored cursor. With a cursor,
  `from` cannot go back before it: you would get only what follows the cursor, with no
  error. If the window has more than one page, follow that read's own `Next-Cursor` with the
  same `from` and `to`, and keep your stored cursor as it is.
- **Changing `type` or `actor_id` needs a new start.** A cursor belongs to the tenant and to
  these two filters; anything else is `400 validation_failed`.
- **The credential** is the root admin key, which reaches every tenant, or the access token
  of an administrator of this tenant, which expires after minutes and has to be refreshed.
  There is none that can only read the audit trail, so keep it in your secret store.
- **The lines hold personal data:** user IDs, IP addresses and user agents.
- **On MySQL, every page sorts all the events left in its range**, so reading a long trail
  from the start costs more there than on the other databases. A `to` that limits the range
  makes the sort smaller. You may move it forward with the same cursor; a page shorter than
  `limit` then means the end of that window, not of the trail.

All parameters are in the [API conventions](api.md#audit-export). [GraphQL](graphql.md#conventions)
(`auditExport`) and [gRPC](grpc.md#auditservice) (`AuditService.ExportAuditEvents`) offer the
same read, with the cursor in the answer instead of a header.

## Receiving webhooks

New, off by default and not independently reviewed. Instead of
[pulling the audit trail](#pulling-the-audit-trail-into-a-siem), you can let Chabi post each event
to an HTTPS endpoint of yours. The operator turns it on with
[`CHABI_WEBHOOK_KEY`](configuration.md#webhooks). An administrator of the tenant then registers
the endpoint:

```sh
curl -s "https://id.example.com/api/v1/tenants/$TENANT_ID/webhooks" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"url":"https://hooks.example.com/chabi","event_types":["user.login.*","user.locked"]}'
```

The answer has the `webhook` and its signing `secret` (`whsec_…`). **The secret is not shown
again.** `POST …/webhooks/{id}/test` then sends an event of type `webhook.test`, and
`GET …/webhooks/{id}/deliveries` shows what came of it. All operations are in the
[API conventions](api.md#webhooks).

> **Warning: a server-wide endpoint receives the events of every tenant.** The root administrator
> registers one at `/api/v1/webhooks`. In GraphQL and gRPC the same happens when a client with the
> root admin key **leaves out** `tenantId` or `tenant_id`, with no error. Check that the tenant of
> the returned webhook is the one you meant.

### What arrives

```
POST /chabi HTTP/1.1
Content-Type: application/json
User-Agent: Chabi-Webhooks
Chabi-Event-Id: 5b0c…
Chabi-Event-Type: user.login.succeeded
Chabi-Delivery-Id: 9f2e…
Chabi-Delivery-Attempt: 1
Chabi-Signature: t=1893499200,v1=6d1f…

{"version":1,"delivery_id":"9f2e…","event":{"id":"5b0c…","type":"user.login.succeeded","created_at":"2030-01-01T12:00:00.000Z","tenant_id":"…",…}}
```

A body is at most 256 KiB. `event` is the same object as a line of the [audit export](api.md#audit-export). It holds personal
data: user IDs, IP addresses and user agents. The types are listed in
[the design](design/lld.md#11-audit-events), and new ones can be added, so ignore a type that you
do not know. An `event_types` filter is a type, a prefix such as `user.*`, or `*` for all. Events
about [groups](authorization.md#groups) start with `group.` and those about the declarations of
[user fields](user-fields.md#audit-events-and-webhooks) with `user_field.`, and those about
[invitations](authentication.md#audit-events-of-invitations) with `invitation.`, so neither `user.*` nor
`role.*` matches them. When the values of a user change, `user.updated` names the fields but has no
value: read the user to get it.

### What the receiver has to do

1. **Verify the signature** before anything else, over the body exactly as it arrived.
   `Chabi-Signature` has a Unix time `t` and one or more `v1`. Each `v1` is the hexadecimal
   HMAC-SHA256 of `<t>.<body>`, and the key is the whole secret as text, `whsec_` included. Accept
   the request if any `v1` is right. Compare in constant time.
2. **Refuse an old `t`,** more than 5 minutes from your clock. A captured request keeps its
   right signature, so only the time shows that it is old. Each attempt is signed anew.
3. **Drop duplicates by `event.id`.** The same event can arrive more than once. Take the ID from the
   body: the other `Chabi-` headers are not signed.
4. **Answer `2xx` fast, and finish the response.** An attempt has 10 seconds in all. Store the
   event, answer, and work on it afterwards. Anything but a `2xx` that ends in time counts as a
   failure, and so does a redirect.

These receivers use only the standard library. They listen on `127.0.0.1:9000`: put your HTTPS
proxy in front. In Go:

```go
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// verify reports whether a v1 of the header was made with secret, less than 5
// minutes from now.
func verify(secret, header string, body []byte) bool {
	var t string
	var signatures []string
	for _, part := range strings.Split(header, ",") {
		switch key, value, _ := strings.Cut(part, "="); key {
		case "t":
			t = value
		case "v1":
			signatures = append(signatures, value)
		}
	}
	unix, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return false
	}
	if age := time.Since(time.Unix(unix, 0)); age > 5*time.Minute || age < -5*time.Minute {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t + "."))
	mac.Write(body)
	want := []byte(hex.EncodeToString(mac.Sum(nil)))
	for _, s := range signatures {
		if hmac.Equal([]byte(s), want) { // constant time
			return true
		}
	}
	return false
}

// save stands for an insert into your database with the event ID as the unique
// key, which another job works through. It reports whether the event is new.
var (
	mu   sync.Mutex
	seen = map[string]bool{}
)

func save(id string, event json.RawMessage) (bool, error) {
	mu.Lock()
	defer mu.Unlock()
	if seen[id] {
		return false, nil
	}
	seen[id] = true
	return true, nil
}

func main() {
	secret := os.Getenv("WEBHOOK_SECRET")
	if secret == "" {
		log.Fatal("set WEBHOOK_SECRET")
	}
	http.HandleFunc("POST /chabi", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "cannot read the body", http.StatusBadRequest)
			return
		}
		if !verify(secret, r.Header.Get("Chabi-Signature"), body) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		var message struct{ Event json.RawMessage }
		var event struct{ ID, Type string }
		if json.Unmarshal(body, &message) != nil || json.Unmarshal(message.Event, &event) != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		isNew, err := save(event.ID, message.Event)
		if err != nil { // Chabi sends it again later
			http.Error(w, "cannot store the event", http.StatusInternalServerError)
			return
		}
		if isNew {
			log.Printf("new event %q %q", event.Type, event.ID)
		}
		w.WriteHeader(http.StatusNoContent) // for a duplicate too
	})
	log.Fatal(http.ListenAndServe("127.0.0.1:9000", nil))
}
```

In Python:

```python
import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ["WEBHOOK_SECRET"].encode()
if not SECRET:
    raise SystemExit("set WEBHOOK_SECRET")
lock = threading.Lock()
seen = set()


def verify(header, body):
    """Whether a v1 of the header was made with SECRET, less than 5 minutes from now."""
    parts = [part.partition("=") for part in header.split(",")]
    t = next((value for key, _, value in parts if key == "t"), "")
    try:
        if abs(time.time() - int(t)) > 300:
            return False
    except (ValueError, OverflowError):
        return False
    want = hmac.new(SECRET, t.encode() + b"." + body, hashlib.sha256).hexdigest().encode()
    # compare_digest takes the same time wherever the values differ.
    return any(key == "v1" and hmac.compare_digest(value.encode(), want) for key, _, value in parts)


def save(event):
    """Stands for an insert into your database with the event ID as the unique
    key, which another job works through. Returns whether the event is new."""
    with lock:
        if event["id"] in seen:
            return False
        seen.add(event["id"])
        return True


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not length.isdecimal() or int(length) > 1 << 20:
            return self.answer(400)
        body = self.rfile.read(int(length))
        if not verify(self.headers.get("Chabi-Signature", ""), body):
            return self.answer(401)
        event = json.loads(body)["event"]
        if save(event):
            print("new event", repr(event["type"]), repr(event["id"]), flush=True)
        self.answer(204)  # for a duplicate too

    def answer(self, status):
        self.send_response(status)
        self.end_headers()


ThreadingHTTPServer(("127.0.0.1", 9000), Receiver).serve_forever()
```

### What to know

- **An event can come twice, late, out of order, or not at all.** Order them by `created_at` if it
  matters. If you need every event, compare with the
  [audit export](#pulling-the-audit-trail-into-a-siem) from time to time.
  [security.md](security.md#webhooks) lists the ways an event can be missing.
- **Retries.** A failed delivery is tried 10 times in all. The waits are 1, 5 and 15 minutes, then
  1, 2, 4, 4, 6 and 6 hours, each up to a tenth longer: about 23 hours. Then it is `failed`.
- **An endpoint that only fails is disabled:** after at least 5 failures in a row, the first of
  them 24 hours ago or more. After a quiet time that can happen on **one** new failure. The
  webhook then has `disabled_reason` `failures`, and events are not kept for it. Repair the
  receiver, set `enabled` to `true`, and send the failed deliveries again.
- **Sending again** (`…/deliveries/{delivery_id}/redeliver`) keeps the event ID and the delivery ID,
  so a receiver that stored the event drops it.
- **Rotating the secret.** `POST …/rotate-secret` answers the new secret, and for 24 hours each
  request has a `v1` of the new and one of the old secret. Change the receiver in that time. **A
  second rotation drops the oldest secret at once.**
- **A new endpoint can get a few events from just before it was registered,** because an event is
  matched with the endpoints a moment after it is written.
- **The URL must be public.** `last_error` `dns` on a tenant's endpoint means that the name does
  not resolve, **or** that it leads to a private address. Chabi does not say which.

## Handling errors

Every error has this shape; branch on `error.code`, never on `message`:

```json
{ "error": { "code": "invalid_credentials", "message": "invalid email or password" },
  "meta": { "request_id": "5b0c…" } }
```

| Situation | What to do |
|---|---|
| `401 invalid_credentials` | Show a generic "wrong email or password". |
| `423 account_locked` | Tell the user to wait; `Retry-After` has the seconds. Offer password reset. |
| `401` from your own token check, token expired | Refresh once, then retry the request. |
| `401 invalid_refresh_token` / `refresh_token_reused` | The session is gone. Send the user to sign in. |
| `401 invalid_dpop_proof` | Only with [DPoP](authentication.md#when-a-proof-is-refused). Read `reason`, fix the cause and send a new proof; never the same one. |
| `403 forbidden` | The user lacks the permission. Do not retry. |
| `409 email_taken` | On registration: the account exists. Not returned when Chabi requires email verification; show "check your email" for every successful sign-up instead. |
| `400 invalid_verification_token` on an [invitation](authentication.md#invitations) | The link does not work, whatever the reason. Tell the person to ask for a new one. The SDKs name the code: `CodeInvalidVerificationToken` in Go, `Codes.invalidVerificationToken` in TypeScript, `Codes.INVALID_VERIFICATION_TOKEN` in Python. |
| `409 email_taken` on an invitation | The address has an account: send the person to sign in or to reset the password. Somebody else can have registered the address, so the person should reset the password [before an administrator gives the account any roles](authentication.md#the-page-that-the-link-opens). |
| `429 rate_limited` | Back off for `Retry-After` seconds. |
| `5xx` or no response | Chabi is unavailable. Local token verification keeps working with cached keys; sign-in does not. |

Log `meta.request_id` (also in the `X-Request-ID` response header) with your own
errors; it finds the matching line in Chabi's logs. You can send your own
`X-Request-ID` and Chabi will use it.

The full list of codes is in [api.md](api.md#error-codes).
