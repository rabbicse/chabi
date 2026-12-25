# API walkthrough

From nothing to an API that only signed-in users with the right permission can call,
using `curl`. It then covers apps that cannot keep a secret, and the same calls over
GraphQL and gRPC.

To run a complete web application instead, use the
[getting started guide](getting-started.md).

- [Steps 0 to 11](#step-0--prerequisites): from starting Chabi to signing out
- [Apps without a secret: authorization code with PKCE](#apps-without-a-secret-authorization-code-with-pkce)
- [One core, three APIs: REST, GraphQL, gRPC](#one-core-three-apis-rest-graphql-grpc)

This walk-through takes you from nothing to an API that only signed-in users with the
right permission can call. Every command was run against a real Chabi; the responses
shown are what it returned, shortened where marked with `…`.

## Step 0 — Prerequisites

| You need | For |
|---|---|
| Docker, **or** Go 1.27+ | Running Chabi |
| `curl` | Calling the API |
| `jq` | Capturing IDs from responses in the commands below (optional, but the steps assume it) |
| `openssl` | Generating secrets |

## Step 1 — Start Chabi

Pick one way to run it. All three listen on port `8080` (REST and GraphQL).

**Option A — Docker Compose, from this repository** (SQLite inside the container):

```sh
git clone https://github.com/rabbicse/chabi.git && cd chabi
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"      # root management credential; keep it secret
docker compose -f deploy/docker-compose.sqlite.yml up -d --build
```

This also publishes gRPC on port `9090`. For PostgreSQL use the root
`docker-compose.yml` instead.

**Option B — the published container image:**

```sh
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
docker run -d --name chabi -p 8080:8080 -p 9090:9090 \
  -e CHABI_ADMIN_KEY -v chabi-data:/data ghcr.io/rabbicse/chabi:latest
```

If `docker run` says *denied* or *unauthorized*, build the image from the source first
(a minute or two), then run the command again:

```sh
docker build -t ghcr.io/rabbicse/chabi:latest "https://github.com/rabbicse/chabi.git#master:src"
```

Images are published for each release. Check the
[release notes](https://github.com/rabbicse/chabi/releases) for what a tag contains:
features in this README that are newer than the latest release need option A or C.

**Option C — build the binary from source:**

```sh
git clone https://github.com/rabbicse/chabi.git && cd chabi
export CHABI_ADMIN_KEY="$(openssl rand -hex 32)"
make -C src build                                # writes src/bin/chabi
CHABI_GRPC_ADDR=:9090 ./src/bin/chabi serve    # SQLite in ./data; omit CHABI_GRPC_ADDR to leave gRPC off
```

On first start Chabi creates its database schema and its first signing key. Check
that it is ready:

```sh
curl http://localhost:8080/readyz
```
```json
{"database":"up","status":"ok","version":"v0.2.0"}
```

The rest of the guide uses this variable:

```sh
export CHABI=http://localhost:8080
```

## Step 2 — Create a tenant

A **tenant** is an isolated space with its own users, roles and applications —
typically one per customer organisation or per product. Tenants are created with the
root admin key.

```sh
curl -s -X POST $CHABI/api/v1/tenants \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"slug": "acme", "name": "Acme Inc."}' | tee tenant.json
export TENANT_ID=$(jq -r .data.id tenant.json)
```
```json
{"data":{"id":"1510aeaa-6e73-4c6b-8f81-5dbec3347d03","slug":"acme","name":"Acme Inc.","status":"active",
 "created_at":"2026-11-28T02:13:32.542Z","updated_at":"2026-11-28T02:13:32.542Z"},
 "meta":{"request_id":"bd339a29-0ac4-49ea-ad55-bcffa51bc100"}}
```

Every response has this shape: `data` on success or `error` on failure, and `meta`
with a request ID that also appears in Chabi's logs.

## Step 3 — Register your application

An **application** is anything that signs users in through Chabi. A server-side
application is **confidential**: it gets a client secret.

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/applications \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders-api", "type": "confidential"}' | tee app.json
export CLIENT_ID=$(jq -r .data.client_id app.json)
export CLIENT_SECRET=$(jq -r .data.client_secret app.json)
```
```json
{"data":{"id":"1bc24f5a-…","tenant_id":"1510aeaa-…","name":"orders-api","type":"confidential",
 "client_id":"app_bf32c006cf404d24964fcd21334e18a7","redirect_uris":[],"allowed_origins":[],
 "access_token_ttl_seconds":900,"refresh_token_ttl_seconds":2592000,"status":"active",…,
 "client_secret":"chs_dHt7YivsxWDrn6ZTHdxFBIexIsRyX_29lcSk8_lRuHE"},"meta":{…}}
```

> The client secret is shown **once**. Chabi stores only its hash. Keep it on your
> server; never put it in browser or mobile code. If it leaks, rotate it with
> `POST /api/v1/tenants/{tenant_id}/applications/{id}/rotate-secret`.

## Step 4 — Define permissions and roles

A **permission** is a capability your API checks, such as `orders:read`. A **role**
bundles permissions and is what you assign to users.

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/permissions \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders:read", "description": "View orders"}'
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/permissions \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders:write", "description": "Create and change orders"}'

curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/roles \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "clerk", "description": "Handles orders", "permissions": ["orders:read", "orders:write"]}' | tee role.json
export ROLE_ID=$(jq -r .data.id role.json)
```
```json
{"data":{"id":"d29a438e-1605-4b03-b05c-28b077f40acc","tenant_id":"1510aeaa-…","name":"clerk",
 "description":"Handles orders","permissions":["orders:read","orders:write"],…},"meta":{…}}
```

Every new tenant also has a `chabi-admin` role. A user holding it can manage that tenant
through the same API with their own access token, without the root admin key.

## Step 5 — Register a user

Your application's sign-up form sends the details to Chabi, authenticating with the
application's credentials (HTTP Basic here):

```sh
curl -s -X POST $CHABI/api/v1/auth/register -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"email": "ada@example.com", "password": "correct horse battery", "name": "Ada Lovelace"}' | tee user.json
export USER_ID=$(jq -r .data.id user.json)
```
```json
{"data":{"id":"96672c3e-a329-43fd-9066-1a8d807714da","tenant_id":"1510aeaa-…","email":"ada@example.com",
 "name":"Ada Lovelace","status":"active","email_verified":false,…},"meta":{…}}
```

The password is hashed with PBKDF2-SHA256 (600,000 iterations by default) and never
stored or logged in plain text.

## Step 6 — Give the user a role

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X PUT \
  $CHABI/api/v1/tenants/$TENANT_ID/users/$USER_ID/roles/$ROLE_ID \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY"
```
```
204
```

## Step 7 — Sign the user in

Your application's sign-in form sends the email and password to Chabi:

```sh
curl -s -X POST $CHABI/api/v1/auth/login -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"email": "ada@example.com", "password": "correct horse battery"}' | tee login.json
export ACCESS_TOKEN=$(jq -r .data.access_token login.json)
export REFRESH_TOKEN=$(jq -r .data.refresh_token login.json)
```
```json
{"data":{"access_token":"eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCIsImtpZCI6IjIwMjYxMTI4VDAyMTMxNVotcnM1MTIifQ.eyJpc3Mi…",
 "token_type":"Bearer","expires_in":900,"refresh_token":"chr_nXTtz5q00SVd6BEQz8qgNVPxsws0kpHkqUqC9lqQeA8",
 "refresh_expires_in":2592000,"session_id":"111640b1-80fb-40f9-a5e5-88aec588773b",
 "user":{"id":"96672c3e-…","email":"ada@example.com","name":"Ada Lovelace",…}},"meta":{…}}
```

The access token is a JWT. Its payload carries everything your API needs to decide:

```json
{"iss":"http://localhost:8080","sub":"96672c3e-a329-43fd-9066-1a8d807714da",
 "aud":"app_bf32c006cf404d24964fcd21334e18a7","exp":1795832912,"nbf":1795832012,"iat":1795832012,
 "jti":"5c73af2a-…","sid":"111640b1-…","tid":"1510aeaa-…","client_id":"app_bf32c006cf404d24964fcd21334e18a7",
 "email":"ada@example.com","roles":["clerk"],"permissions":["orders:read","orders:write"],"token_use":"access"}
```

A wrong password answers `401` with `"code":"invalid_credentials"` — the same answer
as an unknown email, so the response does not reveal which accounts exist. After five
consecutive failures the account is locked for 15 minutes.

## Step 8 — Protect your own API

Your service verifies the access token **itself** — signature, expiry, issuer,
audience — using Chabi's public keys from `/.well-known/jwks.json`, then checks the
permission. In Go, with the dependency-free [`guard`](../src/guard) package:

```go
g, err := guard.New(guard.Config{
    Issuer:   "http://localhost:8080",        // Chabi's CHABI_ISSUER
    Audience: os.Getenv("CHABI_CLIENT_ID"),  // accept only tokens issued to this application
})
if err != nil {
    log.Fatal(err)
}

mux.Handle("GET /orders",
    g.Middleware(guard.RequirePermission("orders:read")(http.HandlerFunc(listOrders))))
```

In any other language, use a standard JWT library and check five things: the
signature against the JWKS (RS512, or your `CHABI_ACCESS_TOKEN_ALG`), `exp`, `iss`, `aud` (your client ID) and
`token_use == "access"`. The [examples](../README.md#examples) show exactly that
for each language. To read the signed-in user's own profile from Chabi:

```sh
curl -s $CHABI/api/v1/users/me -H "Authorization: Bearer $ACCESS_TOKEN"
```
```json
{"data":{"id":"96672c3e-…","email":"ada@example.com","name":"Ada Lovelace","status":"active",…,
 "roles":["clerk"],"permissions":["orders:read","orders:write"]},"meta":{…}}
```

## Step 9 — Refresh the session

Access tokens are short-lived (15 minutes by default). Before one expires, exchange the
refresh token for a new pair:

```sh
curl -s -X POST $CHABI/api/v1/auth/refresh -u "$CLIENT_ID:$CLIENT_SECRET" \
  -H "Content-Type: application/json" -d "{\"refresh_token\": \"$REFRESH_TOKEN\"}" | tee refresh.json
```
```json
{"data":{"access_token":"eyJhbGciOiJSUzUxMiIs…","token_type":"Bearer","expires_in":900,
 "refresh_token":"chr_ySzMFJMNlxz_x8V2JwxKiDJFkeBOcfL-xf2r-MUI7_Q","refresh_expires_in":2591999,
 "session_id":"111640b1-80fb-40f9-a5e5-88aec588773b"},"meta":{…}}
```

**Store the new refresh token and discard the old one.** Each refresh token works
exactly once. Presenting a used one is treated as theft: Chabi revokes the whole
session.

```json
{"error":{"code":"refresh_token_reused","message":"refresh token was already used; the session has been revoked"},"meta":{…}}
```

Roles changed in step 6 appear in the next token, after the next refresh or sign-in.

## Step 10 — Sign out

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $CHABI/api/v1/auth/logout \
  -u "$CLIENT_ID:$CLIENT_SECRET" -H "Content-Type: application/json" \
  -d "{\"refresh_token\": \"$(jq -r .data.refresh_token refresh.json)\"}"
```
```
204
```

The session is revoked and its refresh token stops working. Access tokens already
issued stay valid until they expire, because services verify them offline; where
instant revocation matters, check them with `POST /api/v1/auth/introspect`.

## Step 11 — Where to go next

- A browser, mobile or desktop app that cannot keep a secret →
  [authorization code with PKCE](#apps-without-a-secret-authorization-code-with-pkce).
- The same steps over GraphQL or gRPC → [one core, three APIs](#one-core-three-apis-rest-graphql-grpc).
- Email verification, password reset, sessions, tenant administrators →
  [docs/authentication.md](authentication.md) and [docs/authorization.md](authorization.md).
- A runnable application in your language → [examples](../README.md#examples).

## Apps without a secret: authorization code with PKCE

Single-page, mobile and desktop apps cannot keep a client secret, because anyone can
read their code. They register as **public** applications and use the OAuth 2.0
authorization code flow with PKCE. With Chabi it is two API calls; nothing is
rendered and no browser is redirected.

**1. Register a public application** with the redirect URI the code will be bound to
(it is never visited; a private-use scheme makes that clear):

```sh
curl -s -X POST $CHABI/api/v1/tenants/$TENANT_ID/applications \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "orders-mobile", "type": "public", "redirect_uris": ["com.acme.orders:/callback"]}' | tee mobile.json
export MOBILE_CLIENT_ID=$(jq -r .data.client_id mobile.json)
```

A single-page app also lists its origin in `allowed_origins`, for example
`["https://app.acme.com"]`; Chabi refuses browser calls from any other origin.

**2. Create a code verifier and its challenge** in the app, fresh for every sign-in.
The verifier never leaves the app; only its SHA-256 is sent.

```sh
CODE_VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')
```

**3. Request an authorization code** with the user's credentials:

```sh
curl -s -X POST $CHABI/api/v1/oauth/authorize -H "Content-Type: application/json" -d "{
  \"client_id\": \"$MOBILE_CLIENT_ID\", \"redirect_uri\": \"com.acme.orders:/callback\",
  \"state\": \"xyzABC123\", \"scope\": \"openid email profile\",
  \"code_challenge\": \"$CODE_CHALLENGE\", \"code_challenge_method\": \"S256\",
  \"email\": \"ada@example.com\", \"password\": \"correct horse battery\"}" | tee authorize.json | jq
CODE=$(jq -r .data.code authorize.json)
```
```json
{
  "data": {
    "code": "chc_HUPCsrvSatuWlnqcXy7kcX5Y1gkA-stSAkIp_FtlVyU",
    "state": "xyzABC123",
    "redirect_uri": "com.acme.orders:/callback",
    "redirect_to": "com.acme.orders:/callback?code=chc_HUPCsrvSatuWlnqcXy7kcX5Y1gkA-stSAkIp_FtlVyU&iss=http%3A%2F%2Flocalhost%3A8080&state=xyzABC123",
    "expires_in": 60,
    "iss": "http://localhost:8080"
  },
  "meta": { "request_id": "0588e4c2-54fc-437f-9ec4-ede933f29202" }
}
```

Check that `state` is the value you sent and `iss` is your Chabi.

**4. Exchange the code within 60 seconds**, proving with the verifier that this app
started the flow:

```sh
curl -s $CHABI/api/v1/oauth/token \
  -d grant_type=authorization_code -d client_id=$MOBILE_CLIENT_ID \
  -d code=$CODE \
  -d redirect_uri=com.acme.orders:/callback -d code_verifier=$CODE_VERIFIER
```
```json
{"access_token":"eyJhbGciOiJSUzUxMiIs…","token_type":"Bearer","expires_in":900,"refresh_token":"chr_BJF_bp8R…",
 "id_token":"eyJhbGciOiJSUzI1NiIs…","scope":"openid email profile","session_id":"44210bdf-4c5d-4a51-8b10-6d81d0d55fe6"}
```

The token endpoint uses the standard OAuth 2.0 format, so OAuth libraries can redeem
codes and refresh tokens. A code works once; presenting it again is refused and revokes
the session it opened. The `id_token` (from the `openid` scope) states who signed in;
it is **not** an API credential, and Chabi refuses it wherever an access token is
expected.

Complete clients are in [`examples/golang/pkce`](../examples/golang/pkce) and the
[mobile examples](../examples/README.md#mobile-apps); the details
are in [docs/authentication.md](authentication.md#authorization-code-flow-with-pkce).

## One core, three APIs: REST, GraphQL, gRPC

Every operation of the REST API is also available over GraphQL and gRPC. All three run
on the same core, identify callers the same way, apply the same rate limits and return
the same error codes, so you can pick per client.

| | REST | GraphQL | gRPC |
|---|---|---|---|
| Endpoint | `http://host:8080/api/v1/…` | `POST http://host:8080/graphql` | `host:9090` (when `CHABI_GRPC_ADDR` is set) |
| Contract | [`api/openapi.yaml`](../src/api/openapi.yaml) | [`schema.graphql`](../src/transport/graphql/schema.graphql) | [`proto/chabi/v1`](../src/transport/grpc/proto/chabi/v1) |
| Credentials | `Authorization` header | `Authorization` header | `authorization` metadata |
| Error code | `error.code` | `errors[].extensions.code` | `ErrorInfo.reason` |
| Guide | [docs/api.md](api.md) | [docs/graphql.md](graphql.md) | [docs/grpc.md](grpc.md) |

**GraphQL** — the sign-in from step 7, then the user's profile:

```sh
curl -s $CHABI/graphql -u "$CLIENT_ID:$CLIENT_SECRET" -H 'Content-Type: application/json' \
  -d '{"query":"mutation { login(email: \"ada@example.com\", password: \"correct horse battery\") { tokens { accessToken expiresIn refreshToken } user { id email } } }"}' | tee graphql.json
ACCESS_TOKEN=$(jq -r .data.login.tokens.accessToken graphql.json)   # step 10 ended the earlier session
```
```json
{"data":{"login":{"tokens":{"accessToken":"eyJhbGciOiJSUzUxMiIs…","expiresIn":900,"refreshToken":"chr_…"},
 "user":{"id":"96672c3e-…","email":"ada@example.com"}}}}
```
```sh
curl -s $CHABI/graphql -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"query":"{ me { user { email name } roles permissions } }"}'
```
```json
{"data":{"me":{"user":{"email":"ada@example.com","name":"Ada Lovelace"},"roles":["clerk"],"permissions":["orders:read","orders:write"]}}}
```

Errors carry the REST code:

```json
{"errors":[{"message":"invalid email or password","path":["login"],
  "extensions":{"code":"invalid_credentials","request_id":"7466207c-3777-4286-a88a-1a08455b1e4f"}}],"data":{"login":null}}
```

**gRPC** — the same with the generated Go client. Clients in other languages are
generated from the same `.proto` files ([docs/grpc.md](grpc.md)).

```go
import (
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	chabipb "github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

conn, err := grpc.NewClient("localhost:9090", grpc.WithTransportCredentials(insecure.NewCredentials()))
// handle err; defer conn.Close()

auth := chabipb.NewAuthServiceClient(conn)
login, err := auth.Login(ctx, &chabipb.LoginRequest{
	ClientId: clientID, ClientSecret: clientSecret,
	Email: "ada@example.com", Password: "correct horse battery",
})
fmt.Println("expires_in:", login.GetTokens().GetExpiresIn(), "user:", login.GetUser().GetEmail())

authed := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+login.GetTokens().GetAccessToken())
me, err := chabipb.NewAccountServiceClient(conn).GetMe(authed, &chabipb.GetMeRequest{})
fmt.Println("roles:", me.GetRoles(), "permissions:", me.GetPermissions())

_, err = auth.Login(ctx, &chabipb.LoginRequest{ClientId: clientID, ClientSecret: clientSecret,
	Email: "ada@example.com", Password: "wrong"})
st := status.Convert(err)
for _, d := range st.Details() {
	if info, ok := d.(*errdetails.ErrorInfo); ok {
		fmt.Println(st.Code(), info.GetReason())
	}
}
```
```
expires_in: 900 user: ada@example.com
roles: [clerk] permissions: [orders:read orders:write]
Unauthenticated invalid_credentials
```

The gRPC listener is plaintext, like the HTTP one: in production, put both behind a
TLS-terminating proxy ([`deploy/`](../deploy) has nginx and Caddy examples for each).
