# The full-stack examples contract

Every stack under `examples/fullstack/` implements this document. A backend that follows
it passes `contract/verify.py`; a frontend that follows it passes the shared browser suite
(`e2e/contract.spec.ts`). The shared checks test what this document requires.

The words here are exact: paths, JSON member names, status codes, error codes, cookie
bytes, header values, labels and messages are copied, not paraphrased.

Contents: 1 Model · 2 Stacks, ports and settings · 3 Session cookie · 4 Rules every
backend implements · 5 Browser API (`/bff/*`) · 6 Bearer API (`/api/*`) · 7 Notes ·
8 Errors · 9 UI landmarks · 10 Chabi operations on three transports · 11 References

## 1. Model

```
Browser ──same origin──▶ frontend server (Next.js) or the backend itself
   │ cookie (sealed, httpOnly)          │ /bff/* forwarded unchanged
   ▼                                    ▼
 backend = BFF + notes resource server ──REST | GraphQL | gRPC──▶ Chabi
   ▲                                    └──HTTP: /.well-known/jwks.json (always)
 mobile app ── Authorization: Bearer ──▶ /api/*
```

- The **backend** is the backend-for-frontend (BFF) and the notes resource server. It
  holds the client secret of one confidential Chabi application, keeps each user's
  tokens in a sealed httpOnly cookie it issues, and calls Chabi through one interface
  with three implementations, chosen by `CHABI_TRANSPORT` at start.
- The **browser** only ever talks to its own origin and only `/bff/*` (plus pages and
  static files). It never sees a client secret, an access token, a refresh token or an
  MFA token: not in JavaScript, HTML, a URL, `localStorage` or a response body.
- **Mobile apps** (later) are public clients (authorization code + PKCE against Chabi)
  and call `/api/*` with their own access token.
- New stacks sign in with a password and, when the user has turned it on, an
  authenticator app (TOTP) or a recovery code. They have no social sign-in, security
  keys, passkeys or single sign-on screens.
- Notes live in the backend's memory. They exist to show authorization, not storage.

## 2. Stacks, ports and settings

### 2.1 Stacks and ports

| # | Stack id | Frontend | Backend (`backend` in `/bff/info`) | Browser origin (`APP_ORIGIN` default) | Backend `LISTEN_ADDR` default | `SESSION_COOKIE` default |
|---|---|---|---|---|---|---|
| 1 | `nextjs-go` | Next.js | `go` | `http://localhost:3000` | `127.0.0.1:9020` | `chabi-nextjs-go` |
| 2 | `nextjs-java` | Next.js (contract web) | `java` | `http://localhost:3001` | `127.0.0.1:9021` | `chabi-nextjs-java` |
| 3 | `nextjs-dotnet` | Next.js (contract web) | `dotnet` | `http://localhost:3002` | `127.0.0.1:9022` | `chabi-nextjs-dotnet` |
| 4 | `nextjs-python` | Next.js (contract web) | `python` | `http://localhost:3003` | `127.0.0.1:9023` | `chabi-nextjs-python` |
| 5 | `vite-go` | React + Vite, built files served by the backend | `go` | `http://localhost:3004` | `127.0.0.1:3004` | `chabi-vite-go` |
| 6 | `angular-go` | Angular, built files served by the backend | `go` | `http://localhost:3005` | `127.0.0.1:3005` | `chabi-angular-go` |
| 7 | `go-htmx` | `html/template` + htmx, rendered by the backend | `go` | `http://localhost:3006` | `127.0.0.1:3006` | `chabi-go-htmx` |

- Next.js stacks: Next.js listens on the browser port and rewrites `/bff/:path*` to
  `BFF_URL` (§2.3). The backend port is never opened to browsers.
- Vite and Angular development servers (5173 and 4200) proxy `/bff` to the backend; in
  development set `APP_ORIGIN` to the dev server's origin, since the `Origin` check
  (§4.1) compares against it.
- Chabi: HTTP (REST, GraphQL, JWKS) on `8080`, gRPC on `9090` (`CHABI_GRPC_ADDR`).
- Stack 1 follows this contract once it moves to `nextjs-go/` (plan Task 17). Its extra
  screens (security keys, Google and GitHub sign-in, passkeys) stay REST only whatever
  `CHABI_TRANSPORT` says, and its README and badge say so.

### 2.2 Backend settings

Read from the environment at start (a `.env` file in the working directory may supply
them; the environment wins). A missing required setting or an invalid value stops the
backend at start with a message naming the setting (never its value).

| Setting | Default | Meaning |
|---|---|---|
| `CHABI_URL` | `http://localhost:8080` | Chabi's HTTP base URL, trailing `/` removed. REST is `CHABI_URL/api/v1/…`, GraphQL is `CHABI_URL/graphql`, the key set is `CHABI_URL/.well-known/jwks.json`. In tests it points at the witness. |
| `CHABI_ISSUER` | value of `CHABI_URL` | Chabi's `CHABI_ISSUER`, trailing `/` removed. Compared exactly with the `iss` claim. |
| `CHABI_ACCESS_TOKEN_ALG` | `RS512` | The one JWT algorithm accepted: `RS256`, `RS384` or `RS512`. Anything else stops the start. |
| `CHABI_CLIENT_ID` | required | Client ID of the confidential application the BFF signs users in through. |
| `CHABI_CLIENT_SECRET` | required | Its client secret. Server side only, never logged. |
| `CHABI_TRANSPORT` | `rest` | `rest`, `graphql` or `grpc`, lower case. Anything else stops the start. |
| `CHABI_GRPC_TARGET` | `127.0.0.1:9090` | `host:port` of Chabi's gRPC listener. Used only with `grpc`. Plaintext HTTP/2 (Chabi's listener has no TLS; TLS is a proxy's job), so keep it on loopback or a private network. |
| `API_AUDIENCES` | value of `CHABI_CLIENT_ID` | Comma-separated client IDs whose access tokens `/api/*` accepts (§4.3). Spaces around entries are trimmed, empty entries dropped. An empty list or an entry `*` stops the start. |
| `APP_ORIGIN` | per stack (§2.1) | The browser origin, `scheme://host[:port]`, no path. A value with a path, query or fragment stops the start. `https` turns on secure cookies (§3.1) and HSTS (§4.5). |
| `SESSION_SECRET` | required | At least 32 characters (counted as UTF-8 bytes). Key material for sealing (§3.2). Never logged. |
| `SESSION_COOKIE` | per stack (§2.1) | Base cookie name: 1 to 40 characters from `a-z`, `0-9` and `-`. Anything else stops the start. |
| `SESSION_REFRESH_LEEWAY_SECONDS` | `30` | Refresh when fewer seconds than this remain on the access token (§4.2). Integer 0 to 3600. |
| `LISTEN_ADDR` | per stack (§2.1) | `host:port` the backend listens on. |
| `WEB_DIST` | `vite-go`: `../web/dist`; `angular-go`: `../web/dist`; others: unset | Directory of the built frontend the backend serves (§5.17). Ignored by stacks that do not serve files. |
| `TRUST_PROXY_HEADERS` | `false` | `true` or `false`. Whether the client address is taken from `X-Forwarded-For` (§4.4). |

### 2.3 Next.js web settings (stacks 1 to 4)

| Setting | Default | Meaning |
|---|---|---|
| `BFF_URL` | `http://127.0.0.1:902N` (the stack's backend address) | Where `/bff/:path*` is rewritten to. |

The Next.js server holds no secret: no `SESSION_SECRET`, no client secret, no token. It
never opens the cookie. If it renders pages on the server with session data, it calls
`BFF_URL` with the browser's `Cookie` header unchanged, never caches that response, and
passes any `Set-Cookie` back to the browser. No setting starts with `NEXT_PUBLIC_`.

### 2.4 Chabi and tenant set-up the stacks expect

- Chabi with `CHABI_MFA_KEY` (two-step sign-in), `CHABI_GRPC_ADDR=127.0.0.1:9090` (for
  `grpc`), GraphQL on (the default), and `CHABI_TRUST_PROXY_HEADERS=true` when browsers
  cannot reach Chabi directly (so the address the BFF forwards is used).
- `examples/setup.sh`: one tenant, one confidential application (`CHABI_CLIENT_ID`,
  `CHABI_CLIENT_SECRET`), one public application (`CHABI_PKCE_CLIENT_ID`, for the Bearer
  tests), permissions `notes:read` and `notes:write`, roles `reader` (`notes:read`) and
  `editor` (`notes:read`, `notes:write`). A `writer` role (`notes:read`, `notes:write`)
  is added by the configure step. New accounts have no role.

## 3. Session cookie

### 3.1 Names and attributes

Let `N` be `SESSION_COOKIE`, prefixed with `__Host-` when `APP_ORIGIN` is `https`.

| Cookie | Name | Max-Age when set | Payload |
|---|---|---|---|
| Session | `N` | `refresh_expires_in` of the sign-in or refresh that produced it (2 592 000 if Chabi sent none) | §3.3 session payload |
| MFA step | `N` + `-mfa` (so `__Host-…-mfa` on https) | `300` | §3.3 MFA payload |

Every `Set-Cookie` for these names carries exactly these attributes: `Path=/`,
`Max-Age=<seconds>`, `HttpOnly`, `SameSite=Lax`, and `Secure` when `APP_ORIGIN` is
`https`. Never `Domain`, never `Partitioned`. Attribute order and case are free; an
`Expires` attribute matching `Max-Age` may be added. Examples (http):

```
Set-Cookie: chabi-vite-go=<sealed>; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax
Set-Cookie: chabi-vite-go-mfa=<sealed>; Path=/; Max-Age=300; HttpOnly; SameSite=Lax
Set-Cookie: chabi-vite-go=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax
```

The last line is how a cookie is **cleared**: empty value, `Max-Age=0`, same attributes.

### 3.2 Sealing

```
key       = HKDF-SHA256(IKM  = UTF-8 bytes of SESSION_SECRET,
                        salt = 32 zero bytes,
                        info = "chabi-example session v1"   (session cookie)
                               "chabi-example mfa v1"       (MFA cookie),
                        L    = 32)
nonce     = 12 random bytes from a CSPRNG, new for every seal
sealed    = AES-256-GCM-Encrypt(key, nonce, plaintext = UTF-8 JSON payload,
                                additional data = ASCII bytes of the full cookie name,
                                tag length 16)          -> ciphertext ‖ tag
value     = base64url(nonce ‖ ciphertext ‖ tag), RFC 4648 §5, no padding
```

- The salt is written out as 32 zero bytes, which RFC 5869 makes equal to "no salt";
  libraries that refuse an empty HMAC key (Java's `SecretKeySpec`) need the explicit form.
- The additional data is the name the cookie is set under, prefix included:
  `chabi-vite-go`, `chabi-vite-go-mfa`, `__Host-chabi-vite-go`. A value sealed for one
  name does not open under another.
- **Opening** fails, and the cookie counts as absent, when: the value has a character
  outside `A-Z a-z 0-9 - _`, a `=`, or decodes to fewer than 29 bytes; the tag does not
  verify; the plaintext is not a JSON object; a required member is missing or of the
  wrong type; or (MFA cookie) `expires_at` has passed. A request whose cookie fails to
  open gets that cookie **cleared** on its response and is treated as signed out.
- Test vectors (`go run examples/fullstack/contract/tools/seal_vector.go`). With
  `SESSION_SECRET` = `0123456789abcdef0123456789abcdef` and nonce `000102030405060708090a0b`:

  | | Value |
  |---|---|
  | session key (hex) | `24d39f60f708e88e737e43929fa57625dd7273a99d5bb5e2f003483104a6a223` |
  | MFA key (hex) | `efc7666b2ca36e27ba1927631ce7a7c3ca3a1a02031b5b2c7e94df38d02114e6` |
  | `chabi-vite-go` sealing `{"access_token":"a","refresh_token":"r","expires_at":1700000000,"session_id":"s"}` | `AAECAwQFBgcICQoLTIA6TaaDoBQylQb0C-HkQ21XtL0YyDgF8h8DayDZnDNcPFmjGmVV_o7AUOlmJTtCS47iHgHg3DW7Q5ArXdL00MukAbjNFOOYRYmz83Ih-IWBTeJgHSU4A63KGXBEPOd4Dg` |
  | `chabi-vite-go-mfa` sealing `{"mfa_token":"m","expires_at":1700000300}` | `AAECAwQFBgcICQoLsilGDERInaRxr7CB1_cK6wKG5BJAXHFmR_XNnPjRkq4NfXFK1f-i9aYBQeNElGHUvx6JvUxXv4Ur` |

  Every backend has a unit test that opens both values (with the clock before
  `expires_at` for the MFA one) and fails to open each one under the other name.

### 3.3 Payloads

Session cookie:

```json
{"access_token": "<JWT>", "refresh_token": "<opaque>", "expires_at": 1700000000, "session_id": "<uuid>"}
```

`expires_at` is the access token's expiry in whole seconds since the epoch, computed when
the tokens arrive as `now + expires_in`. `session_id` is Chabi's session ID (the `sid`
claim). A Chabi answer that carries tokens with an empty or missing `session_id`, at
sign-in, sign-up, MFA sign-in or refresh, is an `upstream_error` (§8.2) and sets no cookie.
MFA cookie:

```json
{"mfa_token": "<opaque>", "expires_at": 1700000300}
```

`expires_at` is `now + min(300, expires_in)`, where `expires_in` is the lifetime Chabi sent
with `mfa_required` (300 if it is missing; a present value that is not a positive integer
is an `upstream_error`, §5.3). Writers may order members
freely; readers accept any JSON object and ignore unknown members.

### 3.4 Lifecycle

| Event | Session cookie | MFA cookie |
|---|---|---|
| Sign-in or sign-up signed in | set | cleared if the request carried one |
| Sign-in answered `mfa_required` | untouched | set |
| `/bff/signin/mfa` signed in | set | cleared |
| `/bff/signin/mfa` failed with `invalid_mfa_code` | untouched | untouched (the user may try another code) |
| `/bff/signin/mfa` failed with `invalid_mfa_token` or `account_locked`, or without an MFA cookie that opens | untouched | cleared |
| `/bff/signin/mfa` failed any other way (`rate_limited`, `chabi_unavailable`, …) | untouched | untouched |
| Refresh succeeded (§4.2) | set (new tokens) | untouched |
| Refresh refused (§4.2), or a user call to Chabi answered `invalid_token` or `unauthenticated` | cleared | untouched |
| `/bff/signout` | cleared | cleared |
| `DELETE /bff/sessions/{id}` with the caller's own session ID | cleared | untouched |
| A cookie fails to open (§3.2) | cleared if it was this one | cleared if it was this one |
| Signing keys cannot be fetched (§4.3 rule 2): `503 chabi_unavailable` | untouched | untouched |

A session that was revoked at Chabi (sign-out elsewhere, `DELETE /bff/sessions/{id}`, a
password change) is answered `401 invalid_token`, always that code, with the session cookie
cleared.

## 4. Rules every backend implements

### 4.1 Cross-site request check (CSRF)

For every request under `/bff/` whose method is not `GET` or `HEAD`, **before** routing,
reading the body or opening a cookie:

1. Exactly one `Origin` header must be present (two or more, even equal ones, are
   refused) and equal `APP_ORIGIN` exactly (byte for byte; `null`, a different scheme, host
   or port, a trailing `/` and look-alike hosts all fail).
2. The `Content-Type` media type must be `application/json` (case-insensitive; parameters
   such as `charset` are ignored). This holds for bodiless requests too (`DELETE`,
   `POST /bff/signout`): the frontend sends the header anyway.

Otherwise: `403` with code `forbidden_origin`, no cookie changes. The HTMX stack's own
HTML form routes (outside `/bff/`) check rule 1 and require
`application/x-www-form-urlencoded`; they are same-origin form posts.

`/api/*` has no CSRF check: it ignores cookies and needs a bearer token.

**Path spellings.** Every well-formed spelling of a state-changing route that is not the
exact route (percent-encoded letters such as `/%62ff/signin`, `;` parameters, empty or dot
segments, a trailing slash, case variants) must be answered by the app with `403`, `404`
or `405`, with no cookie, and never with a `2xx` or `3xx`; it never reaches sign-in. A
**malformed** request target (an invalid percent escape, an encoded `/` or `\`, a NUL,
`..` above the root, characters outside the request-target grammar) may instead get the
HTTP server's own `400` before the app runs, possibly without the app's security headers.
Either way it never reaches sign-in and never answers `2xx` or `3xx`.

**Exception, Next.js frontends only (stacks 1 to 4).** Next.js answers a request target with a
repeated slash (`//bff/signin`, `/bff//signin`) with its own `308` before any application
code runs; nothing inside Next.js (`proxy.ts`, `next.config.ts` rewrites, redirects or
`skipMiddlewareUrlNormalize`) can intercept it. Stack 1 has only Next.js, so it answers that
`308`; the web of stacks 2 to 4 answers `404` instead (see below), which the rule also allows. For those two spellings of `/bff/signin`, that
`308` is accepted when its `Location` is the same-origin canonical path (the slashes
collapsed, no query, no fragment) and it sets no cookie. `verify.py` checks exactly that, and
that a `POST` to the canonical path with the same foreign `Origin` (or `text/plain`) is still
`403 forbidden_origin`. Every other spelling, and every other frontend, keeps the never-`3xx` rule.
Next.js also resolves dot segments and percent-encoded dots (`/bff/./signin`, `/bff/%2e/notes`)
before `proxy.ts` or a rewrite sees the path, so the shared web of stacks 2 to 4 runs Next.js
behind a small Node server (`web/server.mjs`, `npm run start`) that reads the raw request
target and answers `404` for any non-canonical `/bff` spelling, repeated slashes and
backslashes included.

### 4.2 Refresh, single-flight

Before handling any `/bff` request that carries a session cookie which opens (all
endpoints in §5 marked "session", but not `/bff/signout`):

1. If `expires_at - now >= SESSION_REFRESH_LEEWAY_SECONDS`, use the cookie as it is.
2. Otherwise call **Refresh** (§10.4) with the cookie's refresh token, **merged**: the
   backend keeps a map from SHA-256(refresh token) to one in-flight or finished refresh.
   A request whose key is in the map waits for that refresh and takes its result instead
   of calling Chabi. One call per refresh token, however many requests arrive.
3. A successful result stays in the map for **10 seconds** after it completes, so
   requests that still carry the old cookie get the new tokens. A refused result stays
   for the same 10 seconds. A transient failure is removed at once.
4. Outcomes:
   - **Success:** the request continues with the new tokens, and its response sets the
     session cookie sealed from them (a fresh nonce per response is fine). An answer with
     an empty or missing `session_id` is an `upstream_error` and sets no cookie (§3.3).
   - **Refused** (Chabi answered `invalid_refresh_token`, `refresh_token_reused`,
     `invalid_client`, `account_disabled` or any other code with status 400, 401 or 403
     in §8.3): clear the session cookie and answer with Chabi's code and its §8.3 status.
     A session revoked at Chabi is answered `invalid_token` (§3.4), the code Chabi sends
     for a revoked session on a user call; refresh is not tried first when the access
     token is still valid.
   - **Not now** (`rate_limited`, `chabi_unavailable`, `upstream_error`): if the access
     token has not expired yet, continue with it; otherwise answer with that error and its
     status (§8.2, §8.3). The cookie is untouched either way.
5. `/bff/signout` and `DELETE /bff/sessions/{own id}` remove every map entry of that
   session ID, so a copy of the cookie cannot collect rotated tokens from memory.
   `/bff/signout` logs out with the newest refresh token it knows for the cookie (the
   map's successful result for the cookie's token, if there is one).

The map is per process. With several backend instances, use sticky sessions or a shared
store; the README says so. A unit test in every backend fires six concurrent requests at
an expiring session against a fake Chabi, asserts exactly one Refresh call and six
successes, and fails when the merging is removed.

### 4.3 Access-token verification

Used for the cookie's access token (expected audience: `CHABI_CLIENT_ID`) and for the
bearer token of `/api/*` (expected audience: any entry of `API_AUDIENCES`). In order:

1. A compact JWS with three base64url parts; the header's `alg` equals
   `CHABI_ACCESS_TOKEN_ALG` and its `kid` is a non-empty string.
2. The key is the JWKS entry with that `kid`, `kty` `RSA`, and an `alg` equal to the
   pinned algorithm. Key set from `CHABI_URL/.well-known/jwks.json`, over HTTP whatever the
   transport, cached 5 minutes; an unknown `kid` triggers a refetch at most once every
   30 seconds. When the key set cannot be fetched or read (no answer, a non-200 status, a
   body that is not a key set) and no cached key matches, the answer is `503
   chabi_unavailable` (§8.2) and the session cookie is **kept**: the token was not shown to
   be bad. (Java and .NET do this; the Go backend answers `401` and clears the cookie today
   and must be aligned.)
3. The RSASSA-PKCS1-v1_5 signature verifies with that key and the algorithm's hash.
4. `exp` is present (a token without `exp` is `invalid_token`) and `now < exp + 5 s`; `nbf`, when present, `nbf - 5 s <= now`.
5. `iss` equals `CHABI_ISSUER`.
6. `aud` (a string, or an array of strings) contains an expected audience.
7. `token_use` equals `access` (ID tokens carry `id` and are refused).
8. `sub` and `sid` are non-empty strings (only user tokens; client-credentials tokens
   have no `sid`).

Failure of 4 on a present `exp` is `token_expired`; any other failure is `invalid_token`; both `401`.
Roles and permissions for notes come from the verified claims `roles` and `permissions`.
Every backend has a test per rule that fails when the rule is removed.

### 4.4 Client address and user agent

The BFF tells Chabi who the browser is, on every call it makes for a browser request:

- Client address: with `TRUST_PROXY_HEADERS=true`, the right-most entry of the last
  `X-Forwarded-For` header line the backend received, if it parses as an IP address;
  otherwise the socket peer address. Sent as one `X-Forwarded-For: <address>` header
  (REST, GraphQL) or `x-forwarded-for` metadata entry (gRPC). Chabi uses it only with
  `CHABI_TRUST_PROXY_HEADERS=true`.
- User agent: the browser's `User-Agent`, cut to 512 bytes (the backend forwards at most
  512; Chabi itself keeps the first 256 of what it receives), as the `User-Agent` header
  (REST, GraphQL). **gRPC cannot carry it per call**: gRPC libraries own the `user-agent`
  header (grpc-go drops it from call metadata), so over gRPC Chabi records the channel's
  user agent. Set the channel's user agent to `chabi-example/<stack id>` where the library
  allows. The sessions list therefore shows the browser over REST and GraphQL and the
  gRPC client over gRPC; verify.py checks user agents only on REST and GraphQL.
- Next.js puts the socket address in `X-Forwarded-For` only when the browser sent none,
  so behind a bare Next.js the header is the browser's own choice. Set
  `TRUST_PROXY_HEADERS=true` only when a proxy in front overwrites it; locally and in
  tests the default (`false`) sends Next.js's address.
- Never forwarded to Chabi: the browser's `Cookie`, `Origin`, `Authorization` or any
  other header.

### 4.5 Response headers

On every backend response (`/bff`, `/api`, pages and static files the backend serves):

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

plus `; upgrade-insecure-requests` at the end of the policy and
`Strict-Transport-Security: max-age=63072000; includeSubDomains` when `APP_ORIGIN` is
`https`. `/bff` and `/api` responses also carry `Cache-Control: no-store`. No
`Access-Control-*` header anywhere.

**Exception for stacks whose backend serves HTML pages (go-htmx):** the HTML page responses send
`Referrer-Policy: same-origin` instead, because under `no-referrer` a browser sends
`Origin: null` on a plain form post (JavaScript off), which the §4.1 check must refuse;
`/bff`, `/api` and static files keep `no-referrer`. Pages also send `Cache-Control: no-store`.

Consequences for frontends: no inline `<script>`, no inline `style` attributes or
`<style>` elements, no `eval`. Next.js keeps its nonce-based policy (today's
`web/proxy.ts`, without `'wasm-unsafe-eval'`). Angular: component styles are injected at
run time as `<style>` elements, so the Angular stack keeps all CSS in the global
stylesheet and turns off critical-CSS inlining. htmx is configured with
`<meta name="htmx-config" content='{"includeIndicatorStyles":false,"allowEval":false,"allowScriptTags":false,"historyCacheSize":0}'>`.
`historyCacheSize: 0` stops htmx 2.0.11 from writing page snapshots to `sessionStorage` (pages can hold user data); Back
then fetches the page again from the server, and `historyEnabled` stays on.
One exception: htmx 2.0.11 always stores the current page path (with its query string, if the page has one) under the `sessionStorage` key `htmx-current-path-for-history`
(no user data: go-htmx puts only fixed codes such as `?notice=signed_out` in a query). The go-htmx browser test allows exactly that key, and checks on the dashboard that the stored value is a plain path with no query string or fragment; any other key or value fails.

### 4.6 Secrets and logs

Never logged, never in a URL, never in a response body: passwords, the client secret,
`SESSION_SECRET`, access, refresh and MFA tokens, cookie values, TOTP secrets, MFA and
recovery codes, `Authorization` headers. Bodies of `/bff` requests are not logged. The
exceptions are the two answers that exist to show the user their own secret once:
`POST /bff/mfa/totp` (the authenticator secret) and `POST /bff/mfa/totp/confirm` (the
recovery codes).

### 4.7 Transport honesty

With `CHABI_TRANSPORT=rest` the backend's HTTP requests to Chabi go only to
`/api/v1/*` and `/.well-known/jwks.json`; with `graphql` only to `/graphql` and
`/.well-known/jwks.json`; with `grpc` only to `/.well-known/jwks.json` over HTTP, the rest
over gRPC to `CHABI_GRPC_TARGET`. The witness (`contract/witness.py`) refuses anything
else, and verify.py fails on a refusal. `GET /bff/info` reports the transport in use.

### 4.8 Calls to Chabi

- Timeout 5 seconds per call, every transport. No redirects followed.
- Application credentials: `Authorization: Basic base64(CHABI_CLIENT_ID ":" CHABI_CLIENT_SECRET)`
  (standard base64 with padding, of the UTF-8 bytes, no form-encoding), as the HTTP header
  (REST, GraphQL) or the `authorization` metadata entry (gRPC). Never in request bodies or
  GraphQL arguments.
- User calls: `Authorization: Bearer <access token>` the same way. One call carries one
  or the other, never both.

## 5. Browser API (`/bff/*`)

JSON in, JSON out. Request bodies are JSON objects of at most 16 KiB (`413
payload_too_large` above that; `400 invalid_json` for a body that is not a JSON object);
unknown members are ignored; a missing string member counts as `""`; a member of the
wrong type is `400 validation_failed` with `details` naming it. Success bodies are below;
failures are §8. "Session" means: the session cookie must open (else `401
missing_session`), §4.2 runs first, and §4.3 verifies the access token (else the cookie
is cleared and `401` with its code).

### 5.1 `GET /bff/info`
No auth, no Chabi call. `200 {"stack": "vite-go", "backend": "go", "transport": "rest"}`:
`stack` from §2.1, `backend` one of `go`, `java`, `dotnet`, `python`, `transport` the
value of `CHABI_TRANSPORT`. Nothing else (no versions, no addresses).

### 5.2 `POST /bff/signup` `{"name", "email", "password"}`
Register (§10.1; `name` omitted when `""`), then Login (§10.2).
- Login succeeded: `201 {"status": "signed_in"}`, session cookie set.
- Register succeeded but Login failed with `invalid_credentials`, `email_not_verified`,
  `mfa_required` or `account_locked` (Chabi hides whether the address already had an
  account): `202 {"status": "check_email"}`, no cookie.
- Register failed, or Login failed otherwise: the error (§8).

### 5.3 `POST /bff/signin` `{"email", "password"}`
Login (§10.2).
- Success: `200 {"status": "signed_in"}`, session cookie set, MFA cookie cleared if sent.
- `mfa_required`: `200 {"status": "mfa_required"}`, MFA cookie set from the `mfa_token`.
  The token is never in the body. An `expires_in` that is present but not a positive integer (0, negative,
  non-numeric, an empty string, a fraction, non-ASCII digits) is an `upstream_error` (§8.2),
  with no MFA cookie set; a missing `expires_in` means 300 (§3.3).
- Otherwise the error, e.g. `401 invalid_credentials`, `423 account_locked`, `429 rate_limited`.

### 5.4 `POST /bff/signin/mfa` `{"code"}`
Needs the MFA cookie (missing or failing to open: `401 invalid_mfa_token`, cookie
cleared). LoginMFA (§10.3) with its `mfa_token` and `code` (an authenticator code or a
recovery code, sent as typed). Success: `200 {"status": "signed_in"}`; cookies per §3.4.

### 5.5 `POST /bff/signout`
No §4.2 refresh. If the session cookie opens: Logout (§10.5) with its refresh token
(§4.2 step 5); a Chabi failure is logged (without tokens) and ignored. Always `204`, both
cookies cleared, even without a cookie.

### 5.6 `GET /bff/me` — session
GetMe (§10.7). `200 {"sub", "email", "name", "roles": [...], "permissions": [...], "session_id"}`:
`sub` is the user ID, `email`, `name`, `roles` and `permissions` are Chabi's live values,
`session_id` is the cookie's.

### 5.7 `GET /bff/me/live` — session
Introspect (§10.6) of the cookie's access token. `active` false: cookie cleared,
`401 invalid_token`. Otherwise `200 {"active": true, "sub", "email", "roles", "permissions", "session_id"}`
from Chabi's answer (no `name`: introspection has none).

### 5.8 `GET /bff/sessions` — session
ListMySessions (§10.8). `200 {"items": [{"id", "ip", "user_agent", "created_at", "current"}]}`
in Chabi's order (newest first); `current` is `id == session_id` of the cookie;
`created_at` per §7.3.

### 5.9 `DELETE /bff/sessions/{id}` — session
`{id}` is 1 to 64 characters of `A-Z a-z 0-9 -` (else `404 not_found` without a Chabi
call). RevokeMySession (§10.9). `204`; for the caller's own session ID also §3.4 and §4.2
step 5. Chabi's `not_found` is `404 not_found`; Chabi answers it only for an ID it does not
have (or one of another user or tenant). A session that exists but is already revoked
is `204`.

### 5.10 `GET /bff/mfa` — session
GetMyMFA (§10.10). `200 {"enabled": false, "recovery_codes_left": 0}`.

### 5.11 `POST /bff/mfa/totp` `{"password"}` — session
BeginTOTP (§10.11). `200 {"secret", "otpauth_uri"}`. Errors include `401
invalid_credentials` (wrong password), `409 mfa_already_enabled`, `403 mfa_unavailable`.

### 5.12 `POST /bff/mfa/totp/confirm` `{"code"}` — session
ConfirmTOTP (§10.12). `200 {"recovery_codes": ["XXXX-XXXX-XXXX-XXXX", ...]}` (ten).
Chabi ends the user's other sessions; this one stays.

### 5.13 `GET /bff/notes` — session, permission `notes:read`
No Chabi call. `200 {"items": [note, ...]}` newest first, note per §7.1.

### 5.14 `POST /bff/notes` `{"text"}` — session, permission `notes:write`
No Chabi call. Text rules §7.2. `201` with the new note (§7.1).

### 5.15 `DELETE /bff/notes/{id}` — session, permission `notes:write`
No Chabi call. Unknown `{id}`: `404 not_found`. Not the author and no role `editor`:
`403 forbidden`. Otherwise `204`.

### 5.16 `GET /bff/reports` — session, role `editor`
No Chabi call. `200 {"notes": 3, "authors": [{"email": "ada@example.com", "count": 2}, ...]}`:
`notes` the number of notes, `authors` one entry per author email, sorted by `count`
descending, then `email` ascending.

### 5.17 Anything else
- An unknown path under `/bff/` or `/api/`: `404 not_found`; a known path with another
  method: `405 method_not_allowed` with an `Allow` header. Both in the §8.1 shape.
- Stacks 5 and 6: any other `GET` is a file from `WEB_DIST` when one exists at that path
  (no directory listings, no path escaping the directory), otherwise `index.html` when the
  last path segment has no `.`, otherwise `404`. `index.html` is sent with
  `Cache-Control: no-cache`.
- Other spellings of a known path (§4.1, "Path spellings"): `403`, `404` or `405`, never a redirect.
- Never build a URL from the `Host` header; redirects (HTMX stack) are paths on `APP_ORIGIN`.

## 6. Bearer API (`/api/*`)

For mobile apps and tests. `Authorization: Bearer <access token>` (scheme
case-insensitive), verified by §4.3 against `API_AUDIENCES`. Cookies are ignored (a request
with only a cookie is `401 missing_token`); no CSRF check; no CORS headers; no Chabi call
except fetching the key set. `401` answers carry
`WWW-Authenticate: Bearer error="<code>"`.

| Route | Needs | Answer |
|---|---|---|
| `GET /api/me` | a valid token | `200 {"sub", "email", "roles", "permissions", "session_id"}` from the claims (`session_id` is `sid`) |
| `GET /api/notes` | `notes:read` | as §5.13 |
| `POST /api/notes` `{"text"}` | `notes:write` | as §5.14 (`Content-Type: application/json` not required) |
| `DELETE /api/notes/{id}` | `notes:write` | as §5.15 |
| `GET /api/reports` | role `editor` | as §5.16 |

No `Authorization` header, or not `Bearer <token>`: `401 missing_token`. `/api` and `/bff`
share one note store.

## 7. Notes

### 7.1 A note

```json
{"id": "9f2c4e1a0b3d5c7e", "text": "Hello", "author": "ada@example.com", "created_at": "2026-12-09T10:11:12Z", "can_delete": true}
```

- `id`: 16 lower-case hex characters from 8 CSPRNG bytes.
- `author`: the author's `email` claim. The store also keeps the author's `sub`, which is
  not shown.
- `can_delete`: the viewer has `notes:write` and (is the author by `sub`, or has role `editor`).
- The store starts empty and lives in memory, per process.

### 7.2 Text

Stored and returned **exactly** as received (no trimming, no escaping; escaping is the
frontend's job). Valid when it has 1 to 500 Unicode code points (count code points, not
UTF-16 units: Java `codePointCount`, .NET runes), at least one that is not U+0020 or
U+000A, none in U+0000 to U+001F other than U+000A, no U+007F, no U+FFFD and no unpaired
surrogate. Otherwise `400 validation_failed` with `details: {"text": "must be 1 to 500 characters without control characters"}`.
(U+FFFD is refused because some JSON decoders turn an unpaired surrogate into it silently.)

### 7.3 Times

Every time the BFF returns is RFC 3339 in UTC with whole seconds and `Z`:
`2026-12-09T10:11:12Z`, whatever form the transport delivered (REST and GraphQL strings,
gRPC `Timestamp`).

## 8. Errors

### 8.1 Shape

Every `/bff` and `/api` failure:

```json
{"error": {"code": "invalid_credentials", "message": "invalid email or password"}}
```

`details` (an object of strings) is added **only** for `validation_failed`, and only with
the field names as keys (`email`, `password`, `name`, `text`, …). Never any other
`details`: Chabi's `mfa_required` details hold the MFA token. `message` is Chabi's text or
the backend's own; frontends never show it (§9.6). For `429` and `423`, when Chabi's
details had `retry_after_seconds`, the response carries `Retry-After: <that value>`.

### 8.2 Codes the backend adds

| Code | Status | When |
|---|---|---|
| `missing_session` | 401 | A "session" endpoint without a session cookie that opens |
| `missing_token` | 401 | `/api/*` without `Authorization: Bearer <token>` |
| `invalid_token` | 401 | §4.3 failed (not on a present `exp`; a missing `exp` counts here); introspection inactive (§5.7); a session revoked at Chabi (§3.4) |
| `token_expired` | 401 | §4.3 failed on `exp` |
| `invalid_mfa_token` | 401 | `/bff/signin/mfa` without an MFA cookie that opens (Chabi's code, reused) |
| `forbidden` | 403 | Missing permission or role, or not the author (§5.13 to §5.16, §6) |
| `forbidden_origin` | 403 | §4.1 |
| `not_found` | 404 | Unknown route, note or session ID format |
| `method_not_allowed` | 405 | Known path, other method |
| `invalid_json` | 400 | Body not a JSON object |
| `validation_failed` | 400 | A member of the wrong type; note text (§7.2) |
| `payload_too_large` | 413 | Body over 16 KiB |
| `chabi_unavailable` | 503 | No answer from Chabi: connection refused or reset, timeout, gRPC `UNAVAILABLE` or `DEADLINE_EXCEEDED` without Chabi's error detail, or HTTP 502/503/504 without Chabi's error body |
| `internal_error` | 500 | An unexpected failure in the backend itself. A JSON body in the §8.1 shape with a fixed message, never the exception text, a stack or a secret; logged without secrets. Chabi's own `internal_error` is not this: it is an `upstream_error` |
| `upstream_error` | 502 | Chabi answered but not in a shape §8.4 can read, or with a code not in §8.3 (including `internal_error` and `invalid_query`) |

### 8.3 Chabi's codes: passed through, status from this table

The status comes from this table **whatever the transport** (GraphQL and gRPC carry no
HTTP status), so the browser sees the same status and code from all three.

| Status | Codes |
|---|---|
| 400 | `validation_failed`, `invalid_json`, `invalid_input`, `invalid_request` |
| 401 | `invalid_client`, `invalid_credentials`, `invalid_token`, `unauthenticated`, `invalid_refresh_token`, `refresh_token_reused`, `invalid_mfa_token`, `invalid_mfa_code`, `recent_sign_in_required` |
| 403 | `forbidden`, `account_disabled`, `email_not_verified`, `mfa_unavailable`, `origin_not_allowed` |
| 404 | `not_found` |
| 409 | `email_taken`, `conflict`, `mfa_already_enabled`, `mfa_not_enabled`, `mfa_not_started`, `mfa_busy` |
| 413 | `payload_too_large` |
| 423 | `account_locked` |
| 429 | `rate_limited` |

`mfa_required` never reaches the browser as an error: §5.2 and §5.3 turn it into a status.
`invalid_client` means the BFF is misconfigured; it is passed through so the checks see it.

### 8.4 Reading an error from each transport

| Transport | Failure looks like | Code | Details (`mfa_token`, `expires_in`, `retry_after_seconds`, field names) |
|---|---|---|---|
| REST | HTTP status ≥ 400 with body `{"error": {"code", "message", "details"?}, "meta": {...}}` | `error.code` | `error.details` |
| GraphQL | HTTP 200 (or 400/405/413/415 before execution) with `"errors": [ … ]`; the field is `null` | `errors[0].extensions.code` | `errors[0].extensions.details` |
| gRPC | non-OK status with a `google.rpc.ErrorInfo` detail whose `domain` is `chabi` | `ErrorInfo.reason` | `ErrorInfo.metadata` (minus `request_id`) |

All detail values are strings. A GraphQL answer with no `errors` but a `null` field, or a
response that cannot be parsed, is `upstream_error`.

## 9. UI landmarks

The shared browser suite uses only these. Every page of every stack has them where
listed; styling and other copy are free within the palette.

### 9.1 Pages

| Path | Who | `h1` | Contents |
|---|---|---|---|
| `/` | anyone | `Chabi notes` | Links `Sign in` and `Create account` (signed out) or `Dashboard` (signed in) |
| `/signin` | signed out | `Sign in` | Inputs labelled `Email`, `Password`; button `Sign in`; link `Create account` |
| `/signin/mfa` | after `mfa_required` | `Two-step sign-in` | Input labelled `Code` (authenticator or recovery code); button `Sign in` |
| `/signup` | signed out | `Create an account` | Inputs labelled `Name`, `Email`, `Password`; button `Create account` |
| `/dashboard` | signed in | `Notes` | Name and email; `ul` labelled `Roles` and `ul` labelled `Permissions` (one `li` per name); with `notes:write`: textarea labelled `New note`, button `Add note`; `ul` labelled `Notes`, one `li` per note with its text, author and a `Delete` button when `can_delete` |
| `/sessions` | signed in | `Sessions` | `ul` labelled `Sessions`, one `li` per session with user agent, IP and time; the current one contains `This browser` and no button; the others an `End session` button |
| `/security` | signed in | `Security` | Text `Two-step sign-in is off` or `Two-step sign-in is on`; when on, `Recovery codes left: N`. When off: input labelled `Password`, button `Turn on`; then the secret in an element labelled `Authenticator secret`, input labelled `Code`, button `Confirm`; then `ul` labelled `Recovery codes` with ten `li` |
| `/reports` | signed in | `Reports` | Editor: text `Notes: N` and `ul` labelled `Authors`, one `li` per author reading `<email>: <count>`. Others: the alert `Only editors can see reports.` |

Signed-in pages show a navigation with links `Dashboard`, `Sessions`, `Security`,
`Reports` and a button `Sign out`. A signed-out visit to a signed-in page goes to
`/signin`; a signed-in visit to `/signin` or `/signup` goes to `/dashboard`. After
signing in the user lands on `/dashboard`; after `mfa_required` on `/signin/mfa`; after
signing out on `/signin` with the notice `You are signed out.`

Labels are exact accessible names (`<label for>` or `aria-label`); buttons are `<button>`
elements with exactly that text. Names are matched exactly, so no other control on the
same page has the same name (each note's `Delete` and each session's `End session` sit in
their own `li`).

### 9.2 Transport badge

Every page shows an element with `data-testid="transport"` whose text is exactly `REST`,
`GraphQL` or `gRPC`, from `GET /bff/info`.

### 9.3 Regions

Each page has one `role="status"` element for notices and one `role="alert"` element for
errors; both may be empty. The dashboard of a user without `notes:read` shows the alert
`No role yet: you cannot read notes.`

### 9.4 Palette

The blue tokens of `examples/fullstack/web/app/globals.css` (`--brand`, `--primary`,
`--primary-hover`, `--primary-soft`, `--primary-soft-ink`, `--link`, with the neutrals
`--page`, `--surface`, `--text`, `--muted`, `--line`). Errors and warnings use `--danger`,
`--danger-soft`, `--danger-ink` or the neutrals. No yellow, amber or orange anywhere.

### 9.5 Without JavaScript

The HTMX stack works with JavaScript off: forms post to the backend, which answers with a
`303` to a page path. htmx only improves it. Named exception (§4.6): the two answers that show
a one-time secret (`POST /security/totp`, `POST /security/totp/confirm`) are a `200` page with
`Cache-Control: no-store`, `HX-Replace-Url: /security` and `hx-history="false"` on the section that shows it, so the secret is
in no URL, history entry or `sessionStorage`.

### 9.6 Messages

Frontends map codes to these fixed texts and never show server text. In the alert region:

| Code | Text |
|---|---|
| `invalid_credentials` | `Wrong email or password.` |
| `invalid_mfa_code` | `That code did not work. Try another one.` |
| `invalid_mfa_token` | `The sign-in took too long. Sign in again.` |
| `account_locked` | `Too many attempts. Try again later.` |
| `rate_limited` | `Too many requests. Wait a moment and try again.` |
| `email_taken` | `An account with this email already exists.` |
| `email_not_verified` | `Verify your email address first.` |
| `account_disabled` | `This account is disabled.` |
| `validation_failed` with `password` | `Choose a longer, less common password.` |
| `validation_failed` with `email` | `Enter a valid email address.` |
| `validation_failed` with `name` | `Enter a shorter name.` |
| `validation_failed` with `text` | `A note is 1 to 500 characters.` |
| `validation_failed` otherwise | `Check the form and try again.` |
| `mfa_already_enabled` | `Two-step sign-in is already on.` |
| `mfa_not_started` | `The setup expired. Start again.` |
| `mfa_unavailable` | `Two-step sign-in is not available on this server.` |
| `mfa_busy` | `Something changed meanwhile. Try again.` |
| `forbidden` | `You do not have permission to do that.` |
| `forbidden_origin` | `This request was refused.` |
| `not_found` | `Not found.` |
| `chabi_unavailable` | `The sign-in service is unavailable. Try again later.` |
| anything else | `Something went wrong. Try again.` |

`missing_session`, `invalid_token`, `token_expired`, `invalid_refresh_token` and
`refresh_token_reused` on a signed-in page send the user to `/signin` with the notice
`Your session ended. Sign in again.` Notices in the status region: `You are signed out.`,
`Check your email to finish creating your account.` (signup `check_email`),
`Session ended.` (another session ended), `Two-step sign-in is on. Save these recovery codes now: they are shown once.`

## 10. Chabi operations on three transports

One interface per backend, one implementation per transport. Below, per operation: the
REST route and fields, the exact GraphQL document (sent as
`{"query": <document>, "operationName": <its name>, "variables": {...}}` to
`POST CHABI_URL/graphql` with `Content-Type: application/json`), and the gRPC method with
its request and response messages (package `chabi.v1`, generated from
`src/transport/grpc/proto/chabi/v1`, never copied). "App" means application credentials,
"user" the bearer access token (§4.8). The abstract `Tokens` result is
`{access_token, expires_in, refresh_token, refresh_expires_in, session_id}`.

### 10.1 Register (app) → nothing used

- REST: `POST /api/v1/auth/register` body `{"email", "password", "name"?}` → `201`.
- GraphQL:

```graphql
mutation Register($email: String!, $password: String!, $name: String) {
  register(email: $email, password: $password, name: $name) { id }
}
```

- gRPC: `chabi.v1.AuthService/Register`, `RegisterRequest{email, password, name}` →
  `RegisterResponse{user}` (unused).

### 10.2 Login (app) → `Tokens`, or `mfa_required` with `mfa_token` and `expires_in`

- REST: `POST /api/v1/auth/login` body `{"email", "password"}` → `200` `data.access_token`,
  `data.expires_in`, `data.refresh_token`, `data.refresh_expires_in`, `data.session_id`.
- GraphQL (tokens at `data.login.tokens`):

```graphql
mutation Login($email: String!, $password: String!) {
  login(email: $email, password: $password) {
    tokens { accessToken expiresIn refreshToken refreshExpiresIn sessionId }
  }
}
```

- gRPC: `chabi.v1.AuthService/Login`, `LoginRequest{email, password}` →
  `LoginResponse{tokens}`, `Tokens{access_token, expires_in, refresh_token, refresh_expires_in, session_id}`.
- `mfa_required`: REST `401`, GraphQL error, gRPC `UNAUTHENTICATED`; read per §8.4.

### 10.3 LoginMFA (app) → `Tokens`

- REST: `POST /api/v1/auth/login/mfa` body `{"mfa_token", "mfa_code"}` → `200` as §10.2.
- GraphQL (tokens at `data.loginMfa.tokens`):

```graphql
mutation LoginMfa($mfaToken: String!, $mfaCode: String!) {
  loginMfa(mfaToken: $mfaToken, mfaCode: $mfaCode) {
    tokens { accessToken expiresIn refreshToken refreshExpiresIn sessionId }
  }
}
```

- gRPC: `chabi.v1.AuthService/LoginMFA`, `LoginMFARequest{mfa_token, mfa_code}` →
  `LoginMFAResponse{tokens}`, `Tokens` as §10.2.

### 10.4 Refresh (app) → `Tokens`

- REST: `POST /api/v1/auth/refresh` body `{"refresh_token"}` → `200` `data.*` as §10.2
  (directly under `data`, no `user`).
- GraphQL (tokens at `data.refresh`):

```graphql
mutation Refresh($refreshToken: String!) {
  refresh(refreshToken: $refreshToken) { accessToken expiresIn refreshToken refreshExpiresIn sessionId }
}
```

- gRPC: `chabi.v1.AuthService/Refresh`, `RefreshRequest{refresh_token}` →
  `RefreshResponse{tokens}`, `Tokens` as §10.2.

### 10.5 Logout (app) → nothing

- REST: `POST /api/v1/auth/logout` body `{"refresh_token"}` → `204`.
- GraphQL (`data.logout` is `true`):

```graphql
mutation Logout($refreshToken: String!) {
  logout(refreshToken: $refreshToken)
}
```

- gRPC: `chabi.v1.AuthService/Logout`, `LogoutRequest{refresh_token}` → `LogoutResponse` (empty).

### 10.6 Introspect (app; the token is the argument) → `{active, sub, email, roles, permissions, session_id}`

- REST: `POST /api/v1/auth/introspect` body `{"token"}` → `200` `data.active`, `data.sub`,
  `data.email`, `data.roles`, `data.permissions`, `data.sid`.
- GraphQL (at `data.introspectToken`):

```graphql
query IntrospectToken($token: String!) {
  introspectToken(token: $token) { active subject email roles permissions sessionId }
}
```

- gRPC: `chabi.v1.AuthService/Introspect`, `IntrospectRequest{token}` →
  `IntrospectResponse{active, subject, email, roles, permissions, session_id}`.

### 10.7 GetMe (user) → `{sub, email, name, roles, permissions}`

- REST: `GET /api/v1/users/me` → `200` `data.id`, `data.email`, `data.name`, `data.roles`,
  `data.permissions` (a flat profile).
- GraphQL (at `data.me`; `sub` is `user.id`):

```graphql
query Me {
  me { user { id email name } roles permissions }
}
```

- gRPC: `chabi.v1.AccountService/GetMe`, `GetMeRequest` (empty) →
  `GetMeResponse{user, roles, permissions}`, `User{id, email, name}`.

### 10.8 ListMySessions (user) → `[{id, ip, user_agent, created_at}]`

- REST: `GET /api/v1/users/me/sessions?limit=100` → `200` `data` is an array of
  `{id, ip, user_agent, created_at, ...}`.
- GraphQL (at `data.mySessions.items`):

```graphql
query MySessions {
  mySessions(limit: 100) { items { id ip userAgent createdAt } }
}
```

- gRPC: `chabi.v1.AccountService/ListMySessions`, `ListMySessionsRequest{limit}` with
  `limit = 100` → `ListMySessionsResponse{sessions}`, `Session{id, ip, user_agent, created_at}`
  (`created_at` is a `google.protobuf.Timestamp`).

One page of up to 100 sessions; the examples do not page further.

### 10.9 RevokeMySession (user) → nothing

- REST: `DELETE /api/v1/users/me/sessions/{session_id}` (the ID path-escaped) → `204`.
- GraphQL (`data.revokeMySession` is `true`):

```graphql
mutation RevokeMySession($sessionId: ID!) {
  revokeMySession(sessionId: $sessionId)
}
```

- gRPC: `chabi.v1.AccountService/RevokeMySession`, `RevokeMySessionRequest{session_id}` →
  `RevokeMySessionResponse` (empty).

### 10.10 GetMyMFA (user) → `{enabled, recovery_codes_left}`

- REST: `GET /api/v1/users/me/mfa` → `200` `data.enabled`, `data.recovery_codes_left`.
- GraphQL (at `data.myMfa`):

```graphql
query MyMfa {
  myMfa { enabled recoveryCodesLeft }
}
```

- gRPC: `chabi.v1.AccountService/GetMyMFA`, `GetMyMFARequest` (empty) →
  `GetMyMFAResponse{enabled, recovery_codes_left}`.

### 10.11 BeginTOTP (user) → `{secret, otpauth_uri}`

- REST: `POST /api/v1/users/me/mfa/totp` body `{"password"}` → `200` `data.secret`,
  `data.otpauth_uri`.
- GraphQL (at `data.beginTotp`):

```graphql
mutation BeginTotp($password: String!) {
  beginTotp(password: $password) { secret otpauthUri }
}
```

- gRPC: `chabi.v1.AccountService/BeginTOTP`, `BeginTOTPRequest{password}` →
  `BeginTOTPResponse{secret, otpauth_uri}`.

### 10.12 ConfirmTOTP (user) → `recovery_codes`

- REST: `POST /api/v1/users/me/mfa/totp/confirm` body `{"mfa_code"}` → `200`
  `data.recovery_codes`.
- GraphQL (`data.confirmTotp` is the list):

```graphql
mutation ConfirmTotp($mfaCode: String!) {
  confirmTotp(mfaCode: $mfaCode)
}
```

- gRPC: `chabi.v1.AccountService/ConfirmTOTP`, `ConfirmTOTPRequest{mfa_code}` →
  `ConfirmTOTPResponse{recovery_codes}`.

### 10.13 Signing keys → JWKS

`GET CHABI_URL/.well-known/jwks.json` over HTTP on every transport (it is in neither
GraphQL nor gRPC). `{"keys": [{"kty": "RSA", "use": "sig", "alg", "kid", "n", "e"}]}`.

### 10.14 Summary

| Use | REST | GraphQL | gRPC | Credentials |
|---|---|---|---|---|
| Sign up | `POST /api/v1/auth/register` | `register` | `AuthService/Register` | app |
| Sign in | `POST /api/v1/auth/login` | `login` | `AuthService/Login` | app |
| MFA step | `POST /api/v1/auth/login/mfa` | `loginMfa` | `AuthService/LoginMFA` | app |
| Refresh | `POST /api/v1/auth/refresh` | `refresh` | `AuthService/Refresh` | app |
| Sign out | `POST /api/v1/auth/logout` | `logout` | `AuthService/Logout` | app |
| Live check | `POST /api/v1/auth/introspect` | `introspectToken` | `AuthService/Introspect` | app |
| Profile | `GET /api/v1/users/me` | `me` | `AccountService/GetMe` | user |
| Sessions | `GET /api/v1/users/me/sessions` | `mySessions` | `AccountService/ListMySessions` | user |
| End a session | `DELETE /api/v1/users/me/sessions/{session_id}` | `revokeMySession` | `AccountService/RevokeMySession` | user |
| MFA status | `GET /api/v1/users/me/mfa` | `myMfa` | `AccountService/GetMyMFA` | user |
| Turn on TOTP | `POST /api/v1/users/me/mfa/totp` | `beginTotp` | `AccountService/BeginTOTP` | user |
| Confirm TOTP | `POST /api/v1/users/me/mfa/totp/confirm` | `confirmTotp` | `AccountService/ConfirmTOTP` | user |
| Signing keys | `GET /.well-known/jwks.json` | HTTP | HTTP | none |

`contract/tools/check_documents.py` checks this section against a live Chabi (every
GraphQL document validates) and against `src/api/openapi.yaml` and the protos (every
route, method and field named here exists).

## 11. References

<!--
Checked against the repository at 23e8c4b. Paths are relative to the repository root.

REST (src/api/openapi.yaml)
  /.well-known/jwks.json 149; JWKS schema 3625
  /api/v1/auth/register 220 (201, data User; hides taken addresses with CHABI_REQUIRE_EMAIL_VERIFICATION 228-232)
  /api/v1/auth/login 265 (mfa_required + error.details.mfa_token/expires_in 277-282; data Tokens + user 310-315)
  /api/v1/auth/login/mfa 322 (mfa_token, mfa_code 361-364)
  /api/v1/auth/refresh 450 (refresh_token 469-471; data Tokens 480; reuse revokes 456-459)
  /api/v1/auth/logout 486 (refresh_token + client credentials, 204, 492-512)
  /api/v1/auth/introspect 516 (token 537-539; data Introspection 548)
  /api/v1/users/me 1310 (data Profile 1330)
  /api/v1/users/me/mfa 1460 (data MFAStatus 1474)
  /api/v1/users/me/mfa/totp 1478 (password 1498; data TOTPSetup 1507)
  /api/v1/users/me/mfa/totp/confirm 1515 (mfa_code 1533; data RecoveryCodes 1542)
  /api/v1/users/me/sessions 1880 (limit 1887; SessionList 3303: data is an array)
  /api/v1/users/me/sessions/{session_id} 1894 (DELETE, 204, 404)
  Error responses 3072-3146 (BadRequest, Unauthorized, Forbidden, NotFound, Conflict, MFAConflict, Locked, RateLimited)
  Error schema 3351; Tokens 3393; MFAStatus 3494; TOTPSetup 3578; RecoveryCodes 3585;
  AccessTokenClaims 3593 (documents no token_use: see src/jwt/jwt.go below); Introspection 3610 (sub, sid);
  User 3717; Profile 3730 (flat: User + roles + permissions); Session 3755 (ip, user_agent, created_at)

GraphQL (src/transport/graphql/schema.graphql)
  credentials from HTTP Basic or arguments, Basic wins 7-11; failed field null + extensions.code 13-15
  Query.introspectToken 37; Query.me 48; Query.myMfa 51; Query.mySessions 68
  Mutation.register 121; login 137; loginMfa 150; refresh 164; logout 171;
  beginTotp 261; confirmTotp 267 ([String!]); revokeMySession 310 (Boolean)
  type User 675; Profile 696; Session 735; Tokens 768; LoginResult 784; MfaStatus 815;
  TotpSetup 894; TokenIntrospection 903; SessionConnection 994
  Error shape: src/transport/graphql/errors.go 53-58 (code, request_id, details);
  an invalid document is code invalid_query, errors.go 13-16 and 40-47 (not GRAPHQL_VALIDATION_FAILED);
  POST only and Content-Type application/json: src/transport/graphql/handler.go 107, 112

gRPC (src/transport/grpc/proto/chabi/v1)
  auth.proto: AuthService 27; Basic in "authorization" metadata 13-22; mfa_required in error metadata 39-42;
    Register 30, Login 50, LoginMFA 59, Refresh 97, Logout 106, Introspect 112;
    RegisterRequest 133, RegisterResponse 143, LoginRequest 147, LoginResponse 159,
    LoginMFARequest 166, LoginMFAResponse 204, RefreshRequest 268, RefreshResponse 276,
    LogoutRequest 280, LogoutResponse 290, IntrospectRequest 292, IntrospectResponse 303
  account.proto: AccountService 20; Bearer metadata 13; GetMe 23, GetMyMFA 36, BeginTOTP 42,
    ConfirmTOTP 46, ListMySessions 99, RevokeMySession 103;
    GetMeRequest 123, GetMeResponse 125, GetMyMFARequest 156, GetMyMFAResponse 158,
    BeginTOTPRequest 167, BeginTOTPResponse 171, ConfirmTOTPRequest 180, ConfirmTOTPResponse 185,
    ListMySessionsRequest 301 (limit 303), ListMySessionsResponse 312 (sessions 313),
    RevokeMySessionRequest 320, RevokeMySessionResponse 324
  types.proto: User 91, Session 139, Tokens 209
  ErrorInfo domain "chabi", reason = code, metadata = details + request_id:
    src/transport/grpc/errors.go 15, 68-78
  x-forwarded-for metadata used, right-most entry: src/transport/grpc/interceptors.go 68-76
  user-agent read from the call's header: src/transport/grpc/caller.go 20;
    grpc-go treats user-agent as reserved and drops it from call metadata:
    google.golang.org/grpc@v1.85.0 internal/transport/http_util.go 96-114, http2_client.go 650-656

Chabi behaviour
  error kinds -> REST status: src/internal/httpapi/respond.go 59-81; Retry-After from
    details.retry_after_seconds 99-101; set by src/internal/access/access.go 120 and
    src/internal/service/mfa.go 475
  mfa_required details mfa_token, expires_in (and webauthn): src/internal/service/mfa.go 119-127
  error codes: src/internal/domain/errors.go 51-92
  access tokens carry token_use "access", aud = client_id, sid: src/internal/service/auth.go 502-507;
    token_use claim and values: src/jwt/jwt.go 85-88, 98-102
  revoked session -> invalid_token on user calls: src/internal/service/auth.go 660-712
  confidential applications ignore Origin: src/internal/service/auth.go 95-100
  gRPC listener off unless CHABI_GRPC_ADDR; GraphQL on by default: src/internal/config/config.go 187-189

Existing behaviour mirrored (examples/fullstack)
  sealed cookie (AES-256-GCM, HKDF, name as additional data): web/lib/session.ts 52-92
    (this contract changes the salt, info strings, byte layout and drops the "v1." prefix)
  refresh merging, remembered results, forgetting on sign-out: web/lib/refresh.ts 19-56
  MFA cookie, 5 minutes, own context: web/lib/mfa.ts 19-40
  Origin check and refresh before rendering: web/proxy.ts 19-48; CSP 71-91
  forwarded user agent and right-most X-Forwarded-For: web/lib/chabi.ts 31-43
  notes rules (permission, author or editor): api/main.go 80-128
  Next.js sets x-forwarded-for only when absent: next 16.4.6 dist/server/base-server.js 604
-->
