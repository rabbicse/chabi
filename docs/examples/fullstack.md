# Full-stack examples: seven stacks, one contract

`examples/fullstack` holds a notes application built seven ways. Every stack signs users
in with Chabi and keeps their tokens away from the browser's JavaScript. Stacks 2 to 7
follow the same written contract, so you can compare them without guessing what is the
same; stack 1, the original example, has not moved to it yet (see below). Pick the one
closest to what you build.

This page explains the design and the choices. The rules themselves are in
[`CONTRACT.md`](../../examples/fullstack/CONTRACT.md); this page links to it instead of
repeating it. These are examples to learn from, not production templates: notes are kept in
memory and nothing here has had an independent security review.

## Why a backend for frontend (BFF)

A web app that signs in through Chabi gets an access token and a refresh token. If the
page's JavaScript holds them, one cross-site scripting bug hands them to an attacker. In
these examples a small server (the BFF) signs the user in with the application's client
secret, keeps the tokens inside a sealed httpOnly cookie, and answers the page with plain
JSON. The page never sees a token, and the client secret never leaves the server.

```
 Browser ── sealed httpOnly cookie ──▶ BFF (/bff/*, notes API /api/*) ──▶ Chabi
 (no tokens, no secret)                  holds the client secret,        REST | GraphQL | gRPC
                                         refreshes tokens, checks        keys: GET /.well-known/jwks.json
                                         permissions on every request
```

In stacks 2 to 4 the browser talks to Next.js, which rewrites `/bff/*` to the backend and
holds no secret. Their Next.js web is shared: it is the same in `nextjs-java`, `nextjs-dotnet`
and `nextjs-python` (only `stack.json` and `.env.example` differ), and each stack's
`configure.sh` writes `web/.env`. In stack 1 the Next.js server is itself the BFF: its `web/`
holds the client secret and the session key (`CHABI_CLIENT_SECRET`, `SESSION_SECRET`), so treat
that server's environment and logs as secret. In stacks 5 to 7 the backend itself serves the
page.

## The seven stacks

| # | Folder | Front end | Backend | Browser origin | Chabi transports |
|---|---|---|---|---|---|
| 1 | [`nextjs-go`](../../examples/fullstack) (today's `api/` and `web/`) | Next.js | Go | `localhost:3000` | REST |
| 2 | [`nextjs-java`](../../examples/fullstack/nextjs-java) | Next.js | Java 21, Spring Boot | `localhost:3001` | REST, GraphQL, gRPC |
| 3 | [`nextjs-dotnet`](../../examples/fullstack/nextjs-dotnet) | Next.js | .NET 10, ASP.NET Core | `localhost:3002` | REST, GraphQL, gRPC |
| 4 | [`nextjs-python`](../../examples/fullstack/nextjs-python) | Next.js | Python 3.12, FastAPI | `localhost:3003` | REST, GraphQL, gRPC |
| 5 | [`vite-go`](../../examples/fullstack/vite-go) | React + Vite single-page app | Go | `localhost:3004` | REST, GraphQL, gRPC |
| 6 | [`angular-go`](../../examples/fullstack/angular-go) | Angular | Go | `localhost:3005` | REST, GraphQL, gRPC |
| 7 | [`go-htmx`](../../examples/fullstack/go-htmx) | Server-rendered templates + htmx | Go | `localhost:3006` | REST, GraphQL, gRPC |

Stack 1 is the original example. It has not moved to the contract layout yet and keeps its
extra screens (security keys, Google and GitHub sign-in, passkeys, all new and not
independently reviewed), which are REST only. Stacks 2 to 7 are password sign-in, with an
authenticator app (TOTP) or recovery code when the user turned that on. Ports and settings are in [section 2 of the
contract](../../examples/fullstack/CONTRACT.md); each stack folder has a README; see it for
run steps and settings where given.

## Choosing a transport

Chabi serves the same operations over REST, GraphQL and gRPC. Where a stack supports more
than one, `CHABI_TRANSPORT` (`rest` by default, `graphql` or `grpc`) picks the one the
backend uses. The browser sees no difference: the page shows the transport in its top bar
(`GET /bff/info`), and the same error codes reach it on all three.

| | REST | GraphQL | gRPC |
|---|---|---|---|
| Endpoint | `CHABI_URL/api/v1/...` | `CHABI_URL/graphql` | `CHABI_GRPC_TARGET` (default `127.0.0.1:9090`) |
| Application credentials | `Authorization: Basic` header | `Authorization: Basic` header | `authorization` metadata entry |
| User credentials | `Authorization: Bearer` header | `Authorization: Bearer` header | `authorization` metadata entry |
| A failure looks like | HTTP status 400 or higher, body `{"error": {"code", ...}}` | HTTP 200 with an `errors` list, field `null`; code in `extensions.code` | non-OK status with a `google.rpc.ErrorInfo` detail; code in `reason` |
| Code you write | One small client per operation | One GraphQL document per operation | A client generated from Chabi's `.proto` files |
| Extra build step | None | None | Code generation (protoc or the language's plugin) at build time |
| Browser user agent on sessions | Forwarded | Forwarded | Not carried per call; Chabi records the channel's (`chabi-example/<stack>`) |

Things that do not change with the transport:

- **The signing keys are always fetched over HTTP** from `CHABI_URL/.well-known/jwks.json`.
  JWKS is not in GraphQL or gRPC.
- **Chabi's gRPC listener has no TLS.** The examples dial it in plaintext, and the client
  secret and users' tokens travel in the call metadata. Use gRPC only on loopback or a
  private network, or put a TLS-terminating proxy in front of Chabi and use a client built
  for it. REST and GraphQL can use `https` in `CHABI_URL` directly.
- **Every call to Chabi has a 5 second deadline**, on every transport.

Which to pick: REST is the least code and the easiest to debug with `curl`. GraphQL suits a
team that already uses it and wants the request and response shapes written down as
documents. gRPC suits a service that is already built around gRPC and generated clients,
and is willing to accept the build step and the plaintext limit above. The examples make no
performance claim for any of the three.

## Operation mapping

What each backend calls on Chabi. [Section 10 of the
contract](../../examples/fullstack/CONTRACT.md) gives the exact GraphQL document and gRPC
request message for each row.

| Use | REST | GraphQL | gRPC |
|---|---|---|---|
| Sign up | `POST /api/v1/auth/register` | `mutation register` | `AuthService.Register` |
| Sign in | `POST /api/v1/auth/login` | `mutation login` | `AuthService.Login` |
| Second step | `POST /api/v1/auth/login/mfa` | `mutation loginMfa` | `AuthService.LoginMFA` |
| Refresh | `POST /api/v1/auth/refresh` | `mutation refresh` | `AuthService.Refresh` |
| Sign out | `POST /api/v1/auth/logout` | `mutation logout` | `AuthService.Logout` |
| Live check | `POST /api/v1/auth/introspect` | `query introspectToken` | `AuthService.Introspect` |
| Profile | `GET /api/v1/users/me` | `query me` | `AccountService.GetMe` |
| Sessions | `GET /api/v1/users/me/sessions` | `query mySessions` | `AccountService.ListMySessions` |
| End a session | `DELETE /api/v1/users/me/sessions/{session_id}` | `mutation revokeMySession` | `AccountService.RevokeMySession` |
| Two-step status | `GET /api/v1/users/me/mfa` | `query myMfa` | `AccountService.GetMyMFA` |
| Start authenticator app | `POST /api/v1/users/me/mfa/totp` | `mutation beginTotp` | `AccountService.BeginTOTP` |
| Confirm it | `POST /api/v1/users/me/mfa/totp/confirm` | `mutation confirmTotp` | `AccountService.ConfirmTOTP` |
| Signing keys | `GET /.well-known/jwks.json` | HTTP, not in GraphQL | HTTP, not in gRPC |

## Security notes

- **No token in the browser.** The session is one sealed, httpOnly, SameSite cookie; the
  page cannot read it. The shared checks test this.
- **Cross-site request check.** In stacks 2 to 7, every write under `/bff/` checks that
  exactly one `Origin` header equals `APP_ORIGIN` and that the `Content-Type` is
  `application/json` (go-htmx's page forms: a form content type instead). Stack 1 checks
  only that the `Origin` equals the app's origin. During front-end development on a dev server, set `APP_ORIGIN` to the dev
  server's origin or sign-in is refused with `forbidden_origin`.
- **Tokens are verified, not trusted.** The `/api/*` routes check signature, issuer,
  audience and expiry against Chabi's published keys, then check permissions (`notes:read`,
  `notes:write`) or the `editor` role.
- **Refresh is single-flight.** Concurrent requests with an expiring token share one
  refresh, so Chabi's refresh-token reuse detection does not sign the user out.
- **Secrets stay out of logs.** The client secret, `SESSION_SECRET` and tokens are never
  logged.
- **Page text is data.** The pages render server-provided text as text, never as markup,
  and send a Content-Security-Policy.
- **Transports are checked, not assumed.** A witness proxy between the backend and Chabi
  records which endpoints were called, and the checks fail if a stack set to `rest` talks
  GraphQL or gRPC, or the reverse.

Not claimed: these examples have had no independent audit, and the notes store is
in memory. The sections of the contract on cookies (3), rules (4) and errors (8) are the
reference.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Sign-in says "Too many attempts" | Chabi limits sign-in attempts per client IP, and every request from a BFF comes from the BFF's address. Start Chabi with `CHABI_TRUST_PROXY_HEADERS=true` so the address the BFF forwards in `X-Forwarded-For` is used, and only when browsers cannot reach Chabi directly. Never turn it on when they can. |
| Signed in on one stack, signed out on another | Cookies are per host, not per port. Each stack has its own cookie name (`SESSION_COOKIE`, for example `chabi-vite-go`) so they do not collide on `localhost`; if you changed it, keep the names distinct. |
| `forbidden_origin` on sign-in | `APP_ORIGIN` does not match the address in the browser. Use `http://localhost:PORT`, not `127.0.0.1`, and set it to the dev server's origin in development. |
| gRPC stack fails to start or every call times out | `CHABI_GRPC_TARGET` must reach Chabi's gRPC port (9090). Start Chabi with `CHABI_GRPC_ADDR=127.0.0.1:9090`. The channel is plaintext; a TLS proxy on that port will not work with these clients. |
| Dashboard says "No role yet" | New accounts have no role. Run `examples/fullstack/grant-role.sh you@example.com writer` (any stack; the configure steps only create the role), then sign out and in again. |
| `CHABI_CLIENT_ID is not set` | Run `examples/setup.sh`, then the stack's `configure.sh`. |
| Several backend instances sign users out | The refresh map is in memory. Use sticky sessions or one instance. |

## Running the checks

All of these start servers and write `.env` files, so run them in a throwaway container or
on a test machine, not on a machine you use.

```sh
# One stack on one transport: Chabi, a witness, the stack, then the shared checks
examples/fullstack/contract/run-stack.sh vite-go grpc
python3 examples/fullstack/contract/verify.py --base http://127.0.0.1:3004 \
    --stack vite-go --transport grpc --witness http://127.0.0.1:8090
examples/fullstack/contract/run-stack.sh stop

# Every stack on each transport stacks.json lists for it, with the browser suite (e2e/, Playwright)
examples/fullstack/contract/grid.sh
```

`contract/check-copies.sh` checks that the copies stay identical: the shared Next.js web in
stacks 2 to 4 (apart from `stack.json` and `.env.example`), the Go backends of `vite-go` and
`angular-go` (apart from the stack name and port), and the `chabi/` client package in every Go
stack. Unit tests live in each stack's folder.
