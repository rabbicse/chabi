# Angular + Go full-stack example

A notes app signed in with Chabi: an Angular single-page front end, served by a Go backend
that is also the backend-for-frontend (BFF) and the notes API. It is stack 6
(`angular-go`) of the full-stack examples; the rules every stack follows are in
[`../CONTRACT.md`](../CONTRACT.md). The backend in `api/` is a copy of the one in
[`../vite-go/api`](../vite-go/api); `contract/check-copies.sh` fails when they drift apart
(the module path, stack name and port are the only intended differences).

Sign-in is a password, plus an authenticator app (TOTP) or a recovery code when the user
has turned that on. Passkeys and single sign-on are not shown in this stack.

## How it fits together

```
browser ──same origin──▶ Go backend (127.0.0.1:3005)
                          ├─ /bff/*   JSON API for this page (sealed httpOnly cookie)
                          ├─ /api/*   notes API for bearer tokens (mobile apps)
                          └─ other GET: files from web/dist, else index.html
                                          │
                                          └──REST | GraphQL | gRPC──▶ Chabi
```

- `web/` is the Angular app (Angular 22, standalone components, signals, functional route
  guards, plain CSS). `npm run build` writes `web/dist/`, and the Go backend serves it
  (`WEB_DIST` points at that folder).
- The page only calls `/bff/*` on its own origin, through `HttpClient`
  (`provideHttpClient(withFetch())`, `web/src/app/app.service.ts`). There is no CORS and
  no second origin.
- The backend holds the client secret and the user's tokens. The tokens live in a sealed
  httpOnly cookie the page cannot read, so the JavaScript never sees an access token, a
  refresh token or an MFA token.
- The backend reaches Chabi over REST, GraphQL or gRPC, chosen by `CHABI_TRANSPORT`. The
  page shows which one in the badge in the top bar (`GET /bff/info`). gRPC is plaintext:
  use it only on loopback or a private network.
- Error texts come from a fixed table in `web/src/app/api.ts`. The page never shows text
  from the server.
- Pages are `/`, `/signin`, `/signin/mfa`, `/signup`, `/dashboard`, `/sessions`,
  `/security` and `/reports`. The Angular router handles them, with guards that send a
  signed-out visitor to `/signin` and a signed-in one away from the sign-in pages. The
  backend answers any path without a dot with `index.html`.

## Why Angular's XSRF support is not used

`HttpClient` can copy an `XSRF-TOKEN` cookie into a header. This app has no such cookie
and switches that support off (`withNoXsrfProtection()` in `app.config.ts`). The CSRF
defence is the backend's: every write must carry exactly one `Origin` header equal to
`APP_ORIGIN` and a JSON content type, and the session cookie is `SameSite=Lax`
(contract section 4.1). A cross-site form cannot send either.

The page uses no inline styles or scripts (`optimization.styles.inlineCritical` is
`false` in `angular.json`), because the backend's Content-Security-Policy allows only
files from its own origin.

## Ports and settings

| What | Where |
|---|---|
| Backend and built front end | `http://localhost:3005` (`LISTEN_ADDR` `127.0.0.1:3005`) |
| `ng serve` | `http://localhost:4200`, forwards `/bff` to `127.0.0.1:3005` (`web/proxy.conf.json`) |
| Chabi | HTTP `8080`, gRPC `9090` |

The backend reads its settings from the environment (`CHABI_URL`, `CHABI_CLIENT_ID`,
`CHABI_CLIENT_SECRET`, `CHABI_TRANSPORT`, `APP_ORIGIN`, `WEB_DIST`, ...). The full list
and defaults are in section 2.2 of the contract. `api/configure.sh` writes `api/.env`
from the settings `examples/setup.sh` produced. The front end has no settings and needs
no `.env` file; nothing in it is secret.

### Choosing the transport

`CHABI_TRANSPORT` is `rest` (the default), `graphql` or `grpc`; any other value stops the
backend at start. The three clients live in `chabi/` (`rest.go`, `graphql.go` with the
documents in `graphql/`, `grpc.go`) behind one interface, and give the browser the same
status and error code whichever is in use.

- `rest` calls `CHABI_URL/api/v1/...`; `graphql` posts to `CHABI_URL/graphql`.
- `grpc` dials `CHABI_GRPC_TARGET` (default `127.0.0.1:9090`, Chabi's
  `CHABI_GRPC_ADDR`). **The gRPC channel is plaintext HTTP/2**: Chabi's gRPC listener has
  no TLS, and the client secret and the users' tokens travel in its metadata. Use it only
  on loopback or a private network you control; anything else needs a TLS-terminating
  proxy in front of Chabi and a client built for it.
- Over gRPC, Chabi records the channel's user agent (`chabi-example/angular-go ...`) for new
  sessions, not the browser's, so the Sessions page shows that instead.
- The signing keys come from `CHABI_URL/.well-known/jwks.json` over HTTP on every
  transport.

## Files that matter

| What | Where |
|---|---|
| Browser API, session cookie | `api/bff.go`, `api/session.go`, `api/refresh.go` |
| Token check and notes API | `api/resource.go`, `api/notes.go` |
| The three Chabi clients | `api/chabi/` (`rest.go`, `graphql.go`, `grpc.go`, `select.go`) |
| Serving `web/dist` | `api/static.go` |
| Angular app | `web/src/app/` (`routes.ts`, `app.service.ts`, `api.ts`, `pages/`) |

## Versions pinned

Go 1.27, grpc-go 1.85.0, protobuf-go 1.36.12 (`api/go.mod`); Angular 22.3.4, Angular CLI
22.3.2, RxJS 7.8.2, TypeScript 6.0.3 (`web/package.json`).

## Build and run

```sh
cd examples/fullstack/angular-go/web
npm ci
npm run typecheck
npm run build        # writes dist/
cd ../api
./configure.sh       # after examples/setup.sh
go run .
```

Then open `http://localhost:3005`.

## Tests

```sh
cd examples/fullstack/angular-go/api && go test -race ./...    # fake transports, no Chabi needed
cd ../web && npm run typecheck
```

`live_test.go` calls a real Chabi on all three transports when `CHABI_EXAMPLE_LIVE_URL`,
`CHABI_CLIENT_ID` and `CHABI_CLIENT_SECRET` (and `CHABI_EXAMPLE_LIVE_GRPC_TARGET`) are set; with
`CHABI_EXAMPLE_REQUIRE_LIVE=1` a missing Chabi is a failure, not a skip.

For front-end work, run the backend and then `npm start`, and open
`http://localhost:4200`. The backend checks the `Origin` header of every write request
against `APP_ORIGIN`, so start it with `APP_ORIGIN=http://localhost:4200` while you use
`ng serve`, or sign-in is refused with `forbidden_origin`.

## What not to do

- Do not put a client secret, a token or any credential in `web/`. Everything under
  `src/` ends up in the bundle, `environment` files included.
- Do not store tokens or session data in `localStorage`, `sessionStorage` or a cookie
  you set from JavaScript. The session is the backend's httpOnly cookie.
- Do not call Chabi or any other origin from the page. Go through `/bff/*`.
- Do not use `innerHTML`, `bypassSecurityTrust*` or show server-provided text. Note text
  is rendered with interpolation, so markup in a note is displayed, not run.
- Do not run several backend instances without sticky sessions or a shared store: the
  single-flight refresh map is in memory (CONTRACT.md 4.2).
- Do not use this as a production template without your own review: it is an example for
  Chabi, with notes kept in memory.
