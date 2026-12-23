# Vite + Go full-stack example

A notes app signed in with Chabi: a React single-page front end built with Vite, served
by a Go backend that is also the backend-for-frontend (BFF) and the notes API. It is
stack 5 (`vite-go`) of the full-stack examples; the rules every stack follows are in
[`../CONTRACT.md`](../CONTRACT.md).

Sign-in is a password, plus an authenticator app (TOTP) or a recovery code when the user
has turned that on. Passkeys and single sign-on are not shown in this stack.

## How it fits together

```
browser ──same origin──▶ Go backend (127.0.0.1:3004)
                          ├─ /bff/*   JSON API for this page (sealed httpOnly cookie)
                          ├─ /api/*   notes API for bearer tokens (mobile apps)
                          └─ other GET: files from web/dist, else index.html
                                          │
                                          └──REST | GraphQL | gRPC──▶ Chabi
```

- `web/` is the React app (React 19, Vite, TypeScript, plain CSS). `npm run build`
  writes `web/dist/`, and the Go backend serves it (`WEB_DIST` points at that folder).
- The page only calls `/bff/*` on its own origin, with `fetch(..., { credentials:
  "same-origin" })` (`web/src/api.ts`). There is no CORS and no second origin.
- The backend holds the client secret and the user's tokens. The tokens live in a sealed
  httpOnly cookie the page cannot read, so the JavaScript never sees an access token, a
  refresh token or an MFA token.
- The backend reaches Chabi over REST, GraphQL or gRPC, chosen by `CHABI_TRANSPORT`. The
  page shows which one in the badge in the top bar (`GET /bff/info`).
- Error texts come from a fixed table in `web/src/api.ts`. The page never shows text from
  the server.
- Pages are `/`, `/signin`, `/signin/mfa`, `/signup`, `/dashboard`, `/sessions`,
  `/security` and `/reports`. A very small history router (`web/src/router.tsx`) handles
  them; the backend answers any path without a dot with `index.html`.

## Ports and settings

| What | Where |
|---|---|
| Backend and built front end | `http://localhost:3004` (`LISTEN_ADDR` `127.0.0.1:3004`) |
| Vite dev server | `http://localhost:5173`, forwards `/bff` to `127.0.0.1:3004` |
| Chabi | HTTP `8080`, gRPC `9090` |

The backend reads its settings from the environment (`CHABI_URL`, `CHABI_CLIENT_ID`,
`CHABI_CLIENT_SECRET`, `CHABI_TRANSPORT`, `APP_ORIGIN`, `WEB_DIST`, ...). The full list
and defaults are in section 2.2 of the contract. The front end has no settings and needs
no `.env` file; nothing in it is secret.

### Choosing the transport

`CHABI_TRANSPORT` is `rest` (the default), `graphql` or `grpc`; any other value stops the
backend at start. The three clients live in `api/chabi/` (`rest.go`, `graphql.go` with
the documents in `graphql/`, `grpc.go`) behind one interface, and give the browser the
same status and error code whichever is in use.

- `rest` calls `CHABI_URL/api/v1/...`; `graphql` posts to `CHABI_URL/graphql`.
- `grpc` dials `CHABI_GRPC_TARGET` (default `127.0.0.1:9090`, Chabi's
  `CHABI_GRPC_ADDR`). **The gRPC channel is plaintext HTTP/2**: Chabi's gRPC listener has
  no TLS, and the client secret and the users' tokens travel in its metadata. Use it only
  on loopback or a private network you control; anything else needs a TLS-terminating
  proxy in front of Chabi and a client built for it.
- Over gRPC, Chabi records the channel's user agent (`chabi-example/vite-go ...`) for new
  sessions, not the browser's, so the Sessions page shows that instead.
- The signing keys come from `CHABI_URL/.well-known/jwks.json` over HTTP on every
  transport.

`api/live_test.go` runs the three clients against a real Chabi:

```sh
examples/fullstack/contract/run-stack.sh chabi-only     # on a throwaway machine
cd examples/fullstack/vite-go/api
CHABI_EXAMPLE_LIVE_URL=http://127.0.0.1:8080 CHABI_EXAMPLE_REQUIRE_LIVE=1 go test -run TestLive -v .
examples/fullstack/contract/run-stack.sh stop
```

Without `CHABI_EXAMPLE_LIVE_URL` the test is skipped; with
`CHABI_EXAMPLE_REQUIRE_LIVE=1` it fails instead.

## Build and run

```sh
cd examples/fullstack/vite-go/web
npm ci
npm run typecheck
npm run build        # writes dist/
cd ../api
./configure.sh       # after examples/setup.sh
go run .             # serves ../web/dist (WEB_DIST) and /bff on 127.0.0.1:3004
```

Then open `http://localhost:3004`.

For front-end work, run the backend and then `npm run dev`, and open
`http://localhost:5173`. The backend checks the `Origin` header of every write
request against `APP_ORIGIN`, so start it with `APP_ORIGIN=http://localhost:5173` while
you use the dev server, or sign-in is refused with `forbidden_origin`.

## What not to do

- Do not put a client secret, a token or any credential in `web/`. Vite copies anything
  you import into the bundle, and `VITE_*` variables are public by design.
- Do not store tokens or session data in `localStorage`, `sessionStorage` or a cookie
  you set from JavaScript. The session is the backend's httpOnly cookie.
- Do not call Chabi or any other origin from the page. Go through `/bff/*`.
- Do not use `dangerouslySetInnerHTML` or show server-provided text. Note text is
  rendered as text, so markup in a note is displayed, not run.
- Do not run several backend instances without sticky sessions or a shared store: the
  single-flight refresh map is in memory (CONTRACT.md 4.2).
- Do not use this as a production template without your own review: it is an example for
  Chabi, with notes kept in memory.

## Files that matter

| What | Where |
|---|---|
| Pages and router | `web/src/` (`router.tsx`) |
| Calls to `/bff/*`, error texts | `web/src/api.ts` |
| Browser API, cookie, refresh | `api/bff.go`, `api/session.go`, `api/refresh.go` |
| Token check and notes API | `api/resource.go`, `api/notes.go` |
| Chabi clients | `api/chabi/` |
| Settings | `api/config.go` |

## Versions pinned

React 19.3.1 and Vite 8.4.2 (`web/package.json`; Go version in `api/go.mod`). More on the
whole matrix: [docs/examples/fullstack.md](../../../docs/examples/fullstack.md).
