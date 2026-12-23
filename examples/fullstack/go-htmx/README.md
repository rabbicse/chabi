# Go + HTMX full-stack example

A notes app signed in with Chabi, as one Go program: it renders its pages on the server
with `html/template`, is the backend-for-frontend (BFF) behind them, and serves the notes
API. It is stack 7 (`go-htmx`) of the full-stack examples; the rules every stack follows are
in [`../CONTRACT.md`](../CONTRACT.md). There is no build step and no `node_modules`.

Sign-in is a password, plus an authenticator app (TOTP) or a recovery code when the user
has turned that on. Passkeys and single sign-on are not shown in this stack.

## How it fits together

```
browser ──same origin──▶ Go program (127.0.0.1:3006)
                          ├─ pages    /, /signin, /signin/mfa, /signup, /dashboard, /sessions,
                          │           /security, /reports   (HTML, rendered here)
                          ├─ forms    POST /signin, /notes, /signout, ...  (answered with 303)
                          ├─ /static  htmx.min.js, styles.css
                          ├─ /bff/*   the JSON API of the other stacks (sealed httpOnly cookie)
                          └─ /api/*   notes API for bearer tokens (mobile apps)
                                          │
                                          └──REST | GraphQL | gRPC──▶ Chabi
```

- **Pages are plain HTML.** Every form posts `application/x-www-form-urlencoded` to a page
  route, which answers `303` (except the two one-time-secret answers, below) with a path of this app (`/dashboard`, `/signin?error=...`).
  Nothing needs JavaScript.
- **htmx only improves that.** `<body hx-boost="true">` turns links and forms into background
  requests that swap the page body, so there is no full reload. The server never looks at an
  `HX-Request` header: the same HTML and the same redirects serve both. htmx is configured
  with `allowEval` and `allowScriptTags` off and without its injected styles, so the page
  runs under `script-src 'self'; style-src 'self'` (no inline script or style anywhere).
- **The page handlers call the `/bff` handlers in process** (`pageReq.call` in `pages.go`),
  with the browser's cookies, and pass every `Set-Cookie` back. So the sealed cookie, the
  single-flight refresh, the token checks and the error codes live in one place, shared by the
  pages, `/bff` (which `contract/verify.py` drives) and `/api`.
- **Escaping.** `html/template` escapes every value for the place it lands in, so a note
  containing `<script>` is shown as text. Error and notice texts are a fixed table
  (`errorTexts`, `noticeTexts`): a `?error=` or `?notice=` in the URL only picks one of them,
  and text from the server is never shown.
- **Secrets stay out of URLs and pages.** The access, refresh and MFA tokens live in sealed
  cookies. The two things that must be shown once, the authenticator secret and the recovery
  codes, are in the `200` answer to their own `POST`, never in a redirect or a query.
- **Cross-site requests.** Every state-changing request outside `/api` must carry exactly one
  `Origin` equal to `APP_ORIGIN`, and a `Content-Type` of `application/json` under `/bff` or
  `application/x-www-form-urlencoded` on a page route; otherwise `403`, before any cookie is
  opened. Only the exact spelling of a path is a route (a trailing slash, percent-encoding,
  dot segments or another case are `404`).
- **Two settings that differ from the other stacks on purpose (CONTRACT.md 4.5).** HTML pages
  send `Referrer-Policy: same-origin`, not `no-referrer`: under `no-referrer` a browser sends
  `Origin: null` on a plain form post, so every form would be refused with JavaScript off.
  htmx runs with `historyCacheSize: 0`, and the sections that show a secret carry
  `hx-history="false"`, so no page (the authenticator secret and recovery codes included) is
  copied into `sessionStorage`. htmx 2.0.11 still writes one key there,
  `htmx-current-path-for-history`, holding the current path and its query (fixed codes only,
  such as `?notice=signed_out`). Do not change either back to the shared default.

## Ports and settings

| What | Where |
|---|---|
| The program (pages, `/bff`, `/api`) | `http://localhost:3006` (`LISTEN_ADDR` `127.0.0.1:3006`) |
| Chabi | HTTP `8080`, gRPC `9090` |

Settings are the ones of section 2.2 of the contract, from the environment or from `.env`
(see `.env.example`). `./configure.sh` writes `.env` from the settings `examples/setup.sh`
wrote, and keeps an existing `SESSION_SECRET`.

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
- Over gRPC, Chabi records the channel's user agent (`chabi-example/go-htmx ...`) for new
  sessions, not the browser's, so the Sessions page shows that instead.
- The signing keys come from `CHABI_URL/.well-known/jwks.json` over HTTP on every
  transport.

## Files that matter

| What | Where |
|---|---|
| Pages and forms | `pages.go`, `templates/`, `static/` |
| Browser API (called in process by the pages) | `bff.go`, `session.go`, `refresh.go` |
| Token check and notes API | `resource.go`, `notes.go` |
| The three Chabi clients | `chabi/` (`rest.go`, `graphql.go`, `grpc.go`, `select.go`) |
| Settings | `config.go`, `.env.example` |

## Versions pinned

Go 1.27, grpc-go 1.85.0, protobuf-go 1.36.12 (`go.mod`); htmx 2.0.11 (vendored, see below).
No Node.js and no `node_modules`.

## Run it

```sh
cd examples/fullstack/go-htmx
./configure.sh          # after examples/setup.sh
go run .                # http://localhost:3006
go test -race ./...
```

`APP_ORIGIN` must be exactly the origin the browser uses (scheme, host and port): the
program compares it byte for byte with the `Origin` header of every form post.

## Tests

`go test -race ./...` runs the page, `/bff` and `/api` tests against fake transports, with no
Chabi. `live_test.go` calls a real Chabi on all three transports when `CHABI_EXAMPLE_LIVE_URL`,
`CHABI_CLIENT_ID` and `CHABI_CLIENT_SECRET` (and `CHABI_EXAMPLE_LIVE_GRPC_TARGET`) are set; with
`CHABI_EXAMPLE_REQUIRE_LIVE=1` a missing Chabi is a failure, not a skip.

## Vendored htmx

`static/htmx.min.js` is the official htmx **2.0.11** release file (`dist/htmx.min.js`),
unchanged. SHA-256:

```
d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717
```

The same hash comes from the GitHub tag `v2.0.11` and from the `htmx.org@2.0.11` npm
package. A test (`TestPageStaticFiles`) compares the file with this hash. To update it,
download the new release, compare the two sources, change the hash here and in that test.

## What not to do

- Do not put a client secret, a token or any credential in a template or a static file.
- Do not add an inline `<script>` or `<style>`, or a `style` or `on...` attribute: the
  content security policy refuses them.
- Do not render server text with `template.HTML`. Note text is escaped on purpose.
- Do not read `Host` to build a redirect; redirects here are fixed paths of this app.
- Do not run several backend instances without sticky sessions or a shared store: the
  single-flight refresh map is in memory (CONTRACT.md 4.2).
- Do not use this as a production template without your own review: it is an example for
  Chabi, with notes kept in memory.
