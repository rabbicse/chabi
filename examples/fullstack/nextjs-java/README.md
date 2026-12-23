# Next.js + Java full-stack example

Stack 2 of the full-stack examples; the rules every stack follows are in
[`../CONTRACT.md`](../CONTRACT.md). A notes app signed in with Chabi: a Next.js web in
front of a Java backend that is the backend-for-frontend (BFF) and the notes API.

```
browser ──▶ Next.js (localhost:3001) ──/bff/* rewrite──▶ Java backend (127.0.0.1:9021) ──▶ Chabi
```

- `web/` is the contract Next.js web. `next.config.ts` rewrites `/bff/:path*` to the
  backend and keeps the browser's `Origin` header, so the backend's cross-site check sees
  the real origin. The web holds no secret and never opens the session cookie; the
  browser only calls `/bff/*` on its own origin. `proxy.ts` only adds the
  Content-Security-Policy nonce. Server components call the backend through
  `lib/bff.ts` (`server-only`), forwarding `Cookie`, `User-Agent` and `X-Forwarded-For`;
  only `GET /bff/info` (the transport badge) is fetched that way, because a server
  component cannot pass a refreshed `Set-Cookie` back. Everything that needs the session
  runs in the browser.
- `api/` is the Java backend (see its `.env.example`).
- Only `stack.json` (the backend address) and `.env.example` differ between the Next.js
  webs of stacks 2 to 4; `contract/check-copies.sh` checks the rest is identical.

## Run

```sh
examples/setup.sh                      # needs a running Chabi
examples/fullstack/nextjs-java/configure.sh
cd examples/fullstack/nextjs-java/web && npm ci && npm run build
PORT=3001 npm run start                # and, in api/, ./run.sh
```

`npm run start` runs Next.js behind `web/server.mjs`, which answers `404` for any
non-canonical `/bff` spelling (CONTRACT.md 4.1). `npm run dev` skips that server, so use it
only for local editing, never to check the contract.

`BFF_URL` (default in `web/stack.json`) is read by `next build`: set it before building if
the backend is elsewhere. No setting starts with `NEXT_PUBLIC_`. The backend keeps its
refresh map in memory: with several instances use sticky sessions.

## Transports

The Java backend reaches Chabi over REST, GraphQL or gRPC, chosen by
`CHABI_TRANSPORT` (`rest` by default); the browser sees no difference.

- **REST and GraphQL** use `CHABI_URL` (`/api/v1/...` and `/graphql`).
- **gRPC** uses `CHABI_GRPC_TARGET` (default `127.0.0.1:9090`). **Chabi's gRPC listener has no
  TLS and this client is plaintext: use it only on loopback or a private network**, never across
  the internet. The stubs are generated from `src/transport/grpc/proto` at build time. gRPC
  cannot carry the browser's user agent per call, so Chabi records the channel's
  (`chabi-example/nextjs-java`).
- Every call to Chabi has a 5-second deadline. The backend reads the same Chabi errors on every
  transport (`invalid_credentials`, `mfa_required` with its MFA token, `refresh_token_reused`,
  `rate_limited` with `retry_after_seconds`), so the browser sees the same status and code. The
  MFA token goes only into the sealed MFA cookie and never reaches the browser (CONTRACT.md 5.3).

```sh
cd api
./mvnw -B test        # unit tests, fake transports, no Chabi needed
./mvnw -B verify      # also LiveIT against a running Chabi (CHABI_CLIENT_ID, CHABI_CLIENT_SECRET, ...)
```

`CHABI_EXAMPLE_REQUIRE_LIVE=1` makes `LiveIT` fail instead of skip when no Chabi is configured.

## Settings

Full list in section 2.2 of the contract; `configure.sh` writes `api/.env` (see `api/.env.example`).

| Setting | Default | Meaning |
|---|---|---|
| `CHABI_TRANSPORT` | `rest` | `rest`, `graphql` or `grpc` |
| `CHABI_URL` | `http://localhost:8080` | Chabi's HTTP address |
| `CHABI_GRPC_TARGET` | `127.0.0.1:9090` | Chabi's gRPC address (plaintext) |
| `APP_ORIGIN` | `http://localhost:3001` | Browser origin checked on writes |
| `LISTEN_ADDR` | `127.0.0.1:9021` | Backend address |
| `BFF_URL` | `http://127.0.0.1:9021` | Read by `next build` in `web/` |

## Files that matter

| What | Where |
|---|---|
| Rewrite to the backend, CSP nonce | `web/next.config.ts`, `web/proxy.ts` |
| Server-side call for the badge | `web/lib/bff.ts` |
| Backend source | `api/src/main/java/` |
| Tests | `api/src/test/java/` (fakes), `LiveIT` (real Chabi) |

## Versions pinned

Java 21, Spring Boot 4.2.0, grpc-java 1.86.0, protobuf 4.37.1, Next.js 16.5.0, React 19.3.1
(`api/pom.xml`, `web/package.json`). More on the whole matrix:
[docs/examples/fullstack.md](../../../docs/examples/fullstack.md).
