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
- Only `stack.json` differs between the Next.js webs of stacks 2 to 4 (the backend
  address); `contract/check-copies.sh` checks the rest is identical.

## Run

```sh
examples/setup.sh                      # needs a running Chabi
examples/fullstack/nextjs-java/configure.sh
cd examples/fullstack/nextjs-java/web && npm ci && npm run build
PORT=3001 npm run start                # and, in api/, ./run.sh
```

`BFF_URL` (default in `web/stack.json`) is read by `next build`: set it before building if
the backend is elsewhere. No setting starts with `NEXT_PUBLIC_`. The backend keeps its
refresh map in memory: with several instances use sticky sessions.

Transport: REST only for now (GraphQL and gRPC are pending in the Java backend). gRPC, when
it arrives, is plaintext: keep it on loopback or a private network.
