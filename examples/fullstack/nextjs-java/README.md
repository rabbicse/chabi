# Next.js + Java (Spring) full-stack example

The Java backend in `api/` is the backend-for-frontend and notes resource server of this stack
(see `../CONTRACT.md`). It reaches Chabi over REST, GraphQL or gRPC, chosen by
`CHABI_TRANSPORT` (`rest` by default); the browser sees no difference.

- **REST and GraphQL** use `CHABI_URL` (`/api/v1/...` and `/graphql`).
- **gRPC** uses `CHABI_GRPC_TARGET` (default `127.0.0.1:9090`). **Chabi's gRPC listener has no
  TLS and this client is plaintext: use it only on loopback or a private network**, never across
  the internet. The stubs are generated from `src/transport/grpc/proto` at build time. gRPC
  cannot carry the browser's user agent per call, so Chabi records the channel's
  (`chabi-example/nextjs-java`).
- Every call to Chabi has a 5-second deadline, and the same errors (`invalid_credentials`,
  `mfa_required` with its token, `refresh_token_reused`, `rate_limited` with
  `retry_after_seconds`) reach the browser on every transport.

```sh
cd api
./mvnw -B test        # unit tests, fake transports, no Chabi needed
./mvnw -B verify      # also LiveIT against a running Chabi (CHABI_CLIENT_ID, CHABI_CLIENT_SECRET, ...)
```

`CHABI_EXAMPLE_REQUIRE_LIVE=1` makes `LiveIT` fail instead of skip when no Chabi is configured.
