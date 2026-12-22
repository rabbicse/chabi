# Next.js + .NET full-stack example

Stack 3 of the full-stack examples; the rules every stack follows are in
[`../CONTRACT.md`](../CONTRACT.md).

```
browser --> Next.js (localhost:3002) --/bff/* rewrite--> .NET backend (127.0.0.1:9022) --> Chabi
```

`web/` is the contract Next.js web, a copy of `nextjs-java/web` (only `stack.json` differs;
`contract/check-copies.sh` checks it). See `../nextjs-java/README.md` for how it works.
`BFF_URL` (default in `web/stack.json`) is read by `next build`.

```sh
examples/setup.sh                      # needs a running Chabi
examples/fullstack/nextjs-dotnet/configure.sh
cd examples/fullstack/nextjs-dotnet/web && npm ci && npm run build
PORT=3002 npm run start                # and, in api/, dotnet run -c Release
```

## The backend

The backend of the `nextjs-dotnet` stack (`examples/fullstack/CONTRACT.md`): a
backend-for-frontend (`/bff/*`) and a notes resource server (`/api/*`) in `api/`. .NET 10.

## Transport to Chabi

`CHABI_TRANSPORT` picks how the backend calls Chabi: `rest` (default), `graphql` or `grpc`.

- **REST** and **GraphQL** use `CHABI_URL` (`/api/v1/...` and `/graphql`). The GraphQL
  documents are the files in `api/Chabi/Graphql/`, embedded in the build.
- **gRPC** dials `CHABI_GRPC_TARGET` (default `127.0.0.1:9090`). The channel is
  **plaintext HTTP/2**: Chabi's gRPC listener has no TLS, so use gRPC only on loopback or a
  private network, or put a TLS-terminating proxy in front of Chabi. The client is generated
  at build time from Chabi's own protos (`src/transport/grpc/proto`), never copied. Each call
  has a 5 second deadline. gRPC cannot carry the browser's user agent per call, so Chabi
  records `chabi-example/nextjs-dotnet` for sessions made over gRPC.

Errors reach the browser with the same codes on all three transports (`invalid_credentials`,
`mfa_required` with its token, `refresh_token_reused`, `rate_limited` with
`retry_after_seconds`).

## Tests

```sh
cd api/tests/ChabiFullstack.Tests && dotnet test
```

`TransportParityTests` runs the GraphQL client against a fake and the gRPC client against an
in-process gRPC server. `LiveTests` call a real Chabi on all three transports when `CHABI_URL`,
`CHABI_CLIENT_ID`, `CHABI_CLIENT_SECRET` (and `CHABI_GRPC_TARGET`) are set; with
`CHABI_EXAMPLE_REQUIRE_LIVE=1` a missing Chabi is a failure, not a skip.
