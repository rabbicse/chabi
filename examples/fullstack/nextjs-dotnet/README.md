# Next.js + .NET full-stack example

Stack 3 of the full-stack examples; the rules every stack follows are in
[`../CONTRACT.md`](../CONTRACT.md).

```
browser --> Next.js (localhost:3002) --/bff/* rewrite--> .NET backend (127.0.0.1:9022) --> Chabi
```

`web/` is the contract Next.js web, a copy of `nextjs-java/web`; only `stack.json` and
`.env.example` differ (`contract/check-copies.sh` checks it). See `../nextjs-java/README.md`
for how it works. `configure.sh` writes `api/.env` and `web/.env`.

## Run

```sh
examples/setup.sh                      # needs a running Chabi
examples/fullstack/nextjs-dotnet/configure.sh
# terminal 1: the backend
cd examples/fullstack/nextjs-dotnet/api && dotnet run -c Release
# terminal 2: the web
cd examples/fullstack/nextjs-dotnet/web && npm ci && npm run build && PORT=3002 npm run start
```

`npm run start` runs Next.js behind `web/server.mjs`, which answers `404` for any
non-canonical `/bff` spelling (CONTRACT.md 4.1). `npm run dev` skips that server, so use it
only for local editing, never to check the contract.

## Settings

The backend settings are in section 2.2 of the contract and are written to `api/.env` by
`configure.sh` (see `api/.env.example`). The ones you will change:

| Setting | Default | Meaning |
|---|---|---|
| `CHABI_TRANSPORT` | `rest` | `rest`, `graphql` or `grpc` |
| `CHABI_URL` | `http://localhost:8080` | Chabi's HTTP address (REST, GraphQL, signing keys) |
| `CHABI_GRPC_TARGET` | `127.0.0.1:9090` | Chabi's gRPC address; plaintext, so loopback or a private network only |
| `APP_ORIGIN` | `http://localhost:3002` | The browser origin, checked on every write |
| `LISTEN_ADDR` | `127.0.0.1:9022` | Where the backend listens |

The Next.js web holds no secret; `BFF_URL` (default in `web/stack.json`, read by `next build`)
says where `/bff/*` goes.

## The backend

The backend of the `nextjs-dotnet` stack (`examples/fullstack/CONTRACT.md`): a
backend-for-frontend (`/bff/*`) and a notes resource server (`/api/*`) in `api/`. .NET 10.
The single-flight refresh map is in memory: with several backend instances, use sticky
sessions or a shared store (CONTRACT.md 4.2).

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

The backend reads the same Chabi errors on all three transports (`invalid_credentials`,
`mfa_required` with its MFA token, `refresh_token_reused`, `rate_limited` with
`retry_after_seconds`), so the browser sees the same status and code. The MFA token goes only
into the sealed MFA cookie and never reaches the browser (CONTRACT.md 5.3).

## Files that matter

| What | Where |
|---|---|
| Browser API and session | `api/Bff.cs`, `api/SessionCookies.cs`, `api/Sealer.cs`, `api/Refresher.cs` |
| Token check and notes API | `api/AccessTokens.cs`, `api/Resource.cs`, `api/Notes.cs` |
| The three Chabi clients | `api/Chabi/` (GraphQL documents in `api/Chabi/Graphql/`) |
| Settings | `api/Config.cs` |
| What differs from the other Next.js webs | `web/stack.json`, `web/.env.example` |

## Versions pinned

.NET 10 (`net10.0`), Microsoft.AspNetCore.Authentication.JwtBearer 10.0.16, Grpc.Net.Client
2.85.0, Google.Protobuf 3.37.1, Grpc.Tools 2.86.0, Next.js 16.5.0, React 19.3.1
(`api/ChabiFullstack.csproj`, `web/package.json`).

## Tests

```sh
cd api/tests/ChabiFullstack.Tests && dotnet test
```

`TransportParityTests` runs the GraphQL client against a fake and the gRPC client against an
in-process gRPC server. `LiveTests` call a real Chabi on all three transports when `CHABI_URL`,
`CHABI_CLIENT_ID`, `CHABI_CLIENT_SECRET` (and `CHABI_GRPC_TARGET`) are set; with
`CHABI_EXAMPLE_REQUIRE_LIVE=1` a missing Chabi is a failure, not a skip.
