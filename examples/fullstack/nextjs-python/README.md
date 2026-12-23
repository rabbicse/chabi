# nextjs-python: FastAPI backend

Stack 4 of the full-stack examples; the rules every stack follows are in
[`../CONTRACT.md`](../CONTRACT.md) and the overview is in
[docs/examples/fullstack.md](../../../docs/examples/fullstack.md). A notes app signed in
with Chabi: the contract's Next.js web in `web/` in front of a Python backend in `api/` that is
the backend-for-frontend (`/bff/*`) and the notes API (`/api/*`).

```
browser ──▶ Next.js (localhost:3003) ──/bff/* rewrite──▶ Python backend (127.0.0.1:9023) ──▶ Chabi
```

## Run

`web/` is a copy of `nextjs-java/web`; only `stack.json` and `.env.example` differ
(`contract/check-copies.sh` checks it). `configure.sh` writes `api/.env` and `web/.env`.

```sh
examples/setup.sh                      # needs a running Chabi
examples/fullstack/nextjs-python/configure.sh

# Terminal 1: the backend, in a virtual environment (a bare pip install fails on
# Pythons that are managed by the system or Homebrew)
cd examples/fullstack/nextjs-python/api
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 -m app.main

# Terminal 2: the web
cd examples/fullstack/nextjs-python/web
npm ci && npm run build && PORT=3003 npm run start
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
| `APP_ORIGIN` | `http://localhost:3003` | The browser origin, checked on every write |
| `LISTEN_ADDR` | `127.0.0.1:9023` | Where the backend listens |

The Next.js web holds no secret; `BFF_URL` (read by `next build`) says where `/bff/*` goes.
The backend keeps its single-flight refresh map in memory: with several instances, use
sticky sessions or a shared store (CONTRACT.md 4.2).

## Files that matter

| What | Where |
|---|---|
| Browser API and session | `api/app/bff.py`, `api/app/sealer.py`, `api/app/refresher.py` |
| Token check and notes API | `api/app/verifier.py`, `api/app/resource.py`, `api/app/notes.py` |
| The three Chabi clients | `api/app/chabi/` (generated gRPC code in `api/app/gen/`) |
| Settings | `api/app/config.py` |

## Versions pinned

Python 3.12, FastAPI 0.165.0, uvicorn 0.55.0, httpx 0.29.0, PyJWT 2.15.1, grpcio 1.86.0
(all in `api/requirements.txt`; tests in `api/requirements-dev.txt`).

## Tests

```sh
cd api && pip install -r requirements-dev.txt && pytest
```
