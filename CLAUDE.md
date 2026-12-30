# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

CHABI (চাবি, formerly Keyora) is an **API-only** identity server in Go: OAuth 2.0 with PKCE,
OpenID Connect (the parts that are implemented and tested), sessions, RBAC, tenants, MFA
(TOTP and recovery codes). It serves no pages, sets no cookies and never redirects; every UI
belongs to the calling app. The same operations are served over REST, GraphQL and gRPC.

## Commands

All Go code is under `src/`. Run make there, or `make -C src <target>` from the root.

```sh
make check              # gofmt check, vet, zero-dependency check, every module's tests with -race (no Docker needed)
make build && make run  # binary in src/bin/chabi; `run` serves :8080 with SQLite in src/data
make test-unit          # core packages + OPAQUE and WebAuthn modules + Gin adapter
make test-functional    # REST (internal/httpapi), GraphQL and gRPC modules
make test-e2e           # src/tests: real server processes, smoke library and command
make test-integration   # needs PostgreSQL, PgBouncer, MySQL, MongoDB (replica set) and Redis; see below
make lint-openapi       # needs Node.js
make proto              # regenerate transport/grpc/chabipb (needs protoc + Go plugins)
make fuzz | vuln | cover
```

**`src/` holds several Go modules** (`MODULES` in the Makefile: `.`, `cache/redis`,
`store/mongodb`, `opaque`, `webauthn`, `transport/graphql`, `transport/grpc`, `cmd/chabi`, `adapters/gin`,
`tests`). `go test ./...` from `src/` covers only the core module, so `cd` into a module to
test it:

```sh
cd src && go test -count=1 -run TestLogin ./internal/service/
cd src/cmd/chabi && go test -count=1 -run 'TestSQLiteConformance/MFA' .   # one conformance subtest
cd src/store/mongodb && go test -count=1 -run TestMongoConformance .
```

**Integration tests** read `CHABI_TEST_POSTGRES_DSN`, `CHABI_TEST_PGBOUNCER_DSN`,
`CHABI_TEST_MYSQL_DSN`, `CHABI_TEST_MONGODB_DSN` and `CHABI_TEST_REDIS_URL`. Without them,
the tests that need a service are **skipped, which looks like a pass**. Set
`CHABI_TEST_REQUIRE_SERVICES=1` (as `make test-integration` does) to make them fail
instead, or check `go test -v` output for `SKIP`. `docs/testing.md` has the exact
pinned container commands. Some MongoDB and Redis tests step down the primary or change
server settings, so never point them at a server that anything else uses.

## Architecture

- **The core module (`github.com/rabbicse/chabi/src`) has zero third-party dependencies**;
  `make check-deps` fails otherwise. Anything that needs a dependency (SQL drivers,
  MongoDB, Redis, GraphQL, gRPC, Gin, OPAQUE, WebAuthn) lives in its own module that the core
  never imports. Nested modules build against the checkout through `replace` directives.
- **Layers:** `internal/domain` (entities, `*domain.Error` with stable codes) →
  `internal/service` (all use cases and policy; time comes from an injected clock, never
  `time.Now()`) → `internal/store.Store` (one persistence interface). Transports
  (`internal/httpapi`, `transport/graphql`, `transport/grpc`) contain no business rules.
  Who the caller is, tenant boundaries and credential rate limits are decided once in
  `internal/access` (`Gate`) for all three transports.
- **Wiring:** `internal/server.Extension` is how anything with dependencies plugs in (an
  HTTP handler, its own listener, a `Database` for a `CHABI_DB_DRIVER` name, or a shared
  cache). `src/cmd/chabi` (its own module) registers the SQL drivers and passes MongoDB,
  Redis, GraphQL, gRPC, OPAQUE and WebAuthn in as extensions. Configuration is all `CHABI_*`
  environment variables (`internal/config`); `CHABI_DB_DRIVER` is `memory`, `sqlite`
  (default), `postgres`, `mysql` or `mongodb`.
- **Storage contract:** `internal/store/storetest.Run` is one conformance suite that every
  backend must pass: memory (`internal/store/memory`), SQLite/PostgreSQL/PgBouncer
  (`cmd/chabi/store_test.go`), MySQL (`cmd/chabi/mysql_test.go`), MongoDB
  (`store/mongodb`), and the cache wrapper in both modes (`internal/store/cached`). New
  store behaviour goes into `storetest` first.
- **SQL migrations** (`internal/store/sqlstore`): `migrations/` is shared by PostgreSQL and
  SQLite (one transaction per run); `migrations_mysql/` is separate. MySQL commits DDL as
  it goes, so every MySQL statement must be safe to rerun (`CREATE TABLE IF NOT EXISTS`;
  errors 1060/1061 are skipped, so each `ALTER TABLE` makes one change). Files are split
  on `;`, so statements cannot contain one. **Never edit a migration that has shipped;**
  add a new numbered file.
- **MongoDB has no foreign keys.** Child records are inserted with `insertChild`: check the
  parent is open, insert, then re-check with a linearizable read and undo on failure.
  Deletes first mark the parent `closed`. Indexes are the whole schema (`schema.go`) and
  cannot be partial.
- **Social login** (Google, GitHub, and generic OpenID Connect providers that a tenant names by
  issuer URL; new, not independently reviewed) lives in `internal/social`: standard library,
  `src/jwt` and `internal/netguard` only, with fake providers in `internal/social/socialtest`
  (`New` for Google and GitHub, `NewOIDC` for a generic one). The use cases are
  `internal/service/social*.go`. It is served by all three transports and is off unless
  `CHABI_SOCIAL_KEY` is set; generic providers also need `CHABI_SOCIAL_OIDC`. The Google and
  GitHub endpoints are fixed in code (`social.Production`). **Every request to a URL a tenant
  chose goes through the guarded client in `egress.go`** (public addresses only, checked when it
  connects; no proxy, no redirect); only tests relax it, with `NewWithEgress`. A provider's issuer
  cannot be changed and is stored on each link. A password reset removes every link and passkey
  (`removeForReset`). Tests never call the real providers. Docs and comments must not claim OpenID
  Connect certification or conformance for it.
- **Groups** (new, not independently reviewed) give their roles to their members, over all three
  transports; they do not nest. **Decide rights only from `ListEffectiveUserRoles`** (direct and
  group roles), as `rolesOf` does; `ListUserRoles` has the direct ones only. The limits
  (`domain.MaxGroupsPerTenant` and its siblings) are held in each store, not in the service. In
  MongoDB a user's groups and a group's roles are arrays in their documents: change them only with
  `$push` and `$pull`. Group names go in no token.
- **Custom user fields** (new, not independently reviewed): a user leaves the service only as a
  `UserView` (for the user) or an `AdminUserView` (for an administrator), and only
  `internal/service/views.go` makes them. **A new operation that answers with a user goes into the
  `userExits` lists** of the three transports' `exits_test.go`. Read the declarations of fields from the
  main store, never from the cache. Never put a value in a log, an audit event, an error or a webhook.
- **Invitations and closed sign-up** (new, not independently reviewed). `checkSignUpOpen`
  (`internal/service/signup.go`) is the one check of a tenant's `sign_up`: **every new self-service way to
  create a user must call it, before the address is looked up.** `AcceptInvitation` and
  `AdminCreateUser` do not. `openInvitation` judges a token, with one answer for every bad one, before
  anything else is said. The store's `AcceptInvitation` creates the user with everything the invitation
  gives and closes the invitation: one transaction on SQL. MongoDB claims the invitation for a minute,
  inserts the user as one document, then closes the invitation if it still has the claim. After a claim ran
  out, whoever changes the invitation settles it first (`changePending`, `settle`): **a new operation that
  changes a pending invitation must go through `changePending`.** Take `At` right before the store call.
  Never log or audit the token, the address, the name or a value.
- **Webhooks** (new, not independently reviewed; off unless `CHABI_WEBHOOK_KEY` is set) post
  audit events to registered endpoints. With them on, an audit event is stored together with a row
  in an outbox (`appendAudit`; two writes on MongoDB). `internal/server`'s `webhookLoop` runs two loops
  side by side: `DispatchWebhooks` turns outbox rows into deliveries, and `SendWebhooks` sends them,
  20 at a time and at most 5 for one tenant, counting what is in flight, so that an endpoint that hangs
  costs its own tenant only (`DeliverWebhooks` is one pass of it, for tests). Both claim rows with
  a one-minute lease, so several instances can run them; a delivery is claimed only for a free slot.
  `internal/webhook` (standard library and `internal/netguard` only) has the URL rules, the signature and the
  sender; tests use the receiver in `internal/webhook/webhooktest`, never a real endpoint. A signing
  secret is returned only by create and rotate. Never
  log or audit a secret, a signature or a full URL (the host is allowed). Tenant ID `""` means
  server-wide, for the root key only: `access.Gate.WebhookAdmin` decides it.
- **Shared cache** (`internal/store/cached`, Redis in `cache/redis`) caches only
  applications and tenants, sealed with `CHABI_REDIS_SECRET`. Cached records are JSON with
  versioned kinds (`application:6`, `tenant:5`): bump the version when those structs gain
  fields, and never use `json:"-"` on a field that must survive the cache.
- **Errors** reach clients only as `*domain.Error` codes, identical across transports
  (REST `error.code`, GraphQL `extensions.code`, gRPC `ErrorInfo` reason); anything else is
  logged and reported as `internal_error`.

## Rules for changes

- Every REST operation exists in all three transports. API changes update
  `src/api/openapi.yaml` (a test checks served routes against it),
  `transport/graphql/schema.graphql` and `transport/grpc/proto/`. Within `/api/v1`,
  changes are additive.
- A security rule comes with a test that fails when the rule is removed; break it once to
  check.
- Do not claim protocols, compliance or features that are not implemented and tested, in
  code comments or docs. OPAQUE sign-in is experimental (off by default, not independently
  reviewed) and is in all three transports; the protocol lives in `src/opaque`, which the
  core reaches only through `internal/pake`. WebAuthn security keys (a second factor only; new, not
  independently reviewed) are in all three transports; the protocol lives in
  `src/webauthn`, which the core reaches only through `internal/fido`. Passkey sign-in
  (new, not independently reviewed) is in all three transports, off unless `CHABI_PASSKEYS` is
  set, and always alongside a password or another sign-in method: there is no passkey sign-up.
  Webhooks (new, not independently reviewed, off by default) are in all three transports. An event
  can arrive twice, out of order or not at all: do not promise more.
- Add a `CHANGELOG.md` entry under `[Unreleased]` for anything a user would notice.
- **CI (`.github/workflows/ci.yml`) requires named tests to pass**, through
  `.github/scripts/require-passed.sh`. A new test that needs a database or Redis must be
  added to that list (subtests by full name), or a skip would pass. Actions are pinned to
  full commit SHAs with the version in a comment.
- Releases tag every module (`vX.Y.Z`, `src/vX.Y.Z`, `src/cmd/chabi/vX.Y.Z`, …); see
  `CONTRIBUTING.md`.

## Repository conventions

- `docs/` is published (`docs/design/` has the low-level design, diagrams as draw.io
  SVGs). `docs/superpowers/` holds local specs and plans and is **not committed**.
- Feature work happens in git worktrees under `.worktrees/` (ignored).
- `examples/` holds integrations in many languages, a full-stack Next.js + Go app
  (Playwright tests in `examples/fullstack/e2e`) and Android, iOS and Flutter apps;
  `examples/verify.py` runs the same black-box checks against each.
