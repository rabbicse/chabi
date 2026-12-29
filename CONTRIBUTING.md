# Contributing to Chabi

Thank you for considering a contribution. This document explains how to get set up
and what a change needs before it can be merged.

Security problems are the exception to everything here: report them privately, as
described in [SECURITY.md](SECURITY.md).

## Getting set up

You need Go 1.27 or newer (every module) and, optionally,
Docker for the PostgreSQL, MySQL, MongoDB and Redis tests and Node.js for the OpenAPI lint.

```sh
git clone https://github.com/rabbicse/chabi && cd chabi
cd src          # all Go code lives here
make check       # format check, vet, zero-dependency check, all tests with -race
make run         # build and start on :8080 with SQLite in src/data
```

`make help` (in `src/`) lists every task. [docs/architecture.md](docs/architecture.md) explains
the layout; [docs/testing.md](docs/testing.md) explains the tests.

The test levels each have a command (run in `src/`, or as `make -C src <target>`):

| Command | Runs | Needs |
|---|---|---|
| `make test-unit` | Core packages and the Gin adapter | Go |
| `make test-integration` | Memory store, Redis, MongoDB, `cmd/chabi`, and the two-server and Redis end-to-end tests, with services required | Go, PostgreSQL, PgBouncer, MySQL, MongoDB and Redis (`CHABI_TEST_POSTGRES_DSN`, `CHABI_TEST_PGBOUNCER_DSN`, `CHABI_TEST_MYSQL_DSN`, `CHABI_TEST_MONGODB_DSN`, `CHABI_TEST_REDIS_URL`) |
| `make test-functional` | REST, GraphQL and gRPC | Go |
| `make test-e2e` | Smoke packages and tests against real server processes | Go |
| `make test-browser` | Playwright tests of the full-stack example | Node.js, `npm ci` and `npx playwright install chromium` in `examples/fullstack/e2e`, the example running on `localhost:3000` |
| `make smoke` | The smoke command against a running server | Go, `SMOKE_URL`, `SMOKE_VERSION`, `SMOKE_ISSUER` and `SMOKE_GRPC_ADDR` (not needed with `SMOKE_ARGS=-grpc=false`) |

`make check` runs the format check, vet, the zero-dependency check and every test in every
module with `-race`. It needs no Docker, browser or database, so tests that need PostgreSQL,
PgBouncer, MySQL, MongoDB or Redis are skipped when their variables are unset. It does not run the fuzzers, the OpenAPI
lint, the vulnerability scan, the example checks, the browser tests or the container smoke
test. CI runs those; the CI table in
[docs/testing.md](docs/testing.md#what-ci-requires) lists them, and the same document
explains how to run each level yourself.

## Ground rules

1. **The core module has no third-party dependencies.** `make check-deps` enforces it.
   If a change seems to need one, open an issue first. Code that needs a dependency
   belongs in its own module, as the database drivers and the Gin adapter are.
2. **Security before convenience.** If a design decision has a security trade-off,
   say so in the pull request and in the docs.
3. **Do not claim what is not implemented.** Protocol names (OAuth 2.0, OpenID Connect,
   PKCE) appear in docs only for the parts that exist and are tested.
4. **Small changes.** One concern per pull request.

## What a change needs

- **Tests.** New behaviour is tested. A security rule comes with a test that fails
  when the rule is removed — try it.
- **Storage changes** go through `src/internal/store/storetest` so every backend must pass
  them. Schema changes come with a **new numbered migration**. Migrations that have shipped are
  never edited. Keep the SQL in `migrations/` portable between SQLite and
  PostgreSQL, and add the same change to `migrations_mysql/`, where every statement must be
  safe to run again. For MongoDB, add new fields to `docs.go` and new indexes to
  `schema.go`, both in `src/store/mongodb`. Records saved before the change will not have
  the new fields.
- **API changes** are reflected in `src/api/openapi.yaml` (a test fails otherwise) and in
  `docs/`. Within `/api/v1`, changes are additive.
- **Formatting and vet**: `gofmt`, `go vet`. Nothing else is required; please do not
  add linters' opinions in unrelated lines.
- **A changelog entry** under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) for anything
  a user would notice.

## Code style

- Standard Go style; names over comments, and comments that explain *why*.
- Errors that reach a client are `*domain.Error` values with a stable `Code`. Never
  return raw internal errors to clients, and never log secrets, tokens or passwords.
- Prefer a concrete type until there are two implementations.
- Time comes from the injected clock in services, never `time.Now()` directly.

## Commits and pull requests

- Write commit messages in the imperative: "Add session revocation endpoint".
- Describe what changed, why, and how you verified it. The pull request template has
  the checklist.
- CI must pass. A maintainer reviews; expect questions on anything touching
  authentication, tokens or tenant isolation.

## Workflows

GitHub Actions in `.github/workflows` are pinned to full commit SHAs, with the release
in a trailing comment (`uses: actions/checkout@<sha> # v7.0.1`), so a moved or
compromised tag cannot change what CI runs. Dependabot updates both the SHA and the
comment. When adding an action, pin it the same way.

## Versioning and releases

Chabi follows [Semantic Versioning](https://semver.org). Before 1.0, minor versions
may contain breaking changes, and the changelog calls them out.

The repository holds ten Go modules under `src/`; releases tag the nine published ones. Go
finds a module in a subdirectory by a tag carrying that directory as a prefix, so each release tags every
published module, plus a plain `vX.Y.Z` tag for the release itself:

| What | Tag |
|---|---|
| Release (binaries, image, notes) | `v0.3.0` |
| Core (`github.com/rabbicse/chabi/src`) | `src/v0.3.0` |
| Server binary | `src/cmd/chabi/v0.3.0` |
| Redis | `src/cache/redis/v0.3.0` |
| MongoDB store | `src/store/mongodb/v0.3.0` |
| OPAQUE sign-in (experimental) | `src/opaque/v0.3.0` |
| WebAuthn verifier | `src/webauthn/v0.3.0` |
| Gin adapter | `src/adapters/gin/v0.3.0` |
| GraphQL transport | `src/transport/graphql/v0.3.0` |
| gRPC transport | `src/transport/grpc/v0.3.0` |

The tenth module, `src/tests`, holds the smoke command and the end-to-end tests. It is not
published or tagged, so it has no tag in the table and no `go get` path. Releases up to
0.2.0 used the old layout, with the core module at the root and tags without the `src/`
prefix.

The Python SDK under `sdk/python/sdk` carries the release's version: the release commit sets
`version` in its `pyproject.toml` and `__version__` in `src/chabi/_version.py`, and the release
fails otherwise. It gets no tag of its own, and **the release does not publish it**.

Pushing a `vX.Y.Z` tag runs the release workflow, which builds binaries and a
container image and uses that version's section of `CHANGELOG.md` as the release
notes (the release fails if the section is missing). Move the `Unreleased` entries
under a new `## [X.Y.Z] - YYYY-MM-DD` heading before tagging. The nested modules use `replace` directives for in-repository
development; to publish them for `go get`, the directive is replaced by a `require`
on the tagged core version in the release commit.

The Go SDK in `sdk/go` (new, not independently reviewed, not published yet) carries the version
of the release. The release commit sets `Version` in `sdk/go/chabi/version.go`, and the release
fails when it differs from the tag. **The commit does not change `sdk/go/go.mod`, and the SDK gets
no tag**, until the owner of the project decides to publish it: as long as that file requires
a version of `src` that does not exist, no other module can fetch the SDK. Publishing it would
then mean the tag `sdk/go/vX.Y.Z`, and the `replace` swapped for a `require` on the tagged
core version, as for the nested modules above.

The TypeScript SDK in `sdk/typescript/sdk` carries the version of the release. The release
commit sets it in two places, `version` in its `package.json` (then run `npm install
--package-lock-only` there, so that the lock file has it too) and `VERSION` in
`src/version.ts`. The release fails when either differs from the tag. The SDK gets no tag of
its own, and **the release does not publish it**.

## License

By contributing you agree that your contributions are licensed under the project's
[GPL-3.0 license](LICENSE).
