# Testing

CHABI has six levels of tests. Each has one command, run from the repository root
as `make -C src <target>` (or `make <target>` inside `src/`). `make -C src help` lists
them all.

## The test levels

| Level | Command | Needs | What it runs |
|---|---|---|---|
| Unit | `make test-unit` | Go | The core packages `access`, `cache`, `config`, `domain`, `mailer`, `ratelimit`, `security`, `server`, `service`, `store/cached`, `jwt`, `guard` and `social`, the OPAQUE module (`opaque`), the WebAuthn module (`webauthn`) and the Gin adapter, all with `-race`. It includes the SMTP protocol test (`TestSMTPDelivery`), which talks to a small SMTP server inside the test. |
| Integration | `make test-integration` | Go, PostgreSQL, PgBouncer, MySQL, MongoDB, Redis | The memory store, the Redis and MongoDB modules, all of `cmd/chabi` (SQLite, PostgreSQL, PgBouncer and MySQL conformance, MySQL migrations, schema and deadlocks, the admin-rename migration, SMTP delivery through the real server), and the two-server and Redis end-to-end tests. Sets `CHABI_TEST_REQUIRE_SERVICES=1`, so a test that would be skipped fails. |
| Functional | `make test-functional` | Go | `internal/httpapi` (REST) and the GraphQL and gRPC modules. |
| End to end | `make test-e2e` | Go | Every package in `src/tests` except the two-server and Redis tests: the smoke library and command, and the end-to-end tests that build and start real CHABI processes. |
| Browser | `make test-browser` | Node.js, `npm ci`, the example on `localhost:3000` | The Playwright tests in `examples/fullstack/e2e`, in Chromium. |
| Smoke | `make smoke` | Go, a running server | The smoke command against that server. See [Smoke tests](#smoke-tests). |

`make check` runs formatting, vet, the zero-dependency check and every test in every
module with `-race`, `src/tests` included. It needs no Docker, browser or database, so
the PostgreSQL, PgBouncer, MySQL, MongoDB and Redis tests, including the two-server tests, are skipped there. It
does not run the browser tests, the smoke command, the OpenAPI lint or the fuzzers,
which CI runs separately.

The Go SDK (`sdk/go`: new, not independently reviewed, not published yet) is one of the modules
that `make check` tests. `make test-sdk-go` runs only its format check, vet and unit tests. Its
live tests have the build tag `live` and need a running Chabi, so neither target runs them; CI
does.

The TypeScript SDK (`sdk/typescript/sdk`: new, not independently reviewed, not published) has
its own target outside these levels: `make test-sdk-typescript`, which needs Node.js 22 and npm.
`make check` does not run it.

Every test target uses `-count=1`, so results are never cached. Other tasks:

```sh
make -C src cover         # coverage of the core module
make -C src fuzz          # 30 seconds each on the token parser and the password verifier
make -C src lint-openapi  # validate api/openapi.yaml (needs Node.js)
make -C src vuln          # govulncheck on every module
make -C src test-sdk-python  # Python SDK (not published): unit tests, type check, wheel check; needs Python 3.10+
```

### Integration tests: PostgreSQL, PgBouncer, MySQL, MongoDB and Redis

`make test-integration` stops at once, naming each variable that is not set, unless
`CHABI_TEST_POSTGRES_DSN`, `CHABI_TEST_PGBOUNCER_DSN`, `CHABI_TEST_MYSQL_DSN`,
`CHABI_TEST_MONGODB_DSN` and `CHABI_TEST_REDIS_URL` are all set. To run the services locally, use the same pinned
images as CI:

```sh
docker run -d --name chabi-test-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=chabi -e POSTGRES_PASSWORD=chabi -e POSTGRES_DB=chabi \
  postgres:17.12-alpine3.24@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73

docker network create chabi-test-net && docker network connect chabi-test-net chabi-test-pg
docker run -d --name chabi-test-pgb --network chabi-test-net -p 127.0.0.1:56432:5432 \
  -e DATABASE_URL='postgres://chabi:chabi@chabi-test-pg:5432/chabi' \
  -e POOL_MODE=transaction -e AUTH_TYPE=scram-sha-256 -e MAX_PREPARED_STATEMENTS=0 \
  edoburu/pgbouncer:v1.26.1-p0@sha256:488422e38cff912895d0d65d8963fcd306e6ac589a724398b6eb8e294e94d624

docker run -d --name chabi-test-mysql -p 127.0.0.1:53306:3306 \
  -e MYSQL_ROOT_PASSWORD=chabi -e MYSQL_DATABASE=chabi \
  mysql:8.4.13@sha256:8c233bad33d520a7aae1c1e619c3a9775f4a1ba2d463d692fada04ec7f40be00
until docker exec chabi-test-mysql mysqladmin -h127.0.0.1 -uroot -pchabi ping --silent; do sleep 1; done

docker run -d --name chabi-test-redis -p 127.0.0.1:56379:6379 \
  redis:8.4.8@sha256:b9e537e7a39419c7cc2da1b359932a69de48a891c91f3fb605e19021148bc0fb

# MongoDB: three members that share one network, so that the tests can reach each
# member at the address it has in the replica set.
MONGO=mongo:8.0.38@sha256:479e85ced54ffb8a40dade1dcde2da2a9ae858515b9415e9cc54bfb8f0575d01
docker run -d --name chabi-test-mongo1 --ulimit nofile=64000:64000 \
  -p 127.0.0.1:57017-57019:57017-57019 \
  "$MONGO" mongod --replSet rs0 --port 57017 --bind_ip_all
for n in 2 3; do
  docker run -d --name "chabi-test-mongo$n" --ulimit nofile=64000:64000 \
    --network container:chabi-test-mongo1 \
    "$MONGO" mongod --replSet rs0 --port "5701$((n + 6))" --bind_ip_all
done
until docker exec chabi-test-mongo1 mongosh --quiet --port 57017 --eval '
  const members = [0, 1, 2].map(i => ({ _id: i, host: "127.0.0.1:" + (57017 + i) }));
  try { rs.status() } catch (e) {
    if (e.codeName === "NotYetInitialized") rs.initiate({ _id: "rs0", members });
  }
  const states = rs.status().members.map(m => m.stateStr).sort().join();
  quit(states === "PRIMARY,SECONDARY,SECONDARY" ? 0 : 1)' >/dev/null 2>&1; do sleep 1; done

export CHABI_TEST_POSTGRES_DSN='postgres://chabi:chabi@127.0.0.1:55432/chabi?sslmode=disable'
export CHABI_TEST_PGBOUNCER_DSN='postgres://chabi:chabi@127.0.0.1:56432/chabi?sslmode=disable'
export CHABI_TEST_MYSQL_DSN='root:chabi@tcp(127.0.0.1:53306)/chabi'
export CHABI_TEST_MONGODB_DSN='mongodb://127.0.0.1:57017,127.0.0.1:57018,127.0.0.1:57019/chabi?replicaSet=rs0'
export CHABI_TEST_REDIS_URL='redis://127.0.0.1:56379/0'
make -C src test-integration
```

The passwords above are throwaway values for containers on your own machine. Each
direct PostgreSQL test creates and drops its own schema, and `TestInstancesShareState` does
the same, so those leave nothing behind. The MySQL tests create and drop their own
databases, so their user needs permission to do that. So do the MongoDB tests, and one of
them makes the primary step down twice, so **never run them on a replica set that
anything else uses**. The replica set above has no passwords. The tests use more open
files than some Docker versions allow (1,024), so keep the `--ulimit` option.
The Redis tests use their own
keys, which all expire. One of them briefly sets the server's memory limit to 1 byte, so
**never run them on a Redis server that anything else uses**. The PgBouncer tests share one schema, which they
empty between subtests; they leave its migrated, empty tables in the database. Plain
`go test` in `src/cmd/chabi` also works with any of the variables set, or none; the tests
that need a missing service are then skipped, and without `CHABI_TEST_REQUIRE_SERVICES=1`
a skipped test looks like a pass, so check the `go test -v` output for `SKIP`. When you
are done:

```sh
docker rm -f chabi-test-pg chabi-test-pgb chabi-test-mysql chabi-test-redis \
  chabi-test-mongo3 chabi-test-mongo2 chabi-test-mongo1 && docker network rm chabi-test-net
```

### End-to-end tests

`make test-e2e` builds `cmd/chabi` once and starts real server processes with a temporary
database and key directory.

- `TestJourneys` runs the same journey over REST, GraphQL and gRPC (one subtest each). An
  administrator creates a tenant and an application; a user registers and signs in; a
  plain user cannot list the tenant's users; after the built-in admin role is assigned a
  refreshed token can, and after it is removed the next refreshed token cannot; signing
  out ends the session; a refresh token works once, and its reuse revokes the session.
- `TestGroupsEndToEnd` follows a [group](authorization.md#groups) over REST: a member's token has
  the permission of the group's role; after the member is removed, introspection of that token and
  the refreshed token no longer have it.
- **User fields (new, not independently reviewed).** `TestUserFieldsEndToEnd` follows a
  [field](user-fields.md) over REST: declared, required at sign-up, changed, in the token and UserInfo,
  deleted and declared again, and hiding a listed field refused. `TestUserFieldsAcrossInstances` runs two servers on one SQLite
  database and checks that what one changes holds on the other. `TestFieldValuesNeverLeaveInEvents`
  (`cmd/chabi`) runs the server in process with webhooks on and its log at `debug`, writes values over
  REST, GraphQL, gRPC and an OPAQUE sign-up (with a stand-in protocol), and looks for them in every
  delivery, the audit list, the audit export and the log.
- **Invitations (new, not independently reviewed).** `TestInvitationEndToEnd` closes sign-up and follows
  an [invitation](authentication.md#invitations) with a role and a group over REST, to a token that has
  the roles, and a second accept that is refused. `TestInvitationOPAQUEEndToEnd` accepts one with the real OPAQUE
  protocol (experimental). `TestInvitationsAcrossInstances` invites on one server and accepts on another
  that has the same SQLite database; the subtests `Invitations` of the two-server tests do it with the
  other databases.
- `TestNormalRateLimit` runs a server with its default rate limits and checks that repeated
  invalid sign-ins are answered with 429, `rate_limited` and a `Retry-After` header. The
  journeys lift the limits.
- `TestSmokeReadOnly` and `TestSmokeDisposable` run the smoke library against real
  processes: a passing run, a wrong version, a wrong issuer, GraphQL switched off, gRPC at
  an unused port, and a wrong admin key, which stops the REST journey at its first step.
- **Security keys (WebAuthn).** `TestServerWebAuthn` (`cmd/chabi`) and `TestWebAuthn`
  (`tests/e2e`) run the real verifier module and SQLite, wired as `main` wires them: they
  add a key and sign in with it through `/auth/login/mfa` and `/oauth/authorize`, with a
  confidential and a public application that share one relying party. They use `softkey`,
  a software authenticator, not a browser, a phone or a hardware key.
- **Sign in with Google or GitHub (new).** The real providers are never called: their
  endpoints are fixed in the code and no setting changes them. `TestServerSocial` (`cmd/chabi`)
  runs the real server and SQLite, wired as `main` wires it, with the fake providers of
  `internal/social/socialtest` passed in through `server.Extension`; it signs up, signs in,
  links and unlinks. `TestSocial` (`tests/e2e`) starts a real server process with
  `CHABI_SOCIAL_KEY` and covers only what needs no provider: configuring a provider (the
  secret never comes back), the shape of `authorization_url` for Google, the refusals that
  come before any provider call, and `404` and `403 social_login_unavailable` without the key.
  The real binary's exchange with a provider is therefore exercised only in process.
- **Generic OpenID Connect providers (new).** `TestServerGenericOIDC` (`cmd/chabi`) runs the
  real server and SQLite with a fake provider on the loopback address
  (`socialtest.NewOIDC`). The fake's client is allowed plain HTTP and that one address. The
  rules that forbid both in production are tested with a strict client pointed at the same
  fake, which must receive nothing. The test signs up, restarts the server, signs in, resets the
  password and checks that the link is gone, and turns the switch off. No test resolves a
  public name, so no test connects to a public provider over HTTPS.
- **Webhooks (new, not independently reviewed).** Both tests are in `cmd/chabi`, run the real
  server in process and send to a receiver on the loopback address. Only the address rule of the
  sender is replaced.
  - `TestServerWebhooks` (SQLite) registers an endpoint of a tenant and a server-wide one, checks
    the signature of each request, and compares what arrives with the audit export. Then the
    receiver answers `500`, and the delivery must stay pending.
  - `TestWebhookInstancesShareDeliveries` runs two servers on one database, with
    `CHABI_TEST_POSTGRES_DSN`, `CHABI_TEST_MYSQL_DSN` and `CHABI_TEST_MONGODB_DSN`, one subtest
    each. In round one, 200 events must give 200 requests, some from each server. In round two one
    server stops while it is sending, and the other must deliver the rest. That waits for a
    one-minute lease to run out, so each subtest takes over a minute; they run at the same time.
    The subtest `sqlite` needs no variable and does round one only.
- **OPAQUE sign-in (experimental).** The end-to-end tests use the OPAQUE library's own
  client, set up with Chabi's suite. `TestOPAQUE` runs a server with `CHABI_OPAQUE_KEY` and
  `CHABI_MFA_KEY`, and signs up, signs in (once per `login_id`; the password route refuses
  the user), switches to a new password, resets with an emailed token, signs in through the
  authorization code flow, and signs in with MFA after the proof. `TestOPAQUEAcrossInstances`
  runs two servers on one SQLite database: a registration and a sign-in started on one
  finish on the other, and a sign-in works once across both. `TestOPAQUEOffByDefault`
  checks that without the key `login/start` answers `404 not_found`; the check of every
  OPAQUE route is `TestOPAQUERoutesAreOffWithoutAKey` (in `internal/httpapi`).
  `TestOPAQUECredentialIDIsTheUsers` sends the same `ke1` before an account has a record,
  after two switches and after a reset, and checks that the OPRF evaluation in `ke2` stays
  the same, and differs for another account. The two-server tests on
  PostgreSQL, MySQL and MongoDB (below) run the same checks as `TestOPAQUEAcrossInstances`.
  Over GraphQL and gRPC (experimental, off by default, not independently reviewed), the
  tests in the two transport modules use a stand-in protocol (`internal/pake/paketest`),
  because those modules do not depend on `src/opaque`. `TestOPAQUEOverGraphQLAndGRPC` uses
  the library's own client against a real server process: it signs up over one of the two
  and signs in over the other, finishes a sign-in started over REST once over gRPC, switches
  over gRPC and then signs in over REST, checks that `ke2` has the same size for a known and
  an unknown email over both, and checks `not_found` for a sign-in start without a key.
  Reset, MFA, a tenant's MFA rule and the OPAQUE fields of `authorize` / `Authorize` are tested over GraphQL and
  gRPC only with the stand-in.
- **Single sign-on (not ready to use, not independently reviewed).** `TestSSOJourneys` runs one
  story over REST, GraphQL and gRPC (one subtest each). A user signs in for one application and
  opens a second one with `prompt=none`. The story then checks `prompt` and `max_age`, signs in
  again, and checks that a request with an `Origin` header and an application's own credentials are
  refused, that an application's sign-out ends only its own session, and that the shared logout
  ends the others. Last, it searches the server's log for the `sso_token`s, the client
  secrets and the password. `TestSSOAcrossInstances` runs two servers on one SQLite database and
  checks that what one starts, ends or changes holds on the other.
- `TestRedact`, `TestFailureLog` and `TestStartProcessOverrides` test the harness: tokens
  and keys are removed from a server log before a failure shows it, the log of a
  server that connects to a database over the network is withheld, and environment overrides reach the server.
- `TestInstancesShareState` starts two servers on one PostgreSQL schema, one key directory
  and one issuer. It checks that both serve the same JWKS, that a token issued by either is
  accepted by the other, and that one refresh token sent to both servers at once revokes
  the session on both. `TestInstancesShareStateMySQL` does the same with a MySQL database
  and `CHABI_TEST_MYSQL_DSN`, and `TestInstancesShareStateMongoDB` with a MongoDB database
  and `CHABI_TEST_MONGODB_DSN`. The first needs `CHABI_TEST_POSTGRES_DSN`. All three
  run in `make test-integration`, not in `make test-e2e`. Without its variable, each is
  skipped, or fails if `CHABI_TEST_REQUIRE_SERVICES=1`. Each has a subtest `SSO` with the
  checks of `TestSSOAcrossInstances`, and a subtest `UserFields` that starts two more servers with
  Redis (it also needs `CHABI_TEST_REDIS_URL`): what one server changes in a field or in an
  application's `token_fields` holds at once on the other.
- **The Redis tests** also need `CHABI_TEST_REDIS_URL`, and run and are skipped in the
  same way. They reach Redis through a proxy that the test can cut off.
  - `TestRedisWithEachDatabase` runs two servers on PostgreSQL, on MySQL and on MongoDB,
    in both cache modes. First it runs all the checks above. Then it disables the application,
    suspends the tenant and changes the client secret. Both servers must apply each
    change at once: with Redis working, after it stops, and after it comes back.
  - `TestRedisWithEachDatabase` also has three single sign-on subtests (not ready to use). `SSO`
    runs the two-server checks. `SSOIgnoresAnOldCopy` clears the sign-in app on a server that has
    lost Redis, and checks that a server that still has the old copy refuses single sign-on at
    once. `SSORedisOutage` signs in, renews, logs out and changes an application's secret while
    Redis is stopped, and checks both servers again when it is back.
  - `TestRateLimitIsSharedThroughRedis` checks that two servers share one limit, and
    that each uses its own when Redis stops.
  - `TestStartsWhileRedisIsDown` checks that a server can start without Redis and use it
    later.

### Browser tests

The Playwright tests in `examples/fullstack/e2e` drive the full-stack example in Chromium.
Three tests: signed-out visitors cannot open notes; sign-up, sign-in, adding a note and
sign-out work; and page JavaScript cannot read the session. They expect the example to be
running already on `http://localhost:3000`. `make test-browser` does not start it and
installs nothing. Start Chabi, the notes API and the web app as described in
[the example's README](../examples/fullstack/README.md). The browser tests themselves make
only a few requests (two sign-ups and one later sign-in), so they need no special settings.
CI starts Chabi with `CHABI_RATE_LIMIT_PER_MINUTE=100000` and `CHABI_RATE_LIMIT_BURST=10000`
to leave extra room, because `verify.py` and the browser tests use one server and one
address; it does not show that either needs them. CI starts the web app with
`SESSION_REFRESH_LEEWAY_SECONDS=58` for `verify.py`'s refresh checks. Then:

```sh
(cd examples/fullstack/e2e && npm ci && npx playwright install chromium)
make -C src test-browser
```

On Linux, `npx playwright install --with-deps chromium` also installs the system packages
(it needs root). `make test-browser` checks, in this order, for Node.js, the installed
packages and an answer from `localhost:3000`, and says which one is missing. Retries,
traces, videos and screenshots are off, and a failure never prints a password, cookie or
token. Chabi's default `log` mailer writes working verification tokens to its log, so
discard or protect that log when you run the stack.

### Smoke tests

The smoke command (`src/tests/cmd/smoke`) checks a running server from the outside over
REST, GraphQL and gRPC. `make smoke` runs it with settings from the environment:

| Variable | Meaning |
|---|---|
| `SMOKE_URL` | Base URL of the server (required) |
| `SMOKE_GRPC_ADDR` | gRPC `host:port`. Required, unless `SMOKE_ARGS` contains `-grpc=false` |
| `SMOKE_VERSION` | The version the server must report (required) |
| `SMOKE_ISSUER` | The issuer the server must report (required) |
| `SMOKE_ARGS` | Extra flags: `-graphql=false`, `-grpc=false`, `-allow-insecure`, `-disposable`, `-timeout=90s` |
| `CHABI_SMOKE_ADMIN_KEY` | The admin key. Used only in disposable mode, and only from the environment: it is never a flag, a Make variable or output |

`make smoke` names every missing setting. Only a built binary exits 0 when every check
passes, 1 when a check fails and 2 for invalid input. `make smoke` runs the command with
`go run`, which returns 1 for any failure of the program, and Make reports a failed recipe as
status 2, so neither exit status tells a failed check from invalid input; read the message
instead, or build the binary and run it:

```sh
(cd src/tests && go build -o ../bin/smoke ./cmd/smoke)
src/bin/smoke -url "$SMOKE_URL" -grpc-addr "$SMOKE_GRPC_ADDR" -version "$SMOKE_VERSION" -issuer "$SMOKE_ISSUER"
```

Failures print fixed text, never what the server sent.

**Read-only mode (the default)** is for a real server. It sends no credentials and changes
nothing. It checks that `/readyz` reports status `ok` and the expected version; that the
discovery document has the expected issuer; that the JWKS holds an RSA key; that an
unauthenticated REST request is refused with 401 in the documented error format; that
GraphQL answers `{ __typename }`; and that the gRPC health check says SERVING. By default,
plain HTTP to a remote host is refused, and gRPC to a remote host always uses verified TLS.
With `-allow-insecure`, plain HTTP is allowed, and gRPC uses plain text for every remote
host, even if that host's gRPC uses TLS. An example with placeholder values:

```sh
export SMOKE_URL=https://id.example.com SMOKE_GRPC_ADDR=id.example.com:443
export SMOKE_VERSION=v0.3.0 SMOKE_ISSUER=https://id.example.com
make -C src smoke
```

**Disposable mode (`-disposable`)** also runs the journeys over REST, GraphQL and gRPC
against a throwaway server, using its admin key. It **creates data**: tenants,
applications, users and roles with random names. That data goes away only when the
temporary server and its database are deleted. **Never run it against a real server.** It
accepts only a local target (`localhost` or a loopback address). The journeys make many
requests from one address, so the example raises the server's rate limits to leave room.

Save this as a script and run it with `bash` from the repository root. The smoke command
does not retry, so the script first waits for the server to answer on `/readyz`; the whole
wait, including the time inside `curl`, ends after 60 seconds, plus at most one more
`curl` timeout and sleep, with a fixed message. A trap stops the temporary server and waits
for it to exit when the script ends normally, fails, or receives Ctrl-C or SIGTERM; it
cannot run if the script is killed with SIGKILL:

```sh
#!/bin/bash
set -u
make -C src build VERSION=smoke-local
export CHABI_ADMIN_KEY="$(openssl rand -hex 24)"
CHABI_DB_DRIVER=memory CHABI_KEYS_DIR="$(mktemp -d)" CHABI_ISSUER=http://localhost:8080 CHABI_GRPC_ADDR=:9090 CHABI_RATE_LIMIT_PER_MINUTE=100000 CHABI_RATE_LIMIT_BURST=10000 src/bin/chabi serve >/dev/null 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null; wait "$server" 2>/dev/null' EXIT
deadline=$((SECONDS + 60))
until curl -fs --max-time 2 localhost:8080/readyz >/dev/null; do
  [ "$SECONDS" -lt "$deadline" ] || { echo "the temporary server did not become ready" >&2; exit 1; }
  sleep 1
done
SMOKE_URL=http://localhost:8080 SMOKE_GRPC_ADDR=localhost:9090 SMOKE_VERSION=smoke-local SMOKE_ISSUER=http://localhost:8080 SMOKE_ARGS=-disposable CHABI_SMOKE_ADMIN_KEY="$CHABI_ADMIN_KEY" make -C src smoke
```

The server's output is discarded because the `log` mailer prints live tokens. When the trap
has run, the server and its in-memory data are gone; the signing keys are in a temporary
directory that you can delete.

## What CI requires

`.github/workflows/ci.yml` runs these jobs on every pull request and on pushes to `master`
and `main`. The workflow cannot make a job required for merging; that is a branch-protection
setting, which this page does not describe. The results are on the pull request itself;
this page does not record them.

| Job | What it requires |
|---|---|
| Core | Formatting, the zero-dependency check, vet, all core tests with `-race` and coverage, and a short fuzz of the token and password parsers. |
| Server binary | `CHABI_TEST_REQUIRE_SERVICES=1`, PostgreSQL, PgBouncer, MySQL, Redis and a MongoDB replica set with three members started from images pinned by version and digest, `go test -v` of `cmd/chabi`, `cache/redis`, `store/mongodb` and `opaque`, then the two-server and Redis end-to-end tests. The job fails unless the output has a `--- PASS:` line for each of `TestPostgresConformance`, `TestPgBouncerConformance`, `TestAdminRenameMigration/postgres`, `TestAdminRenameMigration/pgbouncer`, `TestInstancesShareState`, `TestInstancesShareStateMySQL`, `TestInstancesShareStateMongoDB`, every test in `store/mongodb` that needs a server, the Redis tests (`TestRedisConformance`, `TestRedisKeysExpire`, `TestRedisFrozenThenRecovers`, `TestFullRedisStillClearsOldCopies`, `TestRateLimitIsSharedThroughRedis`, `TestStartsWhileRedisIsDown`, and `TestRedisWithEachDatabase` on each database in each mode) and the MySQL tests (`TestMySQLConformance`, `TestMySQLConcurrentMigration`, `TestMySQLMigrationResumes`, `TestMySQLSchema`, `TestMySQLRejectsTextItCannotStore` and `TestMySQLRetriesDeadlocks`), and the single sign-on storage tests on PostgreSQL and MySQL (`TestPostgresOldSession`, `TestMySQLOldSession`, `TestPostgresSSOMigrationKeepsData`, `TestMySQLSSOMigrationKeepsData`, `TestPostgresCleanupKeepsARenewedSignIn`, `TestMySQLCleanupKeepsARenewedSignIn`, and `TestMySQLSSOMigrationResumes` with each of its subtests), the single sign-on suite on PostgreSQL, PgBouncer, MySQL and MongoDB with each of its groups, the `SSO` subtests of the two-server and Redis tests, `SSOIgnoresAnOldCopy` and `SSORedisOutage` on each database in each mode, and `TestMySQLOPAQUEMigrationResumes` and `TestMySQLWebAuthnMigrationResumes` with each of their subtests, the `WebAuthn…` conformance subtests on PostgreSQL, PgBouncer, MySQL and MongoDB, and the MongoDB tests `TestMongoWebAuthnKeyOnAMFABeingDeleted`, `TestMongoOldApplicationHasNoRP` and `TestMongoDeadKeyDoesNotBlockReRegistration`, the tenant policy conformance subtests (`TenantPolicy`, `SessionAuthMethods` and `SSOSessionAuthMethods`) on PostgreSQL, PgBouncer, MySQL and MongoDB, `TestMySQLTenantPolicyMigrationResumes` with each of its subtests, and the MongoDB tests `TestMongoOldTenantHasNoPolicy` and `TestMongoOldSessionHasNoAuthMethods`, the `ApplicationRoles` conformance subtest on PostgreSQL, PgBouncer, MySQL and MongoDB, and the MongoDB tests `TestMongoOldApplicationHasNoRoles` and `TestMongoApplicationRolesStayInTheirTenant` (`.github/scripts/require-passed.sh`), so a skip cannot pass. The PgBouncer and MongoDB containers are always removed. |
| GraphQL and gRPC transport | Vet and tests with `-race` for each module. |
| Gin adapter and Go examples | Vet and tests of the adapter, and builds of the Go examples. |
| End-to-end tests | `go vet` in `src/tests`, then `make test-e2e`. |
| Example (one per language) | The shared contract script `examples/verify.py` against a real server. |
| Go SDK | The SDK in `sdk/go` (new, not independently reviewed, not published yet): `make test-sdk-go` (unit tests against a fake Chabi), its live tests against a real server, where a test that did not run fails the job, and `verify.py` against its contract application. |
| TypeScript SDK | The SDK in `sdk/typescript/sdk` (new, not independently reviewed, not published): `make test-sdk-typescript` (unit tests against a fake Chabi, type checks, the version check and the check of the packed files), its live tests against a real server, where a skipped test fails the job, and `verify.py` against its contract application. |
| Example full stack | `verify.py` against a production build, then `make test-browser` in Chromium, with raised rate limits. |
| Example single sign-on (not ready to use) | The API walk-through over REST and over GraphQL against a real Chabi, then vet and Go tests with `-race` against a fake Chabi, then the browser tests in Chromium against a real one. The job fails if a browser test is skipped. |
| Container image | Builds the image, checks that it is healthy and that its configured user is `nonroot:nonroot`, then runs the smoke command in disposable mode over REST, GraphQL and gRPC against it, with an admin key generated in the job. |
| Python SDK | For `sdk/python/sdk` (not published): the unit tests against a fake Chabi, `mypy --strict`, a check of the built wheel, the live tests against a real Chabi, where a skip is a failure, and `examples/verify.py` against the SDK's contract application. The unit tests run again on Python 3.10 with the oldest supported dependencies. |
| OpenAPI lint, vulnerability scan | `make lint-openapi` and `make vuln`. |
| Mobile examples | Their own sign-in tests and builds. The apps are not started on a device or emulator. |

Pull request jobs need no repository secrets: credentials are generated in the job or are
obvious dummy values. No job prints an unredacted Chabi server log, because the default `log`
mailer writes live tokens to it. The `e2e` job may print a redacted log: when one of its tests
fails against a server on SQLite (the default) or the memory store, the test prints that
server's log after removing tokens and the admin key. It never prints the log of a server
on any other database.

## What is tested, and where

Locations are relative to `src/`, except the browser tests.

| Layer | Location | What it proves |
|---|---|---|
| JWT | `jwt/` | Round trip; rejection of `alg: none`, HS256 key confusion, other algorithms, wrong key, unknown `kid`, tampered payload or signature, expiry, not-before, issuer, audience, malformed and oversized tokens; JWKS encoding; refusal of weak keys. Fuzzed. |
| Cryptography | `internal/security/` | TOTP against the SHA-1 values in RFC 6238, recovery codes, and the encryption and MACs that protect MFA data. Hashing, salts, work-factor upgrade, malformed hashes, key generation, rotation, file permissions, refusal to overwrite keys. Fuzzed. |
| Storage contract | `internal/store/storetest/` | One suite run against the memory store, SQLite, MySQL, MongoDB, PostgreSQL, and PostgreSQL through PgBouncer in transaction mode: CRUD, constraints, pagination, filters, atomic counters, single-use tokens and codes under concurrency, cascades, expiry purge, tenant isolation, MFA changes by many writers at once, and injection payloads stored inertly. Single sign-on storage: settings that a stale edit cannot undo, links from sessions, renewals where only one of eight wins, ends that always win over a renewal, deletes, and cleanup that keeps any shared sign-in a session still links to. Tenant policy: a new tenant reads back `off` and zeros, each policy field survives updates, reads and lists, the update stays a compare-and-swap, and the sign-in app setting and the policy do not disturb each other; the sign-in methods of a session and of a shared sign-in survive, a session without them reads back empty, and a renewal replaces them. Application roles: assigned, listed and unassigned within one tenant only, and removed with the role or the application. Groups: roles and members within one tenant only, a user's direct and group roles merged with their sources, what a delete takes with it, and the three limits, also when many requests race. |
| MongoDB | `store/mongodb/` | Records never outlive their parents, even when adding and deleting overlap, requests are cancelled or inserts fail; transactions block only deletes; deletes finish under constant sign-ins and cover many sessions; a changing primary loses no confirmed write and lets no token be used twice; index checks; exact text; and safety settings the DSN cannot weaken. For single sign-on: linearizable checks, ending and revoking in groups, and cleanup that keeps a shared sign-in renewed while it runs. |
| Invitations (new, not independently reviewed) | `internal/store/storetest/invitations.go`, `internal/service/invitations_test.go`, `invitation_accept_test.go`, `invitation_opaque_test.go`, `store/mongodb/invitations_test.go`, `cmd/chabi/invitations_test.go` | On every store: one open invitation for an address also when many invite it at once, one account from several acceptances at once, a race with a revocation, and the clean-up. In the service: a former administrator's invitation refused, one answer for every token that does not work, an existing account never changed, an address verified only by a mailed token, and no token, address or value in the audit trail or the log. With OPAQUE, a stand-in for the protocol. On MongoDB: acceptances that stop after each step, or lose their claim, and what the next call or the clean-up makes of them |
| Shared cache | `internal/cache/`, `internal/store/cached/`, `cache/redis/` | Encryption, and refusal of forged, moved or expired copies; changes seen at once by every instance; slow readers, overlapping writes and writes that may not have been saved; failed, frozen, full and returning servers; limits on database load; expiry of every key. `cachetest` runs the same rules against real Redis and an in-memory version. |
| Memory cache | `internal/store/cached/`, `internal/server/` | The storage contract and single sign-on rules over the cache; expiry with a test clock; writes and deletes removing the copy; slow readers; the limits on records and bytes; a copy for each caller; and the setting that turns it on. |
| Use cases | `internal/service/` | Registration, login, enumeration resistance, lockout and recovery, refresh rotation, reuse detection, concurrent refresh, logout, forged and stale tokens, introspection, RBAC, email verification, password reset and change, client authentication, tenant suspension and isolation. MFA: no session before the second step, codes used only once, guesses counted at the same time, longer locks, refused tokens, missing or wrong keys, and legacy sign-in refused. Tenant policy: limits and effective values never weaker than the server's, the password minimum and lockout on every path, the MFA rule on every first step, `admins`, enrolment tokens bound to their application and user and confirmed once under concurrency, no session before the first code, old sessions refused at their next check, MFA that cannot be turned off, the policy read past the cache, and `amr` and `auth_time` that say only what was checked and survive refresh. |
| OPAQUE module | `opaque/` | The test vectors of RFC 9807 (Appendix C.1.1 and C.1.2, ristretto255-SHA512) through the library; the suite pinned byte for byte, and refusal of a client with other Argon2id options; key derivation compared with a library server given the derived keys; refusal of short keys and of another key's records; fake records that are the same for the same ID and never sign in; malformed messages; concurrent use. |
| WebAuthn module | `webauthn/` | Registration and sign-in with a software authenticator (`softkey`, which is for tests only) holding ES256, EdDSA and RS256 keys, with the `none` and `packed` statement formats; user verification not required; a counter that stays at zero; Android and localhost origins; refusal of a wrong origin (also `http` for a host that is not localhost, and cross-origin), a wrong RP ID hash, wrong challenge, missing user presence, bad signature, wrong type, tampered client data, an unsupported algorithm, another credential, a credential ID that is too long and garbage; the extension. No minimum RSA key size is enforced. |
| WebAuthn storage and use cases | `internal/store/storetest/webauthn.go`, `internal/service/webauthn_test.go`, `webauthn_rp_test.go` | On every store: the application's two fields, keys kept apart by tenant, user, MFA record and RP ID, a credential ID given once for each RP ID, keys that stop counting with their MFA record, a use recorded once under concurrency, challenges consumed once under concurrency, expired challenges deleted, and deletes. In the service: adding needs the password and a code, a registration or challenge works once and is bound to its user, application and kind, the limit of 10 keys, removal, keys ending with MFA, counting before checking and the shared lock, the sign-count rule, a failed use conflict, WebAuthn never mixed with a code, the authorization request, a changed RP ID, users with an OPAQUE record, and no verifier meaning `not_found`. |
| OPAQUE storage and use cases | `internal/store/storetest/` (`OPAQUERecords`, `OPAQUELogins`, `OPAQUEConsumeRace`, `OPAQUEDeletes`, `UserIDsAreUnique`), `internal/service/opaque_test.go` | On every store: one record for each user, set together with the password hash; a sign-in used once under concurrency; expired sign-ins deleted; a user ID given to one user only. In the service: unknown emails answered like known ones, attempts counted and the lock checked at the start, a sign-in bound to its application and used once, MFA after the proof, records retired by a password set another way, registrations that give their record to one user only, and the 5-minute rule for users without a password. |
| Social sign-in providers | `internal/social/` (`TestAuthorizationURL`, `TestGoogleIDTokenRules`, `TestGitHubEmailRules`, `TestExchangeSendsVerifier`, `TestProviderHTTPLimits`, `TestJWKSRotation`, `TestBodyCapBoundary`, `TestExchangeHonoursContext`) | The URLs the providers are sent to and their parameters (S256, nonce, scopes); every Google ID token rule (signature, algorithm, `kid`, issuer, audience, `azp`, expiry, `iat`, nonce, `email_verified`, `hd`), each refused when broken; GitHub's primary and verified email; the verifier sent and matching; the 10 second timeout, no redirects, the 1 MiB cap, non-2xx answers and GitHub's 200 with an `error`; how Google's keys are cached and refetched; the production endpoints. |
| Generic OpenID Connect providers | `internal/social/` (`egress_test.go`, `oidc_test.go`, `exchange_test.go`, `exchange_timeout_test.go`, `idtoken_test.go`), `internal/netguard/`, `internal/service/social_oidc_admin_test.go`, `social_oidc_test.go`, `discovery_slots_test.go`, `internal/store/storetest/social.go` (`IdentityProviderOIDCFields`, `ExternalIdentityIssuer`) | Which URLs and addresses may be called, no redirect and no proxy; discovery, its cache and limits; each ID token rule, refused when broken; the token endpoint's authentication; one deadline for a whole exchange; configuration and its limits; how many providers can be created at the same time; off by default; the secret never shown; sign-up only with a trusted and verified email; nothing linked by email; a state bound to its provider and issuer; links not inherited by another issuer; the new fields on every store. |
| Links at a password reset | `internal/service/social_reset_test.go` | Every link removed, with a password and with OPAQUE, also with social sign-in off; the reset fails when they cannot be removed; the second removal after the sessions end; the reset email. |
| Social sign-in fake providers | `internal/social/socialtest/` | One local HTTP server that plays Google and GitHub for tests, and one that plays a generic provider with a discovery document. It signs real RS256 ID tokens and publishes the key in a JWKS, so the code under test runs its real verification. Tests set accounts, break one field of a token, make a provider fail, and move the clock. It checks the PKCE verifier and the client secret, and refuses a code used twice. It is for tests only. |
| Social sign-in storage and use cases | `internal/store/storetest/social.go`, `internal/service/social_test.go`, `social_link_test.go`, `social_admin_test.go`, `passwordless_test.go` | On every store: provider settings kept apart by tenant, a provider account linked to one user and one account per provider for each user, linking under concurrency, a state used once under concurrency, expired states deleted, and deletes with the user. In the service: sign-up off by default, no takeover by email, a state used once, expiring after 10 minutes and bound to application, provider, flow, user and authorization request, the redirect URI checked at start and finish, MFA still applied, locked and disabled users refused, the wrong-password count kept, a removed or disabled provider, audited failures with their reasons, linking and unlinking needing the password, the last sign-in method kept, users without a password, secrets never shown or logged. |
| HTTP API | `internal/httpapi/` | Full flows over real HTTP; the envelope and headers; malformed JSON, unknown fields, oversized and deeply nested bodies; injection payloads; privilege escalation against every management endpoint; cross-tenant access; CORS; rate limiting; proxy header trust; metrics. |
| OAuth 2.0 | `internal/httpapi/oauth_test.go` | Authorization code flow with PKCE: the JSON authorization request, verifier enforcement, single use, replay revocation, expiry, client and tenant binding, redirect-URI validation, browser-origin checks, refusal of form posts, enumeration resistance and lockout, and that no endpoint serves markup, sets a cookie or redirects. |
| OpenID Connect | `internal/httpapi/oidc_legacy_test.go` | ID token contents per scope, `nonce`, userinfo, discovery, and refusal of ID tokens as access tokens. `alg_test.go` checks `at_hash`, and `oauth_test.go` checks `prompt` and `max_age`. |
| Tutorial compatibility | same file | The original endpoints end to end, plus the hardening around them: no enumeration, single-use challenges and login tokens, lockout, no cross-redemption of codes between flows, and that the mode is off by default. |
| API description | `internal/httpapi/openapi_test.go` | Every served route is in `api/openapi.yaml` and every documented route is served. |
| Go guard and Gin adapter | `guard/`, `adapters/gin/` | Middleware decisions, JWKS caching, key rotation, behaviour during a Chabi outage, protection against JWKS-fetch flooding. |
| Go SDK | `../sdk/go/` | The SDK (new, not independently reviewed, not published yet) against a fake Chabi: token checks and the key cache, one refresh for many callers, storage and sign-out, that no secret is printed, and a comparison with `api/openapi.yaml`. `live/` repeats the main flows against a real Chabi. |
| Process | `cmd/chabi/` | The real binary wiring: configuration, migrations, serving, restart with data and keys intact, MFA after a restart and with a missing or wrong key, graceful shutdown, and the CLI commands. |
| Other languages | `examples/verify.py` | The same 37 black-box checks against each example application and a live Chabi. |
| Smoke and journeys | `tests/smoke/`, `tests/journey/`, `tests/cmd/smoke/` | The smoke checks, the journeys over REST, GraphQL and gRPC, and the command's input handling, with tests that no secret or server text reaches the output. |
| Single sign-on (not ready to use) | `internal/service/ssotest/` | One suite of rules and timing cases, run on every store. It pauses a sign-in, a renewal or a code exchange at a chosen store call and runs a logout, another renewal or a settings change there. It covers time limits at their edges, one winner among many renewals, a logout against many uses, a new `sso_token` that was not delivered, and the tenant's MFA rule. Its runners are `TestSSORules` (memory, `internal/service`), `TestSSORulesThroughTheCache` (both cache modes, `internal/store/cached`), `TestSQLiteSSORules`, `TestPostgresSSORules`, `TestPgBouncerSSORules` and `TestMySQLSSORules` (`cmd/chabi`), and `TestMongoSSORules` (`store/mongodb`). `TestMongoSSOLogoutHoldsAcrossAStepDown` repeats the logout while the primary steps down. The [review checklist](design/sso-review-checklist.md) names the test for each rule. |
| End to end | `tests/e2e/` | Real server processes: the journeys, default rate limits, both smoke modes, and two servers sharing one PostgreSQL schema, MySQL database or MongoDB database, with and without Redis. Those servers also share MFA: a code sent to both at once works on only one, and they count wrong codes together. They share OPAQUE sign-in too: what one starts, the other finishes. OPAQUE sign-up, sign-in, switch, reset, the authorization code flow and MFA with the library's own client. Single sign-on (not ready to use) over REST, GraphQL and gRPC, and across two servers. |
| Browser | `../examples/fullstack/e2e/` | The full-stack example in Chromium: sign-up, sign-in, notes, sign-out, and a session that page JavaScript cannot read. |
| Single sign-on example (not ready to use) | `../examples/sso/` | Go tests of the sign-in app and the web apps, browser tests of all three programs in Chromium, and an API walk-through that checks each answer over REST and GraphQL. |

## Which test covers which feature

Each cell names a test that exercises the feature through that API. REST tests are in
`src/internal/httpapi`, GraphQL tests in `src/transport/graphql` and gRPC tests in
`src/transport/grpc`; the names are the Go test functions.

| Feature | REST | GraphQL | gRPC |
|---|---|---|---|
| Authentication: register, sign in, refresh, sign out, introspection | `TestFullIntegrationFlow` | `TestSignUpSignInRefreshLogout` | `TestSignUpSignInRefreshLogout` |
| Token revocation over all three, and introspection without the envelope, which is a REST format: formats, who may revoke, errors, rate limits, the MFA rule, the audit event | `TestRevocationEndpoint`, `TestRevocationUnderTheMFARule`, `TestPlainIntrospection`, `TestPlainIntrospectionNeedsAConfidentialClient`, `TestRevocationAndIntrospectionAreThrottled` | `TestRevokeToken` | `TestRevoke` |
| Sender-constrained tokens (DPoP; new, not independently reviewed): bound tokens, a proof for each request, refusals, the application setting | `TestDPoPOverREST`, `TestTokenEndpointReportsProofErrors`, `TestGarbageProofIsNeverAnsweredWithABearerToken`, `TestProofURLComesFromTheIssuer`, `TestRequireDPoPNeedsATenantAdmin` | `TestDPoP`, `TestGarbageProofIsNeverAnsweredWithABearerToken`, `TestOneProofServesOneDocument`, `TestApplicationRequireDpop` | `TestDPoP`, `TestGarbageProofIsNeverAnsweredWithABearerToken`, `TestProofNamesTheMethod`, `TestApplicationRequireDPoP` |
| Email: verification and password reset | `TestEmailFlowsOverHTTP`, `TestRequestEmailVerificationOverHTTP` | `TestEmailVerificationAndPasswordReset` | `TestEmailVerificationAndPasswordReset` |
| OAuth 2.0 and OpenID Connect: authorization code with PKCE, ID tokens, userinfo | `TestAuthorizationCodeFlowWithPKCE`, `TestOpenIDConnect` | `TestAuthorizationCodeFlowWithPKCE`, `TestOpenIDConnect` | `TestAuthorizationCodeFlowWithPKCE`, `TestOpenIDConnect` |
| Self-service: profile, own sessions, password change | `TestFullIntegrationFlow` (profile), `TestSessionSelfService` | `TestSignUpSignInRefreshLogout` (profile), `TestSelfService` | `TestSignUpSignInRefreshLogout` (profile), `TestSessionSelfService` |
| MFA: setup, both sign-in flows, recovery codes, turning it off, administrator reset | `TestMFAOverHTTP`, `TestMFAAuthorizeOverHTTP`, `TestMFAResetByAdministrators` | `TestMFA`, `TestMFAAuthorize`, `TestMFACallers` | `TestMFA`, `TestMFAAuthorize`, `TestResetUserMFA` |
| Tenants | `TestManagementCRUD` | `TestManagementRoundTrip` | `TestTenantManagement` |
| Applications | `TestManagementCRUD` | `TestManagementRoundTrip` | `TestApplicationManagement` |
| Users | `TestManagementCRUD` | `TestManagementRoundTrip` | `TestUserRoleAndSessionManagement` |
| Roles and permissions | `TestManagementCRUD` | `TestManagementRoundTrip` | `TestUserRoleAndSessionManagement` |
| Groups (new): create, change and delete, roles and members, the limits, where a permission comes from, paging, the audit events, administrators only | `TestGroupsOverREST`, `TestEffectivePermissionsNameTheGroups`, `TestGroupAuditNamesTheCaller`, `TestGroupPatchAsForRoles`, `TestPrivilegeEscalation`, `TestCrossTenantAccessIsDenied` | `TestGroupsOverGraphQL`, `TestGroupLimitCodes`, `TestCreateGroupTakesNoIdempotencyKey`, `TestTenantAdministratorManagesGroups`, `TestUpdateGroupNullKeepsTheValue`, `TestGroupPaging`, `TestCrossTenantAccessIsDenied` | `TestGroupsOverGRPC`, `TestGroupLimitsOverGRPC`, `TestGroupWritesNameTheTenantAdministrator`, `TestUpdateGroupFields`, `TestGroupCursorPaging`, `TestCrossTenantAccessIsDenied` |
| User fields (new): declarations, the sign-up form, values and their checks, `token_fields`, damaged values, no hidden field for a user | `TestUserFieldRoutes`, `TestSignUpFieldsRoute`, `TestFieldValuesOverREST`, `TestTokenFieldsOverREST`, `TestOwnProfileNeedsANameOrAField`, `TestOPAQUERegistrationTakesFieldValues`, `TestRefusalsDoNotTellOfAHiddenField`, `TestThePlaceholderHasNoValuesOfTheExistingUser`, `TestADamagedValueStaysInTheStore`, `TestNoUserSeesAHiddenField` | `TestGraphQLUserFields`, `TestGraphQLSignUpFields`, `TestGraphQLFieldNumbers`, `TestGraphQLFieldsNullAndAbsent`, `TestGraphQLFieldValuesAreChecked`, `TestGraphQLTokenFields`, `TestGraphQLDamagedFieldValue`, `TestAliasedSignUpFieldsAreThrottled`, `TestGraphQLNoUserSeesAHiddenField` | `TestGRPCUserFields`, `TestGRPCUserFieldLimit`, `TestGRPCSignUpFields`, `TestGRPCFieldValues`, `TestGRPCRequiredFieldAtSignUp`, `TestGRPCTokenFields`, `TestGRPCDamagedValues`, `TestGRPCNoUserSeesAHiddenField` |
| Invitations (new): create, list, read, send again and revoke; inspect and accept, also with OPAQUE; the token shown only when it is not mailed, and in no log; one answer for every token that does not work; the application's credentials; administrators only; rate limits, errors | `TestInvitationsOverREST`, `TestInvitationTokenHandedOver`, `TestInvitationList`, `TestInvitationRefusals`, `TestAcceptedNameAndFields`, `TestOPAQUEInvitationOverREST`, `TestInvitationClients`, `TestInvitationTokensThatOpenNothing`, `TestInvitationCallsAreRateLimited`, `TestInvitationTokensAreNotLogged`, `TestOpenAPIDescribesInvitations` | `TestInvitationsOverGraphQL`, `TestInvitationCodes`, `TestInvitationInProgress`, `TestInvitationAccess`, `TestOPAQUEInvitationOverGraphQL`, `TestInvitationDisabledTenantOrApplication`, `TestAliasedInvitationMutationsAreThrottled`, `TestInvitationTokenIsInNoErrorAndNoLog` | `TestInvitationsOverGRPC`, `TestInvitationOPAQUE`, `TestInvitationNamePresence`, `TestInvitationSendEmailPresence`, `TestInvitationLifetime`, `TestInvitationFieldPresence`, `TestInvitationBadTokensLookTheSame`, `TestInvitationCodes`, `TestListInvitationsOverGRPC`, `TestInvitationAccess`, `TestInvitationClient`, `TestInvitationRPCsAreThrottled`, `TestInvitationTokenIsNotShown`, `TestInvitationRefusalsAreREST` |
| Sessions: list and end a user's sessions as an administrator | `TestAdminSessionRevocation` (list and end), `TestManagementCRUD` (a disabled user has no active sessions) | `TestManagementRoundTrip` | `TestUserRoleAndSessionManagement` |
| Audit events: list and filter | `TestFullIntegrationFlow` | `TestManagementRoundTrip` | `TestUserRoleAndSessionManagement` |
| Audit export (new): order, cursor, filters, the events held back, limits, errors, tenant isolation | `TestAuditExportOverREST`, `TestAuditExportIsTenantScoped`, `TestAuditExportErrorsUseTheEnvelope`, `TestAuditExportDeclaresItsLength` | `TestAuditExport`, `TestAuditExportTimes`, `TestOneAuditExportPerRequest`, `TestAuditExportContinuesFromREST`, `TestFailedAuditExportKeepsOtherFields`, `TestCrossTenantAccessIsDenied` | `TestExportAuditEvents`, `TestAuditEventsWithInvalidUTF8`, `TestCrossTenantAccessIsDenied` |
| Webhooks (new): endpoints of a tenant and server-wide, the secret shown once, scopes, off without a key, deliveries, test and redelivery, rate limits, errors | `TestWebhooksOverREST`, `TestWebhookSecretIsShownOnce`, `TestWebhookRoutesAreTenantScoped`, `TestWebhookRoutesNeedTheKey`, `TestWebhookTestIsThrottled` | `TestWebhooks`, `TestWebhookScopes`, `TestWebhookSecretIsShownOnce`, `TestWebhooksWithoutAKey` | `TestWebhookService`, `TestWebhookScopes`, `TestWebhookEmptyTenantIsRefused`, `TestWebhookSecretIsShownOnce`, `TestWebhooksWithoutAKey` |
| Security keys (WebAuthn; new): add, list, remove, sign in with `/auth/login/mfa` and `/oauth/authorize`, public clients, off without a verifier, rate limits, errors | `TestWebAuthnOverHTTP`, `TestWebAuthnAuthorizeOverHTTP`, `TestWebAuthnOffWithoutVerifier`, `TestLoginMFACodeOnlyIsUnchanged`, `TestWebAuthnRoutesAreRateLimited` | `TestWebAuthn`, `TestWebAuthnAuthorize`, `TestWebAuthnErrors`, `TestWebAuthnIsRateLimited` | `TestWebAuthn`, `TestWebAuthnAuthorize`, `TestWebAuthnErrors`, `TestWebAuthnIsRateLimited` |
| Sign in with Google or GitHub (new): provider administration, sign-in and sign-up, link and unlink, the authorization code flow, off without a key, rate limits, errors, the secret never shown | `TestSocialOverHTTP`, `TestSocialAuthorizeOverHTTP`, `TestSocialOffWithoutKey`, `TestSocialRoutesAreRateLimited`, `TestIdentityProvidersNeedTenantAdmin` | `TestSocial`, `TestSocialAuthorize`, `TestSocialErrors`, `TestSocialOffWithoutKey`, `TestSocialIsRateLimited`, `TestIdentityProviderSecretNotExposed` | `TestSocial`, `TestSocialAuthorize`, `TestSocialErrors`, `TestSocialOffWithoutKey`, `TestSocialIsRateLimited`, `TestIdentityProviderSecretNotExposed` |
| Generic OpenID Connect providers (new): configuration, sign-up and sign-in, errors, off without the switch | `TestGenericProviderOverHTTP`, `TestGenericProvidersOffOverHTTP` | `TestGenericProvider`, `TestGenericProvidersOff` | `TestGenericProvider`, `TestGenericProvidersOff` |
| OPAQUE sign-in (experimental): sign-up, sign-in, MFA, switch, reset, authorization request, origins, base64url fields, off without a key | `TestOPAQUESignUpAndSignIn`, `TestOPAQUESignUpAnswersAlike`, `TestOPAQUEMFAAfterTheProof`, `TestOPAQUESwitchAndReset`, `TestAuthorizeWithOPAQUE`, `TestAuthorizeWithOPAQUEOfAnotherApplication`, `TestOPAQUERoutesCheckTheOrigin`, `TestOPAQUEBase64`, `TestOPAQUERoutesAreOffWithoutAKey` | `TestOPAQUEGraphQLSignUpAndSignIn`, `TestOPAQUEGraphQLSignUpAnswersAlike`, `TestOPAQUEGraphQLClient`, `TestOPAQUEGraphQLLockedAtStart`, `TestOPAQUEGraphQLSwitchAndReset`, `TestOPAQUEGraphQLBase64`, `TestOPAQUEGraphQLAuthorize`, `TestOPAQUEGraphQLMFAAfterTheProof`, `TestOPAQUEGraphQLUnderTheMFARule`, `TestOPAQUEGraphQLAndRESTShareASignIn`, `TestOPAQUEGraphQLNothingLogged`, `TestOPAQUEGraphQLOff`, `TestOPAQUEGraphQLThrottled` | `TestOPAQUEGRPCSignUpAndSignIn`, `TestOPAQUEGRPCSignUpAnswersAlike`, `TestOPAQUEGRPCClient`, `TestOPAQUEGRPCLockedAtStart`, `TestOPAQUEGRPCSwitchAndReset`, `TestOPAQUEGRPCAuthorize`, `TestOPAQUEGRPCMFAAfterTheProof`, `TestOPAQUEGRPCUnderTheMFARule`, `TestOPAQUEGRPCNothingLogged`, `TestOPAQUEGRPCOff`, `TestOPAQUEGRPCThrottled` |

Notes:

- The discovery document and the JWKS are plain HTTP documents. They are tested through REST
  (`TestOpenIDConnect` for discovery, `TestFullIntegrationFlow` for the JWKS) and are not
  offered over GraphQL or gRPC. The legacy tutorial endpoints have their own tests in
  `oidc_legacy_test.go`.
- `TestJourneys` in `src/tests/e2e` runs one journey over each API against a real process:
  it covers tenants, applications, registration, sign-in, role assignment and its effect on
  a refreshed token, sign-out and refresh-token reuse.
- Refusals such as privilege escalation and cross-tenant access are tested in each API too:
  `TestPrivilegeEscalation` and `TestCrossTenantAccessIsDenied` for REST (in `api_test.go`),
  and the `security_test.go` files of the GraphQL and gRPC modules.
- **A new operation needs a row in `src/tests/e2e/operations_test.go`.**
  `TestTransportsOfferTheSameOperations` compares `openapi.yaml`, the GraphQL schema and the protos with
  that table, and fails when an operation is missing from an API or from the table.

### When a hidden field could reach a user

A value of a [user field](user-fields.md) (new, not independently reviewed) that users may not see
must be in no answer to a user. Each API has a test with a list of its **exits**, the operations that
answer with a user, about one, or with tokens. The test calls each one for a user who has a hidden and
a visible value:

| API | Test and list (`userExits`) | Where it finds the operations |
|---|---|---|
| REST | `TestNoUserSeesAHiddenField`, `internal/httpapi/exits_test.go` | The answers in `api/openapi.yaml` |
| GraphQL | `TestGraphQLNoUserSeesAHiddenField`, `transport/graphql/exits_test.go` | The types in the schema |
| gRPC | `TestGRPCNoUserSeesAHiddenField`, `transport/grpc/exits_test.go` | The message descriptors |

`TestEveryUserExitIsListed` (`internal/service`) has the same list for the methods of the service, and
`TestViewsAreMadeInOnePlace` checks that only `views.go` makes the view of a user.

**When one fails because an operation is not in the list,** you have added an exit:

1. Decide who reads the answer: the user, or an administrator of the tenant.
2. Return the type for that reader from the service, `UserView` or `AdminUserView`. Never convert one
   into the other.
3. Add the operation to `userExits` with a call that gets a real answer. Do not take the operation
   out of what the test looks at.

**When one fails because a user sees the hidden value,** the answer has the wrong view. The REST test
trusts `openapi.yaml`, so an answer that is described there without its user schema is not noticed.

## Conventions

- **Time is injected.** Services take a clock, so expiry, lockout and token lifetime
  tests advance time instead of sleeping.
- **Security tests assert the refusal.** A test for "cannot do X" must fail if the
  check is removed. When adding a security rule, break it on purpose once and confirm
  a test notices.
- **Tests of damaged field values read the service's log.** `testutil.NewEnv` discards it, so such a
  test passes its own logger, and checks that the line names the user and the field and has no value.
- **New storage behaviour goes in `storetest`**, never in a backend-specific test, so
  every backend has to honour it.
- **HTTP tests use a real listener** (`httptest.NewServer`), so the middleware chain is
  exercised, not bypassed.
- **Fast hashing in tests.** Tests configure a low PBKDF2 iteration count; a separate
  test pins the production default.
- **The spec cannot drift.** Adding a route without documenting it fails the build.

## Verifying the examples

With Chabi running and `examples/setup.sh` done:

```sh
set -a; . examples/.env; set +a
(cd examples/golang/standard-library && go run .) &
python3 examples/verify.py http://localhost:9001
```

The script registers a user, signs in, checks rejection of tampered and
wrong-audience tokens, grants roles, refreshes, waits for a real token to expire,
logs out and replays a refresh token. See [examples/README.md](../examples/README.md).

## What is not tested

Stated plainly, so nobody assumes otherwise:

- **Load and performance.** There are no benchmarks or load tests.
- **Releases and published images.** The release workflow and the images it publishes are
  not tested. CI builds an image and smoke-tests that build, not a published one.
- **A real SMTP provider.** Delivery is tested against small SMTP servers inside the tests,
  with the mailer package and with the real server wiring (`server.Run`) inside the test
  process. They offer neither STARTTLS nor
  authentication, so TLS, credentials and the behaviour of a provider are not tested.
- **Several servers behind a load balancer, or on different hosts.** `TestInstancesShareState`
  runs two server processes on one machine, with one PostgreSQL schema, one key directory
  and one issuer. The MySQL and MongoDB versions are the same. There is no load balancer,
  no second host and no key directory on shared network storage.
- **MongoDB with TLS, `mongodb+srv://` or a managed service, network splits, sharded
  clusters, and versions other than 8.0.** Refusing a server outside a replica set is
  tested without a real one. All three members run on one host.
- **Security keys with a real browser, phone or hardware key.** The tests use a software
  authenticator. Nothing runs `navigator.credentials`, the Android and iOS origin rules
  against a real app, or a real PIN or biometric check. There is no independent review.
- **Sign in with Google, GitHub or a generic provider against real providers.** The tests use
  local fake providers and never call a real one, so consent screens, the providers' rate limits,
  their account-recovery and email rules, and changes to their APIs are not tested. Nothing
  runs a browser through a provider's pages. There is no independent review.
- **MFA with a real authenticator app.** The tests create their own codes. They check the
  content of the QR code address, but do not scan one. Of the examples, only the full-stack
  apps and the single sign-on sign-in app ask for the second step; the others and the
  mobile apps do not support MFA.
- **Single sign-on (not ready to use): what its tests leave out.** Nothing was tried on a phone, and
  there is no mobile example. The tenant's MFA rule with single sign-on is tested in the service, not on
  two servers. The suite covers it on every store, but turning the rule on while a call runs is tested on
  every store at one step only (just before the code is stored), and at the others on the memory store.
  `SSORedisOutage` has never been seen to fail.
  The full list is in the [review checklist](design/sso-review-checklist.md#4-what-was-not-tested).
  There is no independent review.
- **Other browsers, and other apps.** The browser tests run Chromium only, and only against
  the full-stack, admin console and single sign-on examples.
- **The mobile apps on a phone, emulator or simulator.** CI runs their sign-in tests against
  a live Chabi and builds them, but never starts the apps.
