# Migrating from Keyora

CHABI was called **Keyora** up to and including version 0.2.0. The software is the
same: the same identity core, the same REST, GraphQL and gRPC APIs, the same data. This
page lists everything the rename changed and what, if anything, you need to do.

Most installations need **no immediate action**: old setting names keep working, the
database is migrated automatically, and issued tokens stay valid. Plan the renames
below before KEYORA_ support is removed in a future release.

## What changed

| | Keyora (≤ 0.2.0) | CHABI (≥ 0.3.0) | Still accepted? |
|---|---|---|---|
| Environment variables | `KEYORA_*` | `CHABI_*` | **Yes**, with a startup warning naming each one |
| Built-in admin permission | `keyora:admin` | `chabi:admin` | Renamed in the database automatically |
| Built-in admin role | `keyora-admin` | `chabi-admin` | Renamed in the database automatically |
| Default SQLite file | `data/keyora.db` | `data/chabi.db` | **Yes**: an existing `keyora.db` is used while `chabi.db` does not exist |
| Binary and CLI | `keyora` | `chabi` | No |
| Container image | `ghcr.io/rabbicse/keyora` | `ghcr.io/rabbicse/chabi` | Old images stay where they are |
| Go module | `github.com/rabbicse/keyora` | `github.com/rabbicse/chabi/src` | No (and the code moved to `src/`) |
| Gin adapter package | `keyoragin` | `chabigin` | No |
| gRPC package | `keyora.v1` (Go: `keyorapb`) | `chabi.v1` (Go: `chabipb`) | No |
| gRPC error domain (`ErrorInfo.domain`) | `keyora` | `chabi` | No |
| Prometheus metrics | `keyora_*` | `chabi_*` | No |
| `WWW-Authenticate` realm | `keyora` | `chabi` | No |
| Prefix of new opaque tokens | `kyr_`, `kys_`, `kyc_`, `kyv_`, `kyp_` | `chr_`, `chs_`, `chc_`, `chv_`, `chp_` | Old tokens and client secrets keep working |
| Compose services and volumes | `keyora`, `keyora-*` | `chabi`, `chabi-*` | See [Docker Compose](#docker-compose) |

Not changed: token format and claims, the issuer (it is whatever `CHABI_ISSUER` says),
the signing keys and their directory, REST paths and payloads, GraphQL schema, and
the database schema apart from the two renamed rows per tenant.

## Upgrade steps

### 1. Settings

Rename `KEYORA_` to `CHABI_` in your environment, secrets manager, systemd units and
Compose files. Until you do, Chabi reads the old names and logs:

```
WARN read settings under their pre-rename KEYORA_ names; rename them to CHABI_ ... variables=KEYORA_ADMIN_KEY,KEYORA_ISSUER
```

If both names are set, the `CHABI_` one wins. `chabi healthcheck` also falls back to
`KEYORA_HTTP_ADDR`.

### 2. Database

Nothing to do: migration `0004_rename_admin_to_chabi` runs at startup (or with
`chabi migrate` when `CHABI_AUTO_MIGRATE=false`). Take a backup first, as for any
upgrade. It:

1. renames permissions your tenants created whose name starts with `chabi:`, and roles
   named `chabi-admin`, to `custom-<old name>`. Before 0.3.0 that prefix was not
   reserved; without this step a tenant's own `chabi:admin` permission would start
   granting administrator access. IDs, grants and role assignments are kept.
2. renames `keyora:admin` to `chabi:admin` and `keyora-admin` to `chabi-admin`.
   Permissions are linked to roles by ID, so every administrator keeps their access.

Both `chabi:` and `keyora:` are reserved from now on: neither can be used for a new
permission.

**Signed-in administrators keep working.** Chabi's management API looks up the
caller's permissions in the database on every request, so it sees `chabi:admin` as
soon as the migration has run. Access tokens issued before the upgrade still *carry*
`keyora:admin` in their `permissions` claim until they are refreshed (at most the
access token lifetime, 15 minutes by default).

**If your own services check for `keyora:admin`** in tokens, change them to
`chabi:admin`. Accepting both for one access-token lifetime after the upgrade avoids
a gap.

**SQLite.** If your DSN names `chabi.db` (the new default, and the container image's
`file:/data/chabi.db`) and that file does not exist but `keyora.db` does in the same
directory, Chabi opens `keyora.db` and logs a warning. Stop Chabi and rename the file
(and any `-wal` and `-shm` files next to it) to silence the warning:

```sh
cd /path/to/data && for f in keyora.db*; do mv "$f" "chabi${f#keyora}"; done
```

### 3. Binary, image and Compose

Install the `chabi` binary or use the `ghcr.io/rabbicse/chabi` image (if the registry
answers *denied*, build it from the source as [getting started](getting-started.md) shows). The command-line
interface is unchanged apart from its name: `chabi serve`, `chabi migrate`,
`chabi keygen`, `chabi healthcheck`.

#### Docker Compose

The Compose files now name the service `chabi` and the volumes `chabi-*`, and Compose
prefixes volume names with the project name (by default, the directory name). An
upgraded stack therefore starts with **new, empty volumes**. To keep your data:

- **SQLite stack** (`deploy/docker-compose.sqlite.yml`): copy the old volume into the
  new one before starting the new stack. `docker volume ls` shows the exact names.

  ```sh
  docker volume create <project>_chabi-data
  docker run --rm -v <old-project>_keyora-data:/from -v <project>_chabi-data:/to \
    alpine sh -c 'cp -a /from/. /to/'
  ```

  `keyora.db` inside it is picked up automatically (see above).

- **PostgreSQL stack** (`docker-compose.yml`): the bundled database user and database
  are now `chabi` instead of `keyora`. Dump the data **before** switching to the new
  Compose file, while the old stack is still running, then restore it into the new
  one:

  ```sh
  # with the old checkout
  docker compose exec -T postgres pg_dump -U keyora -d keyora --no-owner > chabi.sql
  docker compose down
  # with the new checkout
  docker compose up -d postgres
  docker compose exec -T postgres psql -U chabi -d chabi < chabi.sql
  docker compose up -d
  ```

  Copy the signing keys volume (`keyora-keys` → `chabi-keys`) the same way as the
  SQLite volume; otherwise every issued token becomes invalid.

### 4. Integrations

- **Go:** change imports from `github.com/rabbicse/keyora/...` to
  `github.com/rabbicse/chabi/src/...`, `keyorapb` to `chabipb` and `keyoragin` to
  `chabigin`. The `guard` and `jwt` APIs are unchanged.
- **gRPC clients:** regenerate from `src/transport/grpc/proto/chabi/v1`. The full
  method names changed (for example `/chabi.v1.AuthService/Login`), so old stubs get
  `Unimplemented`. If you match on `ErrorInfo.domain`, expect `chabi`.
- **Monitoring:** rename `keyora_` to `chabi_` in dashboards and alerts.
- **REST and GraphQL clients:** no changes.

### 5. Repository

The repository moves from `github.com/rabbicse/keyora` to
`github.com/rabbicse/chabi`. If it was renamed on GitHub, the old URL redirects; still,
point existing clones at the new one:

```sh
git remote set-url origin git@github.com:rabbicse/chabi.git
```
