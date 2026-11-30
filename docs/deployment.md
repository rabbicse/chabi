# Deployment

## Choosing a setup

For experiments there is also an in-memory store (`CHABI_DB_DRIVER=memory`), which
loses everything on exit.

| | SQLite | PostgreSQL (direct or through PgBouncer) or MySQL |
|---|---|---|
| Moving parts | One binary, one data directory | Chabi plus a database server |
| Instances | Exactly one | One or more behind a load balancer |
| Backups | Copy a file | Your existing database tooling |
| Fits | Small and medium installations, internal tools, edge | Anything needing redundancy or more than one instance |

All three have the same tables and pass the same storage test suite. MySQL has its own
migration files, because its SQL differs. Chabi cannot move data from one database to
another.

## Running it

### Binary

Build from a checkout (Go 1.26+ for the server binary):

```sh
make -C src build               # → src/bin/chabi, static, no cgo
set -a; . ./.env; set +a
./src/bin/chabi
```

A systemd unit:

```ini
[Unit]
Description=Chabi identity server
After=network-online.target

[Service]
User=chabi
EnvironmentFile=/etc/chabi/chabi.env
ExecStart=/usr/local/bin/chabi serve
Restart=on-failure
StateDirectory=chabi
WorkingDirectory=/var/lib/chabi
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/chabi

[Install]
WantedBy=multi-user.target
```

`/etc/chabi/chabi.env` should be readable only by root and the `chabi` user.

### Container

```sh
docker build -t chabi:0.2.0 --build-arg VERSION=0.2.0 src
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -v chabi-data:/data \
  -e CHABI_ADMIN_KEY="$CHABI_ADMIN_KEY" -e CHABI_ISSUER=https://id.example.com chabi:0.2.0
```

The image is distroless, runs as a non-root user, keeps all state under `/data`, and
has a health check. It serves REST and GraphQL on port 8080 and gRPC on port 9090; drop
`-p 9090:9090`, or set `CHABI_GRPC_ADDR=` to an empty value, if you do not use gRPC. Compose files: [`docker-compose.yml`](../docker-compose.yml)
(PostgreSQL) and [`deploy/docker-compose.sqlite.yml`](../deploy/docker-compose.sqlite.yml).

### Kubernetes probes

```yaml
livenessProbe:  { httpGet: { path: /livez,  port: 8080 } }
readinessProbe: { httpGet: { path: /readyz, port: 8080 } }
terminationGracePeriodSeconds: 30    # above CHABI_SHUTDOWN_TIMEOUT (20s)
```

Mount the signing keys from a Secret at `CHABI_KEYS_DIR`.

## Reverse proxy and TLS

Chabi speaks plain HTTP and expects a proxy to terminate TLS. Examples:
[`deploy/nginx.conf`](../deploy/nginx.conf), [`deploy/Caddyfile`](../deploy/Caddyfile).

1. Set `CHABI_ISSUER` to the public `https://` URL. This also turns on HSTS.
2. Bind Chabi to localhost or a private network (`CHABI_HTTP_ADDR=127.0.0.1:8080`).
3. Set `CHABI_TRUST_PROXY_HEADERS=true` and make the proxy **overwrite**
   `X-Forwarded-For` with the address it saw. Chabi uses the right-most entry; if the
   proxy merely appends to a client-supplied header behind another hop, rate limiting
   and audit IPs can be wrong.
4. Block `/metrics` from the internet.

The GraphQL API is on the same listener (`POST /graphql`), so the proxy rules above
cover it. The gRPC API has a listener of its own (`CHABI_GRPC_ADDR`), also plaintext:
bind it to localhost or a private network and let the proxy terminate TLS and forward
HTTP/2 to it. Both example files contain a block for that. The proxy must overwrite
`x-forwarded-for` for gRPC as well. Leave `CHABI_GRPC_ADDR` empty if you do not use
gRPC.

## Several instances

With PostgreSQL or MySQL you can run any number of instances. They must share:

- the database;
- **the same signing keys** — distribute `CHABI_KEYS_DIR` to every instance (a
  read-only secret mount works well). Chabi generates a key only when the directory
  is empty, so provision keys before first start to avoid each instance inventing its
  own;
- the same `CHABI_ISSUER` and `CHABI_ADMIN_KEY`.

Migrations take a lock in the database, so instances starting together do not race.
The rate limiter is per instance.

## MySQL

Chabi needs **MySQL 8.0.17 or later** and is tested on 8.4. **MariaDB does not work:** it
does not have the `utf8mb4_0900_bin` collation that Chabi's tables use. Create an empty
database and a user for Chabi:

```sql
CREATE DATABASE chabi;
CREATE USER 'chabi'@'%' IDENTIFIED BY '…' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, REFERENCES ON chabi.* TO 'chabi'@'%';
```

```sh
CHABI_DB_DRIVER=mysql
CHABI_DB_DSN='chabi:…@tcp(mysql.internal:3306)/chabi?tls=true'
```

`tls=true` encrypts the connection and checks the server's certificate against the
system's trusted authorities. Without a `tls` option, the connection is not encrypted.
[`deploy/docker-compose.mysql.yml`](../deploy/docker-compose.mysql.yml) is a local example
without TLS.

- **Send every query to one primary server.** Reading from a replica, or writing to more
  than one server, can let a used token or revoked session be accepted again.
- **Back up before upgrading.** MySQL saves each schema change as it happens, so a failed
  migration can leave some changes in place. Fix the cause and start Chabi again, and it
  will continue from that migration.
- **Deadlocks** are retried up to four times. After that, the request fails.

## PostgreSQL behind PgBouncer

Chabi works through PgBouncer in **transaction pooling** mode, which lets many Chabi
connections share a small number of PostgreSQL connections. Point the DSN at PgBouncer
and set one flag:

```sh
CHABI_DB_DRIVER=postgres
CHABI_DB_DSN=postgres://chabi:…@pgbouncer:6432/chabi
CHABI_DB_PGBOUNCER=true
```

A complete stack is in [`deploy/docker-compose.pgbouncer.yml`](../deploy/docker-compose.pgbouncer.yml).

What the flag changes, and why it is needed: in transaction mode two consecutive
statements can run on different PostgreSQL connections, so nothing may depend on
session state.

| Session feature | Chabi |
|---|---|
| Named prepared statements | Not used when `CHABI_DB_PGBOUNCER=true`. Parameters are still bound, never interpolated. |
| Session advisory locks | Not used. Migrations take a transaction-level lock inside one transaction. |
| `SET`, temporary tables, `LISTEN` | Never used. |
| Multi-statement transactions | Used, and safe: PgBouncer pins a connection for the duration of a transaction. |

Without the flag, expect errors such as `prepared statement "stmtcache_…" already
exists`. PgBouncer 1.21+ can track prepared statements itself
(`max_prepared_statements`); the flag makes Chabi independent of that setting and of
the pooler's version.

Sizing: `CHABI_DB_MAX_OPEN_CONNS` may exceed PgBouncer's `default_pool_size`; it must
stay within `max_client_conn` across all Chabi instances. The storage test suite runs
through PgBouncer with prepared-statement support disabled and more client connections
than server connections.

## Signing keys

Losing the keys invalidates every access token in circulation (sessions survive:
clients refresh and get tokens signed by the new key). Leaking them lets an attacker
mint tokens for any user of any tenant. Back them up, and restrict who can read them.

Rotate:

```sh
chabi keygen           # adds <UTC timestamp>.pem; the newest name signs
# distribute the new file to every instance, then restart them
```

Old keys remain in the JWKS, so existing tokens keep verifying. Verifiers pick up the
new key when they meet its `kid`. Remove an old key file only after your longest
access-token lifetime has elapsed since the rotation.

If a key is compromised: generate a new one, **delete** the compromised file, restart.
Tokens signed with it stop verifying as soon as verifiers refresh their JWKS cache
(up to five minutes with the default cache headers).

### Changing the signing algorithm

A service that accepts only the old algorithm refuses tokens signed with the new one, so
update the services first. **Upgrading from 0.2.0 or earlier is such a change:** those
versions always use RS256, and access tokens now default to RS512. Their `guard` and
`jwt` packages accept only RS256.

1. Before upgrading, set `CHABI_ACCESS_TOKEN_ALG=RS256`. Upgrade every Chabi instance.
   Older instances refuse RS512 tokens, so do not switch while any are still running.
2. Make every service that verifies access tokens accept both algorithms, for example
   `["RS256", "RS512"]`. Go services need this version of `guard` or `jwt`, which accept
   both by default.
3. Set `CHABI_ACCESS_TOKEN_ALG=RS512` (or remove it) and restart every instance. At this
   version, instances accept each other's tokens even while their settings differ.
4. When your longest access-token lifetime has passed, remove RS256 from your services.

To keep RS256, stop after step 1. ID tokens have their own setting,
`CHABI_ID_TOKEN_ALG`, which still defaults to RS256.

## Secrets

| Secret | Where it should live |
|---|---|
| `CHABI_ADMIN_KEY` | Secret manager or orchestrator secret, injected as an environment variable. |
| Database password (in `CHABI_DB_DSN`) | Same. |
| `CHABI_SMTP_PASSWORD` | Same. |
| Signing keys | A mounted secret or an encrypted volume. |
| Application client secrets | In each application's own secret store. Chabi cannot show them again. |

Do not bake any of these into images or commit them. `.env` files are for development.
To rotate the admin key, restart with a new value; the old one stops working at once.

## Upgrades and migrations

Migrations are embedded in the binary, numbered, and **forward-only**; there are no
down migrations.

1. Back up the database.
2. Read the changelog for the versions you are crossing.
3. Either start the new version (it migrates on startup), or run `chabi migrate`
   first with `CHABI_AUTO_MIGRATE=false`.

To roll back a release that migrated the schema, restore the backup.

## Backup and restore

Back up two things together: **the database** and **the signing keys**.

**SQLite.** The database runs in WAL mode, so do not copy the file while Chabi is
running unless you use SQLite's online backup:

```sh
sqlite3 /var/lib/chabi/data/chabi.db ".backup '/backups/chabi-$(date +%F).db'"
tar -czf /backups/chabi-keys-$(date +%F).tar.gz -C /var/lib/chabi/data keys
```

Or stop Chabi and copy `chabi.db`, `chabi.db-wal` and `chabi.db-shm` together.

**PostgreSQL.**

```sh
pg_dump --format=custom --file=chabi-$(date +%F).dump "$DATABASE_URL"
pg_restore --clean --if-exists --dbname="$DATABASE_URL" chabi-2026-11-23.dump
```

Use continuous archiving for point-in-time recovery if you need it.

**MySQL.**

```sh
mysqldump --single-transaction --no-tablespaces --result-file=chabi-$(date +%F).sql chabi
mysql chabi < chabi-2026-11-23.sql
```

**Restore.** Stop Chabi, restore the database and the keys directory, start Chabi.
Sessions created after the backup are gone, so those users sign in again. If you
restore the database but not the keys, sign-in works and all previously issued access
tokens fail until clients refresh.

Encrypt backups: they contain personal data, and the key archive is a master
credential. Test a restore before you need one.

## Monitoring

- **Probes:** `/livez` (process up), `/readyz` (database reachable).
- **Metrics** at `/metrics`: `chabi_http_requests_total{method,route,status}`,
  `chabi_http_request_duration_seconds` (histogram), `chabi_uptime_seconds`.
- **Logs:** one JSON line per request with `request_id`, `route`, `status`,
  `duration_ms`, `ip`.

Worth alerting on: 5xx rate, `/readyz` failing, a rise in `401`/`423`/`429` on
`/api/v1/auth/login` (credential stuffing), and the audit events
`token.reuse_detected` and `user.locked`.

Expired tokens and sessions are purged hourly by the server itself.

## Sizing note

Each login computes one PBKDF2 hash (600,000 iterations), which is deliberately
expensive — tens to a few hundred milliseconds of one CPU core, depending on hardware.
Login throughput is therefore bounded by CPU: roughly cores divided by that time.
Token verification, refresh and everything else are cheap by comparison. Measure on
your own hardware before sizing; no load testing has been published for this release.
