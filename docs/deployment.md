# Deployment

## Choosing a setup

For experiments there is also an in-memory store (`CHABI_DB_DRIVER=memory`), which
loses everything on exit.

| | SQLite | PostgreSQL (direct or through PgBouncer), MySQL or MongoDB |
|---|---|---|
| Moving parts | One binary, one data directory | Chabi plus a database server |
| Instances | Exactly one | One or more behind a load balancer |
| Backups | Copy a file | Your existing database tooling |
| Fits | Small and medium installations, internal tools, edge | Anything needing redundancy or more than one instance |

All four pass the same storage test suite. The three SQL databases have the same tables,
but MySQL has its own migration files, because its SQL differs. MongoDB keeps the same
information in collections, and works differently in [some ways](#mongodb). Chabi cannot
move data from one database to another.

## Running it

### Binary

Build from a checkout (Go 1.27+ for the server binary):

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
docker build -t chabi:0.3.0 --build-arg VERSION=0.3.0 src
docker run -d --name chabi -p 8080:8080 -p 9090:9090 -v chabi-data:/data \
  -e CHABI_ADMIN_KEY="$CHABI_ADMIN_KEY" -e CHABI_ISSUER=https://id.example.com chabi:0.3.0
```

The image is distroless, runs as a non-root user, keeps all state under `/data`, and
has a health check. It serves REST and GraphQL on port 8080 and gRPC on port 9090; drop
`-p 9090:9090`, or set `CHABI_GRPC_ADDR=` to an empty value, if you do not use gRPC. Compose files: [`docker-compose.yml`](../docker-compose.yml)
(PostgreSQL) and [`deploy/docker-compose.sqlite.yml`](../deploy/docker-compose.sqlite.yml).

### Kubernetes probes

```yaml
livenessProbe:  { httpGet: { path: /livez,  port: 8080 } }
readinessProbe: { httpGet: { path: /readyz, port: 8080 } }
terminationGracePeriodSeconds: 60    # above CHABI_SHUTDOWN_TIMEOUT (20s); 30 is enough without webhooks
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
5. If clients use [DPoP](authentication.md#sender-constrained-tokens-dpop) (new, not
   independently reviewed), **forward the path unchanged.** A proof names the address the client
   called, and Chabi compares it with `CHABI_ISSUER` followed by the path it receives. If the
   proxy rewrites or re-encodes the path, or `CHABI_ISSUER` is not the public address, every
   proof fails with `invalid_dpop_proof`, reason `url`. A path prefix works if it is part of
   `CHABI_ISSUER` and the proxy removes it. The query is not compared. Forward the `DPoP` header
   (`dpop` metadata for gRPC) too.

The GraphQL API is on the same listener (`POST /graphql`), so the proxy rules above
cover it. The gRPC API has a listener of its own (`CHABI_GRPC_ADDR`), also plaintext:
bind it to localhost or a private network and let the proxy terminate TLS and forward
HTTP/2 to it. Both example files contain a block for that. The proxy must overwrite
`x-forwarded-for` for gRPC as well. Leave `CHABI_GRPC_ADDR` empty if you do not use
gRPC.

## Several instances

With PostgreSQL, MySQL or MongoDB you can run any number of instances. They must share:

- the database;
- **the same signing keys** — distribute `CHABI_KEYS_DIR` to every instance (a
  read-only secret mount works well). Chabi generates a key only when the directory
  is empty, so provision keys before first start to avoid each instance inventing its
  own;
- the same `CHABI_ISSUER` and `CHABI_ADMIN_KEY`;
- **the same `CHABI_MFA_KEY`**, if you use MFA, and accurate clocks. With a different key,
  an instance cannot check any user's codes or recognise the others' `mfa_token`s;
- **the same `CHABI_SOCIAL_KEY` and `CHABI_SOCIAL_OIDC`**, if you use sign-in with Google,
  GitHub or a provider that a tenant names. With a different key, an instance cannot read
  the providers' client secrets or the sign-in state another instance made.
- **the same `CHABI_WEBHOOK_KEY`**, if you use webhooks, and accurate clocks. An instance with
  another key cannot sign deliveries: see [webhooks](#webhooks).

Instances can start together. With PostgreSQL and MySQL, migrations take a lock in the
database. With MongoDB, creating the same index more than once is safe.
Each instance has its own rate limit, unless [Redis](#redis) shares it.

## Memory cache

`CHABI_MEMORY_CACHE_TTL` keeps applications and tenants, which Chabi looks up on almost
every sign-in, in each instance's own memory. It is off by default, works with every
database except `memory`, and needs no other server.

```sh
CHABI_MEMORY_CACHE_TTL=10s   # from 1s to 1m; 0 or unset is off
```

**Instances do not tell each other about changes.** A change made through one instance
applies to that instance's next lookup. Every other instance can use its old copy for
up to `CHABI_MEMORY_CACHE_TTL`. Until then it can still, for example:

- accept a disabled application, or an application of a suspended tenant;
- accept a client secret that has been rotated, and refuse the new one;
- use a redirect URI that has been removed, or refuse one that has been added;
- apply any other old setting of the application;
- accept an application that has been deleted.

A token issued in that window lives its full lifetime. Services that check tokens
locally accept it until it expires. Introspection and Chabi's own API read the database:
they refuse a user's token once the tenant is suspended or the application is deleted,
and introspection reports a client-credentials token as inactive once its application is
disabled or deleted or its tenant is suspended. Disabling an application does not by
itself end its users' sessions, so their access tokens stay active.

A change made directly in the database can go unnoticed for as long, by every instance.
So can a change whose request ended in an error and that the database applied later. If
you cannot accept this, leave the memory cache off, or use [Redis](#redis), which all
instances share.

- **The scope is the same as the Redis cache's.** Users, sessions, roles, tokens, codes
  and failed sign-in counts are never cached. Managing records, checking users' tokens
  and checking the token sent for introspection always use the database. "Not found"
  and errors are not cached.
- **Each instance keeps at most 10,000 records, in at most 64 MiB** (fixed). The 64 MiB
  counts the encoded records and their keys, not the memory of the whole process. A
  record over 64 KiB, such as an application with very long redirect URIs, is not kept
  and is read from the database each time. Expired copies are freed first. When the cache is
  still full, the copy that expires soonest makes room.
- **Use one cache at a time.** With Redis, set `CHABI_CACHE_MODE=off` to use the memory
  cache. Redis can still share the rate limit.
- **After restoring a database backup,** restart every instance.

## Redis

Redis is optional and works with any database. It does two jobs, and you can turn off
either one:

| Job | Setting | What it does |
|---|---|---|
| **Cached lookups** | `CHABI_CACHE_MODE` | Keeps the application and its tenant, which Chabi looks up on almost every sign-in |
| **Shared rate limits** | `CHABI_RATE_LIMIT_SHARED` | Counts each client address across all instances |

```sh
CHABI_REDIS_URL='rediss://chabi:…@redis.internal:6379/0'
CHABI_REDIS_SECRET="$(openssl rand -hex 32)"   # the same on every instance
```

[`deploy/docker-compose.redis.yml`](../deploy/docker-compose.redis.yml) adds Redis to
the PostgreSQL, MySQL or MongoDB stack for local use. It does not use TLS.

**The database stays the source of truth.** Users, sessions, roles, tokens, codes and
failed sign-in counts are never cached, so Redis never holds the only copy of anything
important. Managing records, checking users' tokens and checking the token sent for
introspection always use the database. Only identifying the calling application can use
the cache.

### Choosing a cache mode

Both modes save to the database first, and both remove the old copy before doing so. If
Redis is working, a finished change applies to every instance straight away, except between two versions
[during some rolling upgrades](#upgrades-and-migrations).

| Mode | After a change | Choose it if |
|---|---|---|
| `cache-aside` (default) | The next lookup reads the database and caches the record | You are not sure |
| `write-through` | Chabi reads the saved record back and caches it before replying | You want the next lookup to be cached too. Each change does a little more work |

There is no write-behind mode. It would confirm changes before they reach the database,
so a failure could lose them.

### If Redis fails

- **Chabi keeps working, and starts without Redis.** `/readyz` does not check Redis.
- **Lookups read the database.** Each instance loads a given record at most once at a
  time, however many requests need it. The database must be able to handle this extra
  work.
- **The rate limit stays on.** Each instance uses its own limit, which also counts
  requests made before the failure.
- **Waits are short.** A call to Redis takes at most 250 ms. After three failures in a
  row, an instance stops using Redis. It tries again every 2 seconds, and starts using
  Redis again when it answers.
- **A change saved during the failure is not undone by it.** After any failed call, an
  instance ignores copies made before Redis next answered it. An instance that could
  not remove an old copy keeps trying until it can, or until the copy has expired.

**In rare cases, an instance can use an old copy for up to `CHABI_CACHE_TTL`,** plus any
difference between the servers' clocks. It could then still accept a disabled
application or an old client secret. All of these must be true: Redis failed during the
change, the instance that made it has not yet removed the copy (for example, because it
stopped or still cannot reach Redis), and another instance noticed no failure. Losing
recent Redis data can have the same effect, such as when a replica takes over. Use a
short time, or `CHABI_CACHE_MODE=off`, if you cannot accept this. Keep the servers'
clocks in sync.

### Running Redis

- **Use one address that always reaches the primary server,** such as a single server
  or a managed service. Redis Cluster, Sentinel and reading from replicas are not
  supported. Chabi is tested with Redis 8.4.
- **Keep it private.** Use TLS, a password, and a Redis user of its own. That user needs
  `PING`, `MGET`, `EVAL` and `EVALSHA`, plus the commands the scripts use: `GET`, `SET`,
  `DEL`, `HMGET`, `HSET`, `PEXPIRE` and `TIME`. A database other than 0 also needs
  `SELECT`.
- **Set `maxmemory-policy noeviction`.** When Redis is full, Chabi can still remove old
  copies and otherwise works without it. Other policies may remove the records that
  stop old copies from being stored. Every key expires, so persistence is not needed.
- **Protect `CHABI_REDIS_SECRET`.** Cached records are encrypted with it, so access to
  Redis alone is not enough to read or forge one. But someone who can write to Redis can
  delete records, reset shared rate limits, or put back a copy until it expires.
- **To change the secret,** briefly stop every instance, then start them all with the
  new one. While instances use different secrets, a change made through one does not
  remove the others' copies, and they do not share rate limits. Do the same when you
  change `CHABI_REDIS_URL`, `CHABI_CACHE_MODE` or `CHABI_CACHE_TTL`.
- **Give each Chabi deployment its own secret,** even if they use the same Redis.
- **After restoring a database backup,** wait for `CHABI_CACHE_TTL` before starting
  Chabi, or delete its keys from Redis.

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
- **Deadlocks** are retried up to four times. After that, the request fails. A migration is not
  retried: start Chabi again.

## MongoDB

Chabi needs a MongoDB **replica set**, because it uses transactions to delete records. It
refuses standalone servers and sharded clusters. It is tested with MongoDB 8.0 without
TLS. It has not been tested with TLS, `mongodb+srv://` addresses, or managed services
such as Atlas, so test those yourself first.

Turn on access control, and create a user that can use only Chabi's database:

```js
db.getSiblingDB("chabi").createUser({
  user: "chabi",
  pwd: passwordPrompt(),
  roles: [{ role: "readWrite", db: "chabi" }],
});
```

```sh
CHABI_DB_DRIVER=mongodb
CHABI_DB_DSN='mongodb://chabi:…@mongo1.internal,mongo2.internal,mongo3.internal/chabi?replicaSet=rs0&tls=true'
```

The DSN must include the database name. Percent-encode any special characters in the
password. If you created the user in another database, add `authSource`. Without
`tls=true`, a `mongodb://` connection is not encrypted.
[`deploy/docker-compose.mongodb.yml`](../deploy/docker-compose.mongodb.yml) is a local
example with one member and no TLS.

### Running MongoDB

- **Use at least three members, on separate hosts.** A replica set with one member cannot
  keep working if that member fails.
- **Allow at least 64,000 open files** for each member, as MongoDB recommends. MongoDB
  crashes if it runs out, and some Docker versions allow only 1,024. The Compose example
  sets this limit. With `docker run`, use `--ulimit nofile=64000:64000`.
- **Chabi waits for a new primary.** If the primary changes, most requests wait for the new
  one instead of failing. Each operation can take up to 15 seconds, including this wait,
  unless the request has its own limit or the DSN sets `timeoutMS`. Deleting a user or an
  application can take up to 5 minutes. With Redis caching on, deleting an application
  can take only 10 seconds.
- **The DSN cannot weaken these settings.** Writes wait until most members have saved them
  to their journal. Reads use the primary and return only data that most members have.
  The driver retries reads and writes when that is safe. During a network split, the old
  primary may briefly answer reads with older data.
- **The schema is a list of indexes.** Chabi creates missing indexes at startup. If one has
  the right name but different keys or options, Chabi leaves it alone and does not start.
  With `CHABI_AUTO_MIGRATE=false`, it also does not start if one is missing, so after
  upgrading to a version that adds indexes (passkeys add two, roles for machine clients one,
  DPoP one, groups four, user fields one, invitations five), run `chabi migrate` first.
  Unique indexes are what prevent two users in a tenant from having the same email address,
  so never remove them while Chabi is running. Chabi does not check any other indexes you add, so
  do not add ones that are unique or that delete records (`expireAfterSeconds`).

### Invitations on MongoDB

[Invitations](authentication.md#invitations) are new and not independently reviewed. On a SQL database,
accepting one is a single transaction. On MongoDB it is several writes: Chabi reserves the invitation
for a minute, creates the user, then closes the invitation.

- **If Chabi stops in between,** the invitation can answer `409 invitation_in_progress` for up to a
  minute. The next call that accepts or revokes the invitation, or the hourly clean-up, then finds out
  whether the user was created. If so, it closes the invitation as accepted. Until then it is shown as
  `pending`, and sending it again or inviting the address again answers `409 email_taken` and does not
  close it. A person who tries again gets `409 email_taken` too: the account exists, so they sign in or
  reset the password.
- **Such an acceptance can lack its audit events.** If the person tries again with a password, the events
  are written then, with `recovered` = `true`. A new start with OPAQUE (experimental) answers `email_taken`
  and writes none. The `grants_admin` of these events says what the roles and groups give at that moment,
  not what they gave when the user was created, and skipped roles and groups are not listed. If a
  revocation or the clean-up closes the invitation instead, there is no `invitation.accepted` and no
  `user.registered`. Chabi's log then has a warning, `closed an invitation whose acceptance had stopped
  halfway`, with `tenant_id` and `invitation_id`. The invitation has the `user_id`.
- **After deleting a user, revoke a pending invitation for that address too.** If Chabi stopped before it
  closed the invitation, and you delete the user before it is closed, the link works again.
- **Keep the clocks of all servers synchronised.** If they differ by more than about 40 seconds, an
  account can remain although its invitation was revoked. A server whose clock is ahead can also block an
  invitation (`invitation_in_progress`) for as long as it is ahead.
- **A create that answers `409 conflict` can have revoked the earlier invitation.** No audit event then says
  that it was revoked.
- **An invitation that is closed late can be deleted at once.** The 30 days count from when the user was
  created. The clean-up keeps an invitation that it cannot close or read, logs an error, and tries again an hour
  later.

### Fixing an index

If an index is not what Chabi needs, the error names it and shows the first difference in
brackets, such as `users.tenant_id_1_email_1 (partialFilterExpression)`. A wrong index can
let two users have the same email address, or delete records that Chabi still needs. To
replace it:

1. Back up the database, and **stop every Chabi instance**. Nothing prevents duplicates
   while a unique index is missing.
2. Remove the index, using the collection and name from the error:

   ```js
   db.getSiblingDB("chabi").users.dropIndex("tenant_id_1_email_1")
   ```

3. Run `chabi migrate`, which creates it again. If that fails with a duplicate key error,
   the old index let duplicates in. The error, which is also logged, shows a duplicated
   value, such as an email address. Decide which records to keep, fix the others, and run
   it again.
4. Start Chabi.

If the error shows `collation` for every index in a collection, the collection itself
probably has a default collation, and replacing its indexes does not help. MongoDB cannot
change that setting, so the records have to be moved to a new collection without one.

### What works differently

With MongoDB, some changes are not saved all at once:

- **Ending all of a user's sessions,** for example after a password reset, can stop
  partway and leave some active. Doing it again ends the rest.
- **Deleting a user or an application** stops new sign-ins first. It then deletes the
  sessions in batches of up to 100, and the record itself last. Each batch is deleted
  completely or not at all. If this stops partway, the record remains, nobody can sign in
  with it, and **its remaining sessions may keep working**. Delete it again to finish.
- **If Chabi stops while adding a record** for a user, application or session that is being
  deleted, the new record can be left behind. So can one whose save timed out. A leftover
  session, token or code cannot be used, because its secret was never sent to anyone. A
  leftover legacy credential can keep its username in use.
- **If Chabi stops while deleting a batch,** MongoDB can keep the records in that batch
  locked for up to a minute. Other records are not affected.
- **Deleted roles and permissions stop applying immediately.** References to them may
  remain in the database, but Chabi ignores them.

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
| Redis password (in `CHABI_REDIS_URL`) and `CHABI_REDIS_SECRET` | Same. |
| `CHABI_SMTP_PASSWORD` | Same. |
| `CHABI_MFA_KEY` | Same, **and backed up apart from the database**. See [the MFA key](#the-mfa-key). |
| `CHABI_OPAQUE_KEY`, if you use OPAQUE sign-in | Same, **and backed up apart from the database**. Every instance needs the same value, and it cannot be changed or lost while anyone uses OPAQUE sign-in. |
| `CHABI_SOCIAL_KEY`, if you use sign-in with Google, GitHub or another provider | Same, **and backed up apart from the database**. Every instance needs the same value. If it is changed or lost, configure the providers again. |
| `CHABI_WEBHOOK_KEY`, if you use webhooks | Same, **and backed up apart from the database**. Every instance needs the same value. If it is changed or lost, rotate the secret of every endpoint: see [webhooks](#webhooks). |
| Signing keys | A mounted secret or an encrypted volume. |
| Application client secrets | In each application's own secret store. Chabi cannot show them again. |

Do not bake any of these into images or commit them. `.env` files are for development.
To rotate the admin key, restart with a new value; the old one stops working at once.

### Social sign-in

[Sign in with Google or GitHub](authentication.md#sign-in-with-google-or-github) is new, not
independently reviewed, and off until `CHABI_SOCIAL_KEY` is set. Chabi itself calls the
providers during a sign-in, so it needs outbound HTTPS to:

- Google: `oauth2.googleapis.com` (the token endpoint) and `www.googleapis.com` (the signing
  keys);
- GitHub: `github.com` (the token endpoint) and `api.github.com`.

The browser goes to `accounts.google.com` and `github.com` and comes back to your app, not
to Chabi, so Chabi needs no inbound route for it. Each call has a 10 second timeout, so a
provider outage makes sign-ins fail with `external_sign_in_failed` and does not stop
anything else. If Chabi runs behind an egress filter, allow those hosts.

**With [`CHABI_SOCIAL_OIDC`](configuration.md#social-sign-in)** (new, not independently
reviewed), Chabi also calls the [providers that tenants
name](authentication.md#a-generic-openid-connect-provider): the issuer's host, and the hosts
of the token endpoint and the keys, which can be others.

- **Allow direct HTTPS to them.** Chabi ignores the proxy environment variables for these
  calls, so a network that reaches the internet only through a proxy cannot use these
  providers.
- **The providers need public addresses.** Chabi
  [refuses others](security.md#generic-openid-connect-providers). A tenant only sees
  `provider_unreachable`; look for `provider_address_blocked` in the log, which names the
  provider and the tenant.
- **On a host with IPv6 only,** providers that have only IPv4 cannot be reached through the
  NAT64 prefix `64:ff9b::/96`, because Chabi refuses it. Give the host an IPv4 route.
- **If your network has a NAT64 prefix of its own** in public IPv6 space, Chabi does not
  recognise it. Block it for Chabi, or a tenant administrator could reach internal IPv4
  addresses through it.
- **An egress filter is a good second barrier** in any case: block your internal networks for
  Chabi, except the database and what else it needs.

### Webhooks

[Webhooks](integration.md#receiving-webhooks) are new, not independently reviewed, and off
until `CHABI_WEBHOOK_KEY` is set. Every instance with the key looks for work each second and
sends it.

- **Outbound HTTPS.** The sending instances connect to the endpoints directly, on whatever port
  their URLs name, and need DNS. They use no proxy, even if `HTTPS_PROXY` is set. Set
  `CHABI_WEBHOOK_WORKER=false` on instances that may not connect out, and leave it on for at
  least one. If none sends for about 7 days, waiting events are dropped.
- **Slots.** An instance has at most 20 sends in flight, and at most 5 for one tenant. If there are
  more events than that can carry, or many endpoints that do not answer, add sending
  instances: each brings its own 20. What is dropped because it waited about 7 days is
  logged at `warn` once an hour, as a number: `webhook events expired before they could be sent`.
- **Endpoints must have public addresses.** A private, loopback or link-local address is
  refused, and no setting allows one.
- **An IPv6-only host that reaches IPv4 through NAT64** cannot call endpoints that have only an IPv4
  address: the translated addresses (`64:ff9b::/96`) are refused. Send from an instance with IPv4.
- **The key.** With another key, or a lost one, the stored signing secrets cannot be opened. The
  log has an error that names `CHABI_WEBHOOK_KEY`, and each delivery is tried again on the
  usual schedule for about 23 hours, with the reason `secret_unreadable`, before it fails.
  This does not count against the endpoint. Put the right key back within that time and
  nothing is lost. If the key is gone, set a new one, rotate the secret of every endpoint, give
  each receiver its new secret, and send the failed deliveries again.
- **Turning webhooks off again.** Without `CHABI_WEBHOOK_KEY`, endpoints can be neither listed nor
  deleted (`403 webhooks_unavailable`), and they stay in the database with their sealed secrets:
  delete them first if you do not want them back. With the key set again, deliveries that were
  waiting for up to about 7 days are sent.
- **PostgreSQL.** Every audit event inserts, updates and deletes a row of `webhook_outbox`, and
  a delivery is updated several times. On a busy server, check that autovacuum keeps up with
  `webhook_outbox` and `webhook_deliveries`; if dead rows pile up, looking for work gets slower.
- **Clocks.** An instance reserves what it is about to send for one minute. The further apart the
  clocks of two instances are, the likelier it is that an event is sent twice. A receiver
  refuses a signature that is more than a few minutes away from its own clock.
- **A shutdown can take about 40 seconds** if the database does not answer, because an
  instance first records the results it already has. Give the container more time than that
  before it is killed; what a killed instance had not recorded is sent again.
- **Logs.** A failed attempt is logged at `info` with the delivery, the endpoint, the status and
  a short reason, never with the URL, a signature or a secret. **Changes to a server-wide
  endpoint are in the log only, at `info`**, so `CHABI_LOG_LEVEL=warn` hides them. The errors of
  the database driver are logged as they are and can name the database host.

### The MFA key

`CHABI_MFA_KEY` protects the data that Chabi needs to check MFA codes. **Do not change,
remove or lose it while anyone uses MFA.** Chabi still starts without the right key, but
those users cannot sign in, because it never falls back to only the password:

- **If the key is missing,** their sign-in fails with `internal_error`, and the log says
  that `CHABI_MFA_KEY` is not set. Chabi also warns about this at startup.
- **If it is the wrong key,** they are still asked for a code, but sign-in then fails with
  `internal_error`. The log says that the stored secret cannot be decrypted. This does not
  count as a wrong code.

Nobody's MFA is lost, so putting the right key back fixes both. **If the key is lost,** an
administrator must turn MFA off for each affected user, after checking who is asking. The
users can then set it up again with the new key.

If the key **and** the database may have leaked, someone else may be able to create
users' codes. Turn MFA off for every user who has it, set a new key, and ask them to turn
it on again. **Until they do, only their password protects their account.** There is no
way to change the key without doing this, or to do it for everyone at once.

## Upgrades and migrations

Migrations are embedded in the binary, numbered, and **forward-only**; there are no
down migrations.

1. Back up the database.
2. Read the changelog for the versions you are crossing.
3. Either start the new version (it migrates on startup), or run `chabi migrate`
   first with `CHABI_AUTO_MIGRATE=false`.

With `CHABI_AUTO_MIGRATE=false`, do not skip `chabi migrate`. On MongoDB, Chabi does not start
while an index is missing. On SQLite, PostgreSQL and MySQL it does not check: it starts, and
the calls that need the new tables or columns fail with `internal_error`.

To roll back a release that migrated the schema, restore the backup.

**Versions without MFA ignore it.** If one uses a database where users have turned MFA
on, those users can sign in with only a password. Update **every** instance before you
set `CHABI_MFA_KEY`, and do not go back to an older version while anyone uses MFA. This
includes rolling updates.

**Versions without tenant policy ignore it.** An older version runs against the new schema
but does not enforce a tenant's rules: users an `mfa_required` rule covers can sign in with
only a password, and only the server's own password and lockout limits apply. Update
**every** instance before you turn a rule on, and turn the rules off before you go back to
an older version.

**Versions without the sign-up setting keep sign-up open** (new, not independently reviewed).
An older version does not know `sign_up`, so people can create accounts there in a tenant that
has [closed sign-up](authentication.md#closing-sign-up). Update **every** instance before you
close it. If you go back to an older version, sign-up is open again.

**Versions without user fields ignore them** (new, not independently reviewed). An older version
neither shows nor asks for the values of [user fields](user-fields.md), and its tokens have none. Update
**every** instance before you declare fields. If you go back to an older version, the declarations, the
values and `token_fields` stay in the database, and count again after the next upgrade.

**Versions without invitations ignore them** (new, not independently reviewed). An older version has no
operation for [invitations](authentication.md#invitations): a page that calls it over REST gets
`404`. The migration adds one table, which an older version does not notice. Update **every** instance
before you invite people. If you go back to an older version, the invitations and their field values stay
in the database, and those that have not expired work again after the next upgrade.

**With Redis, a rolling upgrade from 0.3.0 delays some changes.** The cached records of applications and
tenants have a new version, and an instance clears only copies of its own. A change to an application or a
tenant, such as disabling it or rotating a client secret, can take up to `CHABI_CACHE_TTL` to reach
instances on the other version.

**The version that adds webhooks needs its migration even while they are off.** With
`CHABI_AUTO_MIGRATE=false`, run `chabi migrate` before the new version starts. During a rolling
upgrade, an event that an instance on the older version writes is in the audit trail but gives
no webhook, so register endpoints once every instance runs the new version.

**On MySQL, versions after 0.3.0 need the new webhook index before they send webhooks.** The query
names the index that migration `0020_webhook_claims` adds. Without it, looking for work fails, with an
error in the log, while a tenant with a long backlog has a delivery on its way, and sending slows down
for every tenant. With `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` first. The
other databases need the migration too: PostgreSQL and SQLite are only slower without it, and with
MongoDB, Chabi does not start.

**Versions without generic providers keep linked accounts at a password reset.** While one is
still running, a reset that it handles leaves the user's Google and GitHub links in place. It
also answers `provider_not_configured` for a provider that a tenant named. Update **every**
instance before you set `CHABI_SOCIAL_OIDC`.

**Versions without DPoP ignore it** (new, not independently reviewed). An older version accepts
a bound access token as a bearer token, issues bearer tokens to an application with
`require_dpop`, and replaces a bound refresh token with an unbound one. Update **every**
instance before clients send proofs or you turn `require_dpop` on. If you go back to an older
version, bound tokens lose their protection. The upgrade itself adds a table, two columns and an
index. With `CHABI_AUTO_MIGRATE=false`, run `chabi migrate` first, on MongoDB too.

## Backup and restore

Back up **the database** and **the signing keys** together. If you use MFA, also back up
**`CHABI_MFA_KEY`**, but keep it apart from the database. Without it, a restored database
still asks those users for codes, but cannot check them. The same goes for
**`CHABI_SOCIAL_KEY`**: without it, the providers' client secrets in a restored database
cannot be read, and you configure them again; and for **`CHABI_WEBHOOK_KEY`**: without it,
nothing can be sent to the endpoints of a restored database until each has a new secret.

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

**MongoDB.** Stop every Chabi instance first. Otherwise, `mongodump` may save related
records at different moments. If you cannot stop Chabi, use a snapshot of the whole
database from one moment. Set `MONGODB_URI` to the same value as `CHABI_DB_DSN`:

```sh
mongodump --uri="$MONGODB_URI" --gzip --archive=chabi-$(date +%F).archive.gz
mongorestore --uri="$MONGODB_URI" --nsInclude='chabi.*' --drop --gzip --archive=chabi-2026-12-01.archive.gz
```

`--drop` replaces only the collections that are in the backup. Other users of the same
computer may be able to see a password passed with `--uri`, so put it in a file used with
`--config` instead on a shared one.

**Restore.** Stop Chabi, restore the database and the keys directory, start Chabi.
Sessions created after the backup are gone, so those users sign in again. If you
restore the database but not the keys, sign-in works and all previously issued access
tokens fail until clients refresh.

**Restoring an older database also brings back old MFA data.** MFA that was turned on
after the backup is off again. MFA that was turned off is on again, with its old app
secret. Recovery codes used or replaced since the backup work again, and an app code used
in the last minute or so could too. Tell the affected users.

**Restoring an older database also brings back old tenant policies.** If a tenant turned on
`mfa_required` after the backup, it is off again, and its users can sign in with only a password.
A longer password minimum, a stricter lockout and a closed sign-up are lost in the same way. Check
**every** tenant before users come back:

1. Start Chabi where users and your applications cannot reach it.
2. List every tenant with the root key: `GET /api/v1/tenants?limit=100`, and the next pages with
   `&cursor=…` while an answer has `meta.pagination.next_cursor`. Each tenant shows its stored policy:
   `mfa_required`, `password_min_length`, `max_failed_logins`, `lockout_seconds` and `sign_up`.
3. Compare each one with what it should be **today**. Chabi cannot tell you what changed, because the
   restored audit trail is old too. Use your own records, or ask the tenant's administrators.
4. Where it differs, set it again with the root key: `PATCH /api/v1/tenants/{tenant_id}/policy`, with only
   the fields to change. See [tenant policy](authentication.md#tenant-policy).

**Restoring an older database also brings back shared sign-ins that had ended.** This matters
only if you try single sign-on, which is **not ready to use**. Chabi cannot see that a database
is old, so end them yourself before users come back:

1. Start Chabi where users and your applications cannot reach it.
2. List **every** tenant with the root key: `GET /api/v1/tenants?limit=100`. The list has pages. While an
   answer has `meta.pagination.next_cursor`, ask again with it (`&cursor=…`). Note each tenant that has
   an `sso_application_id`.
3. For each of these tenants, decide which sign-in app is right **today**. The database names the one from
   the time of the backup. If you changed, cleared, disabled or deleted it since then, do not set the old
   one again: choose the new one, or an empty `application_id` for none.
4. Set that application with the root key
   (`PUT /api/v1/tenants/{tenant_id}/sso-application`), even if it is the one already named. This
   ends every shared sign-in of the tenant and revokes the sessions opened from them. An empty
   `application_id` does the same, and turns single sign-on off for the tenant.
   - `204`: this tenant is done.
   - `400`: repeating does not help. The application is disabled, deleted, missing from the old database,
     or not confidential. A tenant goes on naming a sign-in app that was disabled or deleted. Send an empty
     `application_id` instead. You can set a working sign-in app later.
   - A `5xx` answer, or none: the change may be made, but shared sign-ins may still work. Repeat the
     call until it answers `204`.
5. Other settings are old again too. Check the policy of every tenant, as above: while `mfa_required` is
   off, a password alone starts a shared sign-in. If the sign-in app's secret was changed after the
   backup, the old secret works again: change it again. Turn single sign-on off again for each
   application where you had turned it off. If you had chosen a sign-in app for a tenant that now has
   none, choose it again.
6. Let users back in. Those who used single sign-on sign in again.

No test covers this procedure as a whole.

Encrypt backups: they contain personal data, and the key archive is a master
credential. Test a restore before you need one.

## Monitoring

- **Probes:** `/livez` (process up), `/readyz` (database reachable).
- **Metrics** at `/metrics`: `chabi_http_requests_total{method,route,status}`,
  `chabi_http_request_duration_seconds` (histogram), `chabi_uptime_seconds`. With Redis,
  also `chabi_redis_available` (1 or 0), `chabi_redis_failures_total`,
  `chabi_cache_lookups_total{result}` (`hit` or `miss`) and
  `chabi_rate_limit_local_total`, the requests allowed by an instance's own limit alone.
- **Logs:** one JSON line per request with `request_id`, `route`, `status`,
  `duration_ms`, `ip`.

Worth alerting on: 5xx rate, `/readyz` failing, `chabi_redis_available` at 0, a rise in `401`/`423`/`429` on
`/api/v1/auth/login` (credential stuffing), and the audit events
`token.reuse_detected` and `user.locked`.

A refused [DPoP proof](authentication.md#when-a-proof-is-refused) (new, not independently
reviewed) is logged once per request as `dpop proof refused`, with its `reason` and
`request_id`. Many with the reason `url` point to the proxy or `CHABI_ISSUER`.

Expired tokens and sessions are purged hourly by the server itself. So are the records of used
DPoP proofs, about a day after they expire; each accepted proof adds one. Each finished OPAQUE
sign-up (experimental, off by default) adds one to the same table, for as long.

## Sizing note

Each login computes one PBKDF2 hash (600,000 iterations), which is deliberately
expensive — tens to a few hundred milliseconds of one CPU core, depending on hardware.
Login throughput is therefore bounded by CPU: roughly cores divided by that time.
Token verification, refresh and everything else are cheap by comparison. Measure on
your own hardware before sizing; no load testing has been published for this release.
