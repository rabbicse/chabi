# Configuration

Chabi reads its configuration from environment variables at startup and validates all
of it at once: if anything is wrong it prints every problem and exits with status 2.
[`.env.example`](../.env.example) is a ready-to-copy template.

Durations use Go syntax: `30s`, `15m`, `720h`.

Every variable starts with `CHABI_`. Installations from before the rename to Chabi
(Keyora ≤ 0.2.0) may still use the old `KEYORA_` names: each is read when its `CHABI_`
name is not set, and Chabi logs a warning listing them. See
[migrating from Keyora](migrating-from-keyora.md).

## Core

| Variable | Default | Description |
|---|---|---|
| `CHABI_ADMIN_KEY` | *(unset)* | Root management credential, minimum 32 characters. Unset disables root access, so no tenants can be created through the API. |
| `CHABI_ISSUER` | `http://localhost:8080` | Public base URL; the `iss` claim. Changing it invalidates issued tokens. |
| `CHABI_HTTP_ADDR` | `:8080` | Listen address. |

## Database

| Variable | Default | Description |
|---|---|---|
| `CHABI_DB_DRIVER` | `sqlite` | `sqlite`, `postgres`, `mysql`, `mongodb` or `memory`. |
| `CHABI_DB_DSN` | `file:./data/chabi.db` | Required for `postgres`, e.g. `postgres://user:pass@host:5432/chabi?sslmode=verify-full`; for `mysql`, e.g. `user:pass@tcp(host:3306)/chabi?tls=true`; and for `mongodb`, e.g. `mongodb://user:pass@host1,host2,host3/chabi?replicaSet=rs0&tls=true`. For `mongodb`, it must start with `mongodb://` or `mongodb+srv://` and include the database name. |
| `CHABI_DB_MAX_OPEN_CONNS` | `20` | With MongoDB, the limit for each member of the replica set. The driver also opens a few connections to monitor each member. |
| `CHABI_DB_MAX_IDLE_CONNS` | `5` | Not used with MongoDB. |
| `CHABI_DB_CONN_MAX_LIFETIME` | `30m` | Not used with MongoDB. |
| `CHABI_DB_PGBOUNCER` | `false` | Set `true` when the DSN points at PgBouncer or another pooler in transaction mode. Disables named prepared statements. |
| `CHABI_AUTO_MIGRATE` | `true` | Apply pending migrations at startup. With `false`, run `chabi migrate` before starting a new version. For MongoDB, this creates missing indexes. With `false`, Chabi does not start if one is missing. With either setting, it does not start if one is different. |

For SQLite, Chabi adds the pragmas it relies on (foreign keys, WAL, a busy timeout)
unless the DSN already sets `_pragma`. For MySQL, it always sets `clientFoundRows=true`,
`interpolateParams=false`, `multiStatements=false` and `sql_mode='TRADITIONAL'`, even if
the DSN has other values. For MongoDB, it always uses the
[settings that protect data](deployment.md#mongodb), whatever the DSN says. `memory` keeps
everything in process memory and is for experiments and tests only.

## Memory cache

Optional, off by default, and needs no other server. See
[the memory cache](deployment.md#memory-cache) before turning it on.

| Variable | Default | Description |
|---|---|---|
| `CHABI_MEMORY_CACHE_TTL` | `0` (off) | Keeps applications and tenants in each instance's memory for this long, from `1s` to `1m`. Must be `0` with a Redis `CHABI_CACHE_MODE` other than `off`, or with `CHABI_DB_DRIVER=memory`. |

## Redis

Optional, and works with any database. See [Redis](deployment.md#redis) before turning
it on.

| Variable | Default | Description |
|---|---|---|
| `CHABI_REDIS_URL` | *(empty)* | Turns Redis on, e.g. `rediss://user:password@host:6379/0`. `rediss://` uses TLS; `redis://` does not. |
| `CHABI_REDIS_SECRET` | *(empty)* | Encrypts cached records and hides the names of Redis keys. Required with `CHABI_REDIS_URL`, at least 32 characters, and the same on every instance. |
| `CHABI_CACHE_MODE` | `cache-aside` with Redis, otherwise `off` | `off`, `cache-aside` or `write-through`. Must be `off` without Redis or with `CHABI_DB_DRIVER=memory`. |
| `CHABI_CACHE_TTL` | `30s` | The longest a cached copy can be used, from `1s` to `5m`. |
| `CHABI_RATE_LIMIT_SHARED` | `true` with Redis, otherwise `false` | Applies the rate limit to all instances together. Needs Redis. |

## Signing keys

| Variable | Default | Description |
|---|---|---|
| `CHABI_KEYS_DIR` | `./data/keys` | Directory of RSA private keys (`*.pem`). A first key is generated if it is empty. |
| `CHABI_RSA_BITS` | `3072` | Size of generated keys. Minimum 2048. |
| `CHABI_KEYS_ENCRYPTION_KEY` | *(unset)* | Encrypts signing keys at rest (AES-256-GCM, key derived with PBKDF2-HMAC-SHA256). At least 32 characters; generate one with `openssl rand -base64 32` and keep it in your secrets manager, not next to the keys. When set, unencrypted keys found at startup are encrypted in place. Once keys are encrypted Chabi will not start without it. |

### Signing algorithms

| Variable | Default | Description |
|---|---|---|
| `CHABI_ACCESS_TOKEN_ALG` | `RS512` | Signs access tokens: `RS256`, `RS384` or `RS512`. Services that verify tokens must accept it. |
| `CHABI_ID_TOKEN_ALG` | `RS256` | Signs OpenID Connect ID tokens: `RS256`, `RS384` or `RS512`. OpenID Connect requires RS256; with another value, clients that accept only RS256 cannot sign users in. |

Any other value stops Chabi at startup. All three use the same RSA keys, so a change
needs no new key, and tokens issued before it keep working with Chabi and the `guard`
package. The JWKS always lists every key for all three algorithms: the RS256 entry has
the key's plain ID, and the others add `-rs384` or `-rs512`. To change the algorithm
without downtime, see [Changing the signing algorithm](deployment.md#changing-the-signing-algorithm).

## Multi-factor authentication

| Variable | Default | Description |
|---|---|---|
| `CHABI_MFA_KEY` | *(unset)* | Encrypts authenticator app secrets and `mfa_token`s, and is used to hash recovery codes. At least 32 random characters; generate one with `openssl rand -base64 32`. Every instance needs the same value. Without it, nobody can turn MFA on, **and users who already have it cannot sign in**. It [cannot be changed](deployment.md#the-mfa-key) while anyone uses MFA. |

`CHABI_MAX_FAILED_LOGINS` and `CHABI_LOCKOUT_DURATION` (or a tenant's stricter
[policy](authentication.md#tenant-policy)) also limit wrong MFA codes, but those are
[counted separately](authentication.md#wrong-codes).

A tenant can require MFA only while `CHABI_MFA_KEY` is set. If you remove the key from a
server where a tenant requires MFA, the users that rule covers cannot sign in.

## OPAQUE sign-in (experimental)

| Variable | Default | Description |
|---|---|---|
| `CHABI_OPAQUE_KEY` | *(unset)* | Turns on [OPAQUE sign-in](authentication.md#opaque-sign-in-experimental), which is experimental, off by default and not independently reviewed. Base64 (standard or URL alphabet, padding optional) of at least 32 random bytes; generate one with `openssl rand -base64 32`. A value that is not base64 or is too short stops Chabi at startup. While it is unset, the OPAQUE routes answer `404 not_found`, and the OPAQUE fields of GraphQL and RPCs of gRPC fail with `not_found`. Every instance needs the same value. It **cannot be changed or lost** while anyone uses OPAQUE sign-in: with another key, their sign-ins fail. Keep it apart from the database and its backups. |

## Passkeys

| Variable | Default | Description |
|---|---|---|
| `CHABI_PASSKEYS` | `false` | Turns on passwordless sign-in with passkeys, which is new, off by default and not independently reviewed. It needs the WebAuthn verifier, which the standard `chabi` binary includes; with `true` and no verifier Chabi stops at startup. Passkeys use each application's WebAuthn relying party settings (`webauthn_rp_id` and `webauthn_origins`). While it is `false`, the passkey routes answer `404 not_found`. |

## Social sign-in

| Variable | Default | Description |
|---|---|---|
| `CHABI_SOCIAL_KEY` | *(unset)* | Turns on [sign in with Google or GitHub](authentication.md#sign-in-with-google-or-github), which is new, off by default and not independently reviewed. Base64 (standard or URL alphabet, padding optional) of at least 32 random bytes; generate one with `openssl rand -base64 32`. A value that is not base64 or is too short stops Chabi at startup. It seals the providers' client secrets and the sign-in state. While it is unset, the user routes answer `404 not_found` and a call to configure a provider answers `403 social_login_unavailable`. Every instance needs the same value. **Do not change or lose it** while providers are configured: with another key, the stored client secrets and pending sign-ins cannot be read, sign-ins through them fail with `internal_error` (the log says so), and you configure the providers again. Keep it apart from the database and its backups. Chabi must be able to reach the providers over HTTPS (see [deployment](deployment.md#social-sign-in)). |
| `CHABI_SOCIAL_OIDC` | `false` | Lets tenant administrators name their own [OpenID Connect providers](authentication.md#a-generic-openid-connect-provider), which is new, off by default and not independently reviewed. The server then calls addresses that they choose; read [what that means](security.md#generic-openid-connect-providers) first. It needs `CHABI_SOCIAL_KEY`: with `true` and no key, Chabi stops at startup with `CHABI_SOCIAL_OIDC needs CHABI_SOCIAL_KEY`. Give every instance the same value, and turn it on only after every instance runs a version that has it. While it is `false`, only `google` and `github` can be configured, and providers stored earlier answer `409 provider_not_configured`. |

## Webhooks

| Variable | Default | Description |
|---|---|---|
| `CHABI_WEBHOOK_KEY` | *(unset)* | Turns on [webhooks](integration.md#receiving-webhooks), which are new, off by default and not independently reviewed. Base64 (standard or URL alphabet, padding optional) of at least 32 random bytes; generate one with `openssl rand -base64 32`. A value that is not base64 or is too short stops Chabi at startup. It seals the signing secrets of the endpoints. While it is unset, every webhook operation answers `403 webhooks_unavailable` and events are not queued. Every instance needs the same value. **Do not change or lose it** while endpoints are registered: see [the webhook key](deployment.md#webhooks). Keep it apart from the database and its backups. |
| `CHABI_WEBHOOK_WORKER` | `true` | Whether this instance sends the deliveries. `false` is for an instance that has no outbound HTTPS: it still serves the operations and queues events. At least one instance must send. Without `CHABI_WEBHOOK_KEY` it has no effect. |

## Tokens and sessions

| Variable | Default | Description |
|---|---|---|
| `CHABI_ACCESS_TOKEN_TTL` | `15m` | Default for new applications. 1 minute to 24 hours. |
| `CHABI_REFRESH_TOKEN_TTL` | `720h` | Default for new applications. How long an unused session lives. |

Existing applications keep the lifetimes they were created with; change them per
application through the API.

### Single sign-on (not ready)

**Single sign-on is not ready to use yet, although the API exists.** These limits are read and
checked at startup, so a bad value stops Chabi. They apply to the single sign-on API, which
is not ready to use.

| Variable | Default | Description |
|---|---|---|
| `CHABI_SSO_TTL` | `8h` | How long a shared sign-in lasts after the user signed in. Using it never extends this. 1 minute to 720 hours (30 days). |
| `CHABI_SSO_IDLE_TTL` | `1h` | A shared sign-in that is not used for this long ends sooner. At least 1 minute, and **no longer than `CHABI_SSO_TTL`**, otherwise Chabi does not start. Setting only `CHABI_SSO_TTL` below `1h` is such an error: set both. |

Sessions opened from a shared sign-in keep their application's own lifetimes and can
outlast it.

## Passwords and abuse protection

| Variable | Default | Description |
|---|---|---|
| `CHABI_PASSWORD_MIN_LENGTH` | `8` | Minimum 8. Maximum length is fixed at 256 bytes. |
| `CHABI_PBKDF2_ITERATIONS` | `600000` | Minimum 100,000. Raising it upgrades hashes as users sign in. |
| `CHABI_MAX_FAILED_LOGINS` | `5` | Consecutive failures before lockout. |
| `CHABI_LOCKOUT_DURATION` | `15m` | |
| `CHABI_RATE_LIMIT_PER_MINUTE` | `60` | Per client IP, on sign-in and token endpoints, and on password and MFA changes. Each instance has its own limit unless [Redis](#redis) shares it. `0` disables. |
| `CHABI_RATE_LIMIT_BURST` | `20` | |
| `CHABI_TRUST_PROXY_HEADERS` | `false` | Take the client IP from the right-most `X-Forwarded-For` entry. Enable only behind your own proxy. |
| `CHABI_CORS_ALLOWED_ORIGINS` | *(empty)* | Comma-separated extra origins. Application origins are allowed automatically. |

`CHABI_PASSWORD_MIN_LENGTH`, `CHABI_MAX_FAILED_LOGINS` and `CHABI_LOCKOUT_DURATION` are
also the floor of every tenant's [policy](authentication.md#tenant-policy). A tenant can ask
for a longer minimum, fewer failures or a longer lockout, never for less. If you make one of
these stricter later, tenants that stored a weaker value get yours, and their stored value is
left as it is.

## Email

| Variable | Default | Description |
|---|---|---|
| `CHABI_MAILER` | `log` | `log` writes messages, tokens included, to the log (development). `smtp` sends them. |
| `CHABI_SMTP_HOST` | | Required for `smtp`. |
| `CHABI_SMTP_PORT` | `587` | STARTTLS is used when the server offers it. |
| `CHABI_SMTP_USERNAME` / `CHABI_SMTP_PASSWORD` | | Optional PLAIN auth. |
| `CHABI_SMTP_FROM` | | Required for `smtp`. |
| `CHABI_REQUIRE_EMAIL_VERIFICATION` | `false` | Refuse sign-in until the address is verified. Also makes the answer to a registration the same for a taken address, whose owner is emailed. A sign-in right after it [can still show the difference](security.md#known-trade-offs). Recommended for production. |
| `CHABI_EMAIL_VERIFICATION_URL` | | Link template containing `{token}`. Empty: the email carries the bare token. |
| `CHABI_PASSWORD_RESET_URL` | | Same, for password reset. |
| `CHABI_INVITATION_URL` | | Link in the emails of [invitations](authentication.md#invitations) (new, not independently reviewed), such as `https://app.example.com/invite?token={token}`. An absolute URL with `{token}`, which cannot be in the host. `{tenant}` is optional, can be in the host, and is replaced by the tenant's slug. App links such as `myapp://invite/{token}` work. Chabi does not start with a value that breaks these rules. Empty: the email carries the bare token. |

## Tutorial compatibility

| Variable | Default | Description |
|---|---|---|
| `CHABI_LEGACY_TUTORIAL_API` | `false` | Serve the original auth-tutorial endpoints. Migration only; see [legacy-tutorial-api.md](legacy-tutorial-api.md). |
| `CHABI_LEGACY_TUTORIAL_CLIENT_ID` | | Required with the above: the confidential application legacy users belong to. |
| `CHABI_LEGACY_TUTORIAL_SUNSET` | | A date (`2027-06-30`, midnight UTC) or RFC 3339 time when you plan to turn the mode off. Sent as the `Sunset` header on its responses; none is sent while unset. |

## Transports

The REST API is always served on `CHABI_HTTP_ADDR`. The official binary and image also
link the GraphQL and gRPC transports; all three expose the same operations with the
same authentication.

| Variable | Default | Description |
|---|---|---|
| `CHABI_GRAPHQL_ENABLED` | `true` | Serve the [GraphQL API](graphql.md) at `POST /graphql` on the HTTP listener. |
| `CHABI_GRAPHQL_INTROSPECTION` | `true` | Allow schema introspection queries. |
| `CHABI_GRPC_ADDR` | *(empty)*; `:9090` in the container image | Listen address of the [gRPC API](grpc.md). Empty disables it. The listener is plaintext; terminate TLS at the proxy. |
| `CHABI_GRPC_REFLECTION` | `true` | Serve gRPC server reflection. |

## Observability and timeouts

| Variable | Default | Description |
|---|---|---|
| `CHABI_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |
| `CHABI_LOG_FORMAT` | `json` | `json` or `text`. Logs go to standard error. |
| `CHABI_METRICS_ENABLED` | `true` | Serve `/metrics`. |
| `CHABI_HTTP_READ_TIMEOUT` | `15s` | |
| `CHABI_HTTP_WRITE_TIMEOUT` | `30s` | |
| `CHABI_HTTP_IDLE_TIMEOUT` | `120s` | |
| `CHABI_SHUTDOWN_TIMEOUT` | `20s` | Time allowed for in-flight requests on `SIGTERM`. |

## Commands

```
chabi [serve]        run the server (default)
chabi migrate        apply pending migrations and exit
chabi keygen         add a signing key to CHABI_KEYS_DIR and exit
chabi healthcheck    exit 0 if a local server's /readyz answers 200 (used by the container)
chabi version
```
