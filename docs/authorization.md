# Authorization and administration

Who may do what — in your applications, and in Chabi itself.

## The model

```
Tenant
 ├── Applications        clients that sign users in
 ├── Users
 ├── Permissions         names you define:  orders:read, invoices:approve
 └── Roles               named sets of permissions:  viewer, editor
      └── assigned to users
```

- A **permission** is a string you choose. Chabi attaches no meaning to it; your
  application does. `resource:action` is a good convention.
- A **role** groups permissions. Users get roles, never permissions directly.
- A user's effective permissions are the union over their roles.

Everything is scoped to one tenant. Two tenants can each have a role called `editor`
with different permissions.

## Set it up

All of this uses the management API; `$T` is `/api/v1/tenants/$TENANT_ID` and `$AUTH`
is an administrator credential (see [below](#who-can-administer)).

```sh
# 1. Define permissions
curl -X POST localhost:8080$T/permissions -H "Authorization: Bearer $AUTH" \
  -H "Content-Type: application/json" -d '{"name": "orders:read", "description": "View orders"}'
curl -X POST localhost:8080$T/permissions -H "Authorization: Bearer $AUTH" \
  -H "Content-Type: application/json" -d '{"name": "orders:write"}'

# 2. Create a role with them
curl -X POST localhost:8080$T/roles -H "Authorization: Bearer $AUTH" \
  -H "Content-Type: application/json" \
  -d '{"name": "editor", "permissions": ["orders:read", "orders:write"]}'
# → {"data": {"id": "<ROLE_ID>", …}}

# 3. Assign the role to a user
curl -X PUT localhost:8080$T/users/$USER_ID/roles/$ROLE_ID -H "Authorization: Bearer $AUTH"
```

Change a role's permissions later with `PUT $T/roles/{id}/permissions`; it replaces the
whole set.

## Enforce it in your application

Roles and permissions arrive in the access token:

```json
{ "roles": ["editor"], "permissions": ["orders:read", "orders:write"] }
```

Check them after verifying the token. **Prefer permissions over roles** in code:
`orders:write` keeps meaning the same thing when you later reorganise which roles
have it.

```go
mux.Handle("POST /orders", g.Middleware(guard.RequirePermission("orders:write")(createOrder)))
mux.Handle("GET /reports", g.Middleware(guard.RequireRole("editor", "admin")(reports)))
```

`RequirePermission` needs every listed permission; `RequireRole` needs any one listed
role. The examples show the same two checks in each language.

### When changes take effect

The token carries a snapshot.

| Change | Seen by local token verification | Seen by introspection and by Chabi's own API |
|---|---|---|
| Role assigned or removed | At the next refresh or login (within the access-token lifetime) | Immediately |
| Role's permissions changed | Same | Immediately |
| User disabled / session revoked | When the token expires | Immediately |

For checks that cannot tolerate the delay, use `POST /api/v1/auth/introspect`, which
returns the user's current roles and permissions.

### Resource-level rules

"Editors can edit orders" is RBAC and belongs in Chabi. "Users can edit *their own*
orders" depends on your data and belongs in your application: verify the token, then
compare `sub` with the owner of the row. Chabi does not model your resources.

## Who can administer

| Credential | Scope | Typical use |
|---|---|---|
| **Root admin key** — `Authorization: Bearer $CHABI_ADMIN_KEY` | Every tenant. The only credential that can create, list or suspend tenants. | Bootstrap, automation, break-glass. |
| **Tenant administrator** — the access token of a user who has the `chabi:admin` permission | That user's own tenant only. Everything under `/api/v1/tenants/{their tenant}`. | Day-to-day administration, an admin console. |

Every tenant is created with a `chabi-admin` role holding `chabi:admin`. Make
someone a tenant administrator by assigning that role:

```sh
curl localhost:8080$T/roles -H "Authorization: Bearer $CHABI_ADMIN_KEY"     # find the chabi-admin role id
curl -X PUT localhost:8080$T/users/$USER_ID/roles/$ADMIN_ROLE_ID \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY"
```

For management calls Chabi reads the caller's roles from the database on every
request, so granting or removing `chabi:admin` takes effect on the very next call,
even for an access token issued earlier.

To see what a user can do and why, `GET /api/v1/tenants/{tenant_id}/users/{id}/effective-permissions`
lists each permission the user holds (sorted) with the roles that grant it, and marks the
built-in `chabi:` permissions as `reserved`. It needs the same credential as listing the
user's roles, and a user of another tenant answers `not_found`.

Guard rails:

- The `chabi:` permission prefix is reserved; tenants cannot define `chabi:anything`.
- The `chabi-admin` role cannot be deleted, renamed, or stripped of `chabi:admin`.
- A tenant administrator can grant `chabi-admin` to others in the tenant. That is
  intended: they administer the tenant. They cannot reach any other tenant.
- The root key has no user identity: it cannot call `/api/v1/users/me`.
- **A tenant administrator can read and change the tenant's
  [policy](authentication.md#tenant-policy)** (`GET` and `PATCH $T/policy`: whether users
  must use MFA, the minimum password length and the lockout), but not rename, suspend or
  otherwise change the tenant itself, which stays root only. A stolen administrator token
  can therefore turn the MFA rule off. Each change is recorded as `tenant.policy.updated`
  with the old and new values.

For a worked example of an administrator-token console, see the
[admin console example](../examples/admin-console). It is an example, not a released
product.

Treat the root key like a database superuser password. Prefer tenant administrators
for routine work, since their actions are attributed to a person in the audit trail.

## Applications

An application is a client of Chabi within a tenant.

| Type | For | Credentials | Extra protection |
|---|---|---|---|
| `confidential` | Anything with a server: web backends, APIs, workers | `client_id` + `client_secret` | The secret. |
| `public` | Code that cannot keep a secret: single-page apps, mobile apps | `client_id` only | Requests carrying a browser `Origin` are accepted only from `allowed_origins`. |

```sh
# A backend
curl -X POST localhost:8080$T/applications -H "Authorization: Bearer $AUTH" \
  -H "Content-Type: application/json" -d '{"name": "orders-api", "type": "confidential"}'

# A single-page app
curl -X POST localhost:8080$T/applications -H "Authorization: Bearer $AUTH" \
  -H "Content-Type: application/json" \
  -d '{"name": "web-app", "type": "public", "allowed_origins": ["https://app.example.com"]}'
```

Per-application settings:

| Field | Effect |
|---|---|
| `allowed_origins` | Browser origins that may call Chabi for this application. Also drives CORS. |
| `redirect_uris` | Where the authorization code flow may send users back. Matched exactly. Required to use that flow. |
| `access_token_ttl_seconds` | 60 – 86400. Shorter means faster revocation, more refreshes. |
| `refresh_token_ttl_seconds` | How long an unused session survives. |
| `status` | `disabled` rejects the application's credentials at once. |

Rotate a leaked secret with `POST $T/applications/{id}/rotate-secret`. The old secret
stops working immediately, so deploy the new one right away. Only confidential
applications can call introspection or use the client-credentials grant.

Deleting an application deletes its sessions.

## Users, sessions and the audit trail

| Task | Call |
|---|---|
| Create a user directly | `POST $T/users` |
| Find users | `GET $T/users?email=ada&status=active` |
| Disable a user (revokes their sessions) | `PATCH $T/users/{id}` `{"status": "disabled"}` |
| Clear a lockout, for wrong passwords and wrong MFA codes | `POST $T/users/{id}/unlock` |
| Turn off a user's MFA, after [checking who is asking](authentication.md#if-a-user-loses-their-codes) | `DELETE $T/users/{id}/mfa` |
| Require MFA, a longer password or a stricter lockout for the tenant | `PATCH $T/policy` (see [tenant policy](authentication.md#tenant-policy)) |
| See where a user is signed in | `GET $T/sessions?user_id=…&active=true` |
| Sign a device out | `DELETE $T/sessions/{id}` |
| Review security events | `GET $T/audit-events?type=user.login.failed` |
| [Pull the audit trail into another system](integration.md#pulling-the-audit-trail-into-a-siem) (new, not independently reviewed) | `GET $T/audit-events/export` |

Audit event types include `user.registered`, `user.login.succeeded`,
`user.login.failed`, `user.locked`, `user.logout`, `token.refreshed`,
`token.reuse_detected`, `user.password.changed`, `user.password.reset`,
`user.email.verified`, `user.mfa.*`, `session.revoked`, `token.revoked`, `sso.*` and
`session.sso_detached` (single sign-on, not ready to use), and
`application.*`, `role.*`, `permission.*`, `user.role.*`, `tenant.*` for administrative
changes. Each records the actor, target, IP address, user agent and request ID.
