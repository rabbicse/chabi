# Authorization and administration

Who may do what — in your applications, and in Chabi itself.

## The model

```
Tenant
 ├── Applications        clients that sign users in
 ├── Users
 ├── Permissions         names you define:  orders:read, invoices:approve
 ├── Roles               named sets of permissions:  viewer, editor
 │    └── assigned to users, to groups and to confidential applications
 └── Groups              named sets of users, who all have the group's roles
```

- A **permission** is a string you choose. Chabi attaches no meaning to it; your
  application does. `resource:action` is a good convention.
- A **role** groups permissions. Users, [groups](#groups) and
  [machine clients](#machine-clients) get roles, never permissions directly.
- A user's roles are the ones assigned to them directly and those of the groups they are in.
- The effective permissions of a user or an application are the union over its roles.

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

## Groups

New, not independently reviewed. A group is a named set of users of one tenant. Every member
has all of the group's roles, as well as the roles assigned to them directly. Put a user in a
group, and they have the rights of a team in one step.

With the same `$T`, `$AUTH`, `$ROLE_ID` and `$USER_ID` as above:

```sh
# 1. Create a group
curl -X POST localhost:8080$T/groups -H "Authorization: Bearer $AUTH" \
  -H "Content-Type: application/json" -d '{"name": "sales", "description": "The sales team"}'
# → {"data": {"id": "<GROUP_ID>", …}}

# 2. Give the group a role (204)
curl -X PUT localhost:8080$T/groups/$GROUP_ID/roles/$ROLE_ID -H "Authorization: Bearer $AUTH"

# 3. Add a user (204)
curl -X PUT localhost:8080$T/groups/$GROUP_ID/members/$USER_ID -H "Authorization: Bearer $AUTH"

# The group's roles, its members, and the groups of one user
curl localhost:8080$T/groups/$GROUP_ID/roles -H "Authorization: Bearer $AUTH"
curl localhost:8080$T/groups/$GROUP_ID/members -H "Authorization: Bearer $AUTH"
curl localhost:8080$T/users/$USER_ID/groups -H "Authorization: Bearer $AUTH"

# Remove the user, or take the role away from the group (204)
curl -X DELETE localhost:8080$T/groups/$GROUP_ID/members/$USER_ID -H "Authorization: Bearer $AUTH"
curl -X DELETE localhost:8080$T/groups/$GROUP_ID/roles/$ROLE_ID -H "Authorization: Bearer $AUTH"
```

- **Who can call these:** the root key and [administrators](#who-can-administer) of the tenant.
  There are no administrators of a single group.
- **Adding is safe to repeat.** Adding a member or a role that is already there answers `204`.
  Removing one that is not there answers `404 not_found`.
- **Groups do not nest.** A group holds users, not other groups.
- **Group names are in no token,** ID token or introspection answer. The roles and permissions
  that come from a group are there, with nothing that says so. Check permissions in your
  application, not groups.
- **Deleting a group** takes its roles from its members, except those they also have directly or
  through another group. The users and the roles stay. A new group with the same name starts
  empty.
- **Names** follow the rules of role names: 1 to 100 letters, digits, `:`, `_`, `.` or `-`,
  unique in the tenant. A description has at most 500 bytes.

| Limit (fixed) | Value | Error, `409` |
|---|---|---|
| Groups in a tenant | 500 | `group_limit_reached` |
| Roles in a group | 50 | `group_role_limit_reached` |
| Groups a user is in | 50 | `user_group_limit_reached` |

A group can have any number of members. The same operations are in [GraphQL](graphql.md) and
[gRPC](grpc.md#groupservice).

### Where a permission comes from

`GET $T/users/{id}/roles` lists only the roles assigned to the user directly.
`GET $T/users/{id}/effective-permissions` counts the user's groups too, and says for each role
where it comes from:

```json
{"data": [
  {"permission": "orders:read", "reserved": false, "roles": [
    {"id": "…", "name": "editor", "direct": true, "groups": [{"id": "…", "name": "sales"}]}
  ]},
  {"permission": "orders:write", "reserved": false, "roles": [
    {"id": "…", "name": "editor", "direct": true, "groups": [{"id": "…", "name": "sales"}]}
  ]}
], "meta": {"request_id": "…"}}
```

`direct` is `true` if the role is assigned to the user, and `groups` lists the user's groups that
have it. Here both are the case, so removing the user from `sales` does not take the role away.
For an application, `direct` is always `true` and `groups` is always empty.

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

To let other applications call your service with their own tokens, see
[verifying a machine token](#verifying-a-machine-token) under "Machine clients" for
`MachineTenantID` and the rules that go with it.

### When changes take effect

The token carries a snapshot.

| Change | Seen by local token verification | Seen by introspection and by Chabi's own API |
|---|---|---|
| Role assigned or removed | At the next refresh or login (within the access-token lifetime) | Immediately |
| Role's permissions changed | Same | Immediately |
| User added to a group or removed from it | Same | Immediately |
| Group's roles changed, or the group deleted | Same | Immediately |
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
lists each permission the user holds (sorted) with the roles that grant it and
[where each comes from](#where-a-permission-comes-from), and marks the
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
  must use MFA, the minimum password length, the lockout and whether people can sign up by
  themselves), but not rename, suspend or otherwise change the tenant itself, which stays root
  only. A stolen administrator token can therefore turn the MFA rule off, or open sign-up
  again. Each change is recorded as `tenant.policy.updated` with the old and new values.

For a worked example of an administrator-token console, see the
[admin console example](../examples/admin-console). It is an example, not a released
product.

### Administrators through a group

New, not independently reviewed. A group can have the `chabi-admin` role, or any other role that
holds `chabi:admin`. Every member is then an administrator of the tenant. A user becomes one in any
of these ways, and nobody has to touch the user in the last two:

- the user is added to such a group;
- the group is given such a role;
- `chabi:admin` is added to a role that the group already has (`PUT $T/roles/{id}/permissions`).

**It takes effect at once,** on the user's next call to Chabi, also with an access token issued
before. The reverse is as fast: taking the user out of the group, the role from the group or the
permission from the role, or deleting the group or the role. The user stays an administrator if
they have `chabi:admin` in another way too.

**Sessions can be refused.** This happens if the tenant
[requires MFA of administrators](authentication.md#what-turning-a-rule-on-does) and a session of the
user does not meet that rule. A session meets it if it was opened with an authenticator app code, a
recovery code, a security key, a passkey, or a remembered device. Any other session of the user,
such as one opened with a password only, is refused from its next check on, for as long as the user
is an administrator. The user has to sign in again, and set MFA up if they have none.

**A refused session is not ended.** Once the user is no longer an administrator, by leaving the
group for example, the same session, access token and refresh token work again, unless they have
expired or were revoked. The same goes for a shared sign-in ([single
sign-on](configuration.md#single-sign-on-not-ready), not ready): it can open applications again.
Revoking sessions does not end it. To end everything for good:

```sh
# 1. End the user's shared sign-ins, and the sessions opened from them
curl -X DELETE localhost:8080$T/users/$USER_ID/sso-sessions -H "Authorization: Bearer $AUTH"

# 2. List the open sessions, refused ones too, 100 at a time.
#    While meta.pagination.next_cursor is set, add &cursor=<next_cursor>
curl "localhost:8080$T/sessions?user_id=$USER_ID&active=true&limit=100" -H "Authorization: Bearer $AUTH"

# 3. Revoke each session of every page
curl -X DELETE localhost:8080$T/sessions/$SESSION_ID -H "Authorization: Bearer $AUTH"
```

**Read every page:** without `limit`, a page has only 20 sessions, and those you do not see stay
open. The list does not say how a session was opened, so this can also sign the user out where they
used a second step. Disabling the user ends all of their sessions and shared sign-ins in one call.

### Finding administrator grants

These audit events have `grants_admin` set to `"true"` in their `metadata` when the role, or one of
the group's roles, holds `chabi:admin`:

- `group.member.added` and `group.role.assigned`. The second also has `member_count`, the number of
  members just before the role was given.
- `user.role.assigned`
- `role.created` and `role.permissions_set`
- `invitation.created`, `invitation.resent` and `invitation.accepted`, for an
  [invitation](authentication.md#invitations) (new, not independently reviewed) whose roles or groups give
  `chabi:admin`.
- `application.role.assigned`. This makes nobody an administrator: an application never gets
  `chabi:admin` in a token.

There is no filter for `grants_admin`: list the events by type, or [export](api.md#audit-export)
them, and look at the metadata.

```sh
# Newest first. While meta.pagination.next_cursor is set, add &cursor=<next_cursor>
curl "localhost:8080$T/audit-events?type=group.member.added&limit=100" -H "Authorization: Bearer $AUTH"
# → {"data": [{"type": "group.member.added", "target_id": "<GROUP_ID>",
#              "metadata": {"grants_admin": "true", "user_id": "<USER_ID>"}, …}], …}
```

**The audit trail alone cannot tell you who is an administrator today:**

- **Events written by Chabi 0.3.0 or earlier never have `grants_admin`,** also when they gave
  `chabi:admin`. That includes events written by an instance that still runs an old version during a
  rolling upgrade. In those, find the role and look at its permissions: it is the `role_id` in the
  `metadata` of `user.role.assigned` and `application.role.assigned`, and the `target_id` of
  `role.created` and `role.permissions_set`. The last also has the `permissions` that were set (a
  long list is cut); `role.created` does not say which permissions the role got.
- **An event can be missing.** If Chabi cannot write an event, it logs `audit event not recorded`,
  and the grant still stands.
- A grant may have been taken back since.

### Who is an administrator now

No single call answers this, and no call lists the users who have a role. Ask for each user of the
tenant, which takes one call for each user:

```sh
# 1. All users, 100 at a time. While meta.pagination.next_cursor is set, add &cursor=<next_cursor>
curl "localhost:8080$T/users?limit=100" -H "Authorization: Bearer $AUTH"

# 2. For each user: an administrator has an entry with "permission": "chabi:admin"
curl localhost:8080$T/users/$USER_ID/effective-permissions -H "Authorization: Bearer $AUTH"
```

The `roles` of that entry say how: `direct`, and through which `groups`. A user whose `status` is
`disabled` cannot use the right, but has it again when enabled. The answers are read one after the
other, so a change made meanwhile can be missed. The root key administers every tenant and is not in
any list.

For groups only, fewer calls are enough. This leaves out users who have the role directly:

```sh
# 1. All roles: note those with "chabi:admin" in "permissions"
curl "localhost:8080$T/roles?limit=100" -H "Authorization: Bearer $AUTH"

# 2. All groups
curl "localhost:8080$T/groups?limit=100" -H "Authorization: Bearer $AUTH"

# 3. The roles of each group, all in one answer: is one of them noted?
curl localhost:8080$T/groups/$GROUP_ID/roles -H "Authorization: Bearer $AUTH"

# 4. If so, all members of that group are administrators
curl "localhost:8080$T/groups/$GROUP_ID/members?limit=100" -H "Authorization: Bearer $AUTH"
```

The lists in steps 1, 2 and 4 have pages, like the list of users: while `next_cursor` is set, ask
for the next page. Without `limit`, a page has only 20 items. If you miss a page, you miss
administrators.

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
| `require_dpop` | The application gets no access token without a [DPoP proof](authentication.md#requiring-proofs) (new, not independently reviewed). Off by default. With the [memory cache](deployment.md#memory-cache), other instances take up to `CHABI_MEMORY_CACHE_TTL` to notice a change. |
| `status` | `disabled` rejects the application's credentials at once, except with the [memory cache](deployment.md#memory-cache), where other instances take up to `CHABI_MEMORY_CACHE_TTL`. |

Rotate a leaked secret with `POST $T/applications/{id}/rotate-secret`. The old secret
stops working immediately, so deploy the new one right away (with the
[memory cache](deployment.md#memory-cache), other instances accept the old one, and refuse
the new one, for up to `CHABI_MEMORY_CACHE_TTL`). Only confidential
applications can call introspection or use the client-credentials grant.

Deleting an application deletes its sessions.

## Machine clients

A confidential application that acts on its own, with a
[client-credentials token](authentication.md#service-to-service-tokens) and no user, can
hold roles of its tenant. The token then carries their permissions, and a service checks it
with the same permission check it uses for a user's token.

Assign the roles with the management API, with the same `$T` and `$AUTH` as
[above](#set-it-up). `$APP_ID` is the application's `id`, not its `client_id`.

```sh
# Assign and unassign a role (204). Assigning it twice is not an error.
curl -X PUT    localhost:8080$T/applications/$APP_ID/roles/$ROLE_ID -H "Authorization: Bearer $AUTH"
curl -X DELETE localhost:8080$T/applications/$APP_ID/roles/$ROLE_ID -H "Authorization: Bearer $AUTH"

# The application's roles, and each permission its tokens can carry with the roles that grant it
curl localhost:8080$T/applications/$APP_ID/roles -H "Authorization: Bearer $AUTH"
curl localhost:8080$T/applications/$APP_ID/effective-permissions -H "Authorization: Bearer $AUTH"
```

Listing an application's roles shows each role's permissions as stored, including reserved
`chabi:` and `keyora:` ones; the effective-permissions view shows what a token can carry.

All four need the root key or an administrator of that tenant. Assigning a role to a public
application is `not_confidential`, and assigning the built-in `chabi-admin` role is
`reserved`. The same operations are in [GraphQL](graphql.md) and [gRPC](grpc.md).

### The token and `scope`

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  localhost:8080/api/v1/oauth/token
# {"access_token":"eyJ…","token_type":"Bearer","expires_in":900,"scope":"ledger:read ledger:write"}
```

With no `scope` parameter, the token of an application with the role `ledger-writer`
(`ledger:read`, `ledger:write`) carries:

```json
{"iss":"…","sub":"app_…","aud":"app_…","client_id":"app_…","tid":"…","jti":"…",
 "exp":1767000000,"nbf":1766999100,"iat":1766999100,"token_use":"access",
 "roles":["ledger-writer"],"permissions":["ledger:read","ledger:write"],
 "scope":"ledger:read ledger:write"}
```

The `scope` parameter and the `invalid_scope` error of RFC 6749 narrow it. Add
`-d scope=ledger:read` and the token carries:

```json
{"iss":"…","sub":"app_…","aud":"app_…","client_id":"app_…","tid":"…","jti":"…",
 "exp":1767000000,"nbf":1766999100,"iat":1766999100,"token_use":"access",
 "permissions":["ledger:read"],"scope":"ledger:read"}
```

- `permissions` and `scope` always name the same set.
- `scope` can only narrow. A name the application does not hold, an unknown or malformed
  name, and a value over 4096 bytes are all `invalid_scope`, and no token is issued. An
  application with no roles therefore gets `invalid_scope` for any name.
- An empty `scope`, or only spaces, counts as absent: the token carries everything.
- A narrowed token has no `roles`, because a role name stands for all of the role's
  permissions.
- An application without roles gets a token with no `roles`, `permissions` or `scope`.

### Verifying a machine token

By [introspection](authentication.md#verifying-tokens-in-your-application), the answer has
the permissions and role names that the token carries **and** the application still holds,
and `scope`, the same permissions joined by spaces.

Offline with the Go `guard`, set `MachineTenantID` to accept client-credentials tokens of
your tenant, whichever application they were issued to:

```go
g, err := guard.New(guard.Config{
	Issuer:          "https://id.example.com",
	Audience:        os.Getenv("CHABI_CLIENT_ID"),
	MachineTenantID: os.Getenv("CHABI_TENANT_ID"), // leave empty to refuse other applications' tokens
})
mux.Handle("POST /entries", g.Middleware(guard.RequirePermission("ledger:write")(addEntry)))
```

In other languages: verify the signature, `iss`, `exp` and `token_use` (`access`). A token
with no `sid` whose `sub`, `client_id` and only `aud` are the same is a machine's. Accept it
if `tid` is your tenant. Every other token must have your client ID in `aud`; a machine token
of your own application passes that too. Then check `permissions`.

**Give every route a permission check.** Once a service accepts machine tokens, a route
behind only `Middleware` is open to every confidential application of the tenant, with or
without roles, and `RequireRole` passes one that holds the role. In such a token `sub` is the
application's client ID, not a user ID; test `Claims.IsMachine` where a handler needs a
user. Even without `MachineTenantID`, the guard accepts the client-credentials token of its
own `Audience` application, which can carry permissions.

### When a change takes effect

| Change | Offline verification | Introspection |
|---|---|---|
| Role assigned to an application | The next token | Tokens already issued do not gain it |
| Role taken away, role or permission deleted, permission removed from a role | When the token expires | At once |
| Application disabled or deleted | When the token expires | At once |

### Limits

- **A machine token cannot be revoked.** Keep the application's access-token lifetime short.
- **`aud` is the application the token was issued to,** not the service it is sent to. A
  service accepts machine tokens by tenant and decides by permission.
- **A scope the application does not hold is refused,** not reduced.
- **A machine token cannot call Chabi's own API,** and the reserved `chabi:` and `keyora:`
  permissions are never put into one, also when a role holds them.
- **A granted scope can be longer than the 4096 bytes a request may name.**
- **A very large token is not issued.** See [token size](#token-size). A machine token
  holds each permission name twice (`permissions` and `scope`). An application with very
  many or long permission names should ask for the scopes it needs.

## Token size

Chabi's verification, and the `guard`, refuse a token over 16 KiB, so Chabi issues none. A
request that would need one fails with `token_too_large` (REST `422`, `400` at the OAuth
token endpoint; gRPC `INVALID_ARGUMENT`). Each refusal is a `token.refused` audit event.
Role and permission changes are not refused: the next sign-in, refresh or token request is.

**One change to a shared role can stop everyone who holds it from signing in,** and that
includes the built-in admin role: a permission added to it counts for every administrator.
The way back is the root admin key (`CHABI_ADMIN_KEY`).

- A sign-in opens no session, and a code from an authenticator app or a recovery code is not
  used up.
- A refresh token is not spent. It works again once the user's roles are reduced.
- An authorization code issued before the roles, or the listed values of user fields, grew is spent, and its
  session ends.
- A token [bound to a key](authentication.md#sender-constrained-tokens-dpop) is a little longer,
  for its `cnf` claim. So a request with a DPoP proof can be refused where the same request
  without one is not. If that happens to a code exchange, the code is spent as above.

The roles of a user's [groups](#groups) count too, so a role given to a group can do this to all of
its members.

To get a user back in, take roles away from them, remove them from a group, or take permissions
from their roles. An
administrator whose own token is too large cannot sign in to do it: use the root admin key,
or another administrator whose token still fits.

The values of [user fields](user-fields.md) (new, not independently reviewed) count as well, if the
application lists them in `token_fields`. Then an administrator can also shorten the user's values,
or take a field off the application. **Users can cause this themselves** with long values in a listed
field with `edit: user`; if they can no longer sign in, they need an administrator.

## Users, sessions and the audit trail

| Task | Call |
|---|---|
| Create a user directly | `POST $T/users` |
| Invite a person by email, with roles, groups and values (new, not independently reviewed) | `POST $T/invitations` (see [invitations](authentication.md#invitations)) |
| Find users | `GET $T/users?email=ada&status=active` |
| Disable a user (revokes their sessions) | `PATCH $T/users/{id}` `{"status": "disabled"}` |
| Clear a lockout, for wrong passwords and wrong MFA codes | `POST $T/users/{id}/unlock` |
| Turn off a user's MFA, after [checking who is asking](authentication.md#if-a-user-loses-their-codes) | `DELETE $T/users/{id}/mfa` |
| Require MFA, a longer password or a stricter lockout for the tenant | `PATCH $T/policy` (see [tenant policy](authentication.md#tenant-policy)) |
| Stop people from creating accounts by themselves (new, not independently reviewed) | `PATCH $T/policy` with `{"sign_up":"invited"}` (see [closing sign-up](authentication.md#closing-sign-up)) |
| See where a user is signed in | `GET $T/sessions?user_id=…&active=true` |
| Sign a device out | `DELETE $T/sessions/{id}` |
| Review security events | `GET $T/audit-events?type=user.login.failed` |
| Declare fields of your own for the users, and set their values (new, not independently reviewed) | `$T/user-fields` and `PATCH $T/users/{id}` (see [user fields](user-fields.md)) |
| [Pull the audit trail into another system](integration.md#pulling-the-audit-trail-into-a-siem) (new, not independently reviewed) | `GET $T/audit-events/export` |

Audit event types include `user.registered`, `user.login.succeeded`,
`user.login.failed`, `user.locked`, `user.logout`, `token.refreshed`,
`token.reuse_detected`, `token.refused`, `user.password.changed`, `user.password.reset`,
`user.email.verified`, `user.mfa.*`, `session.revoked`, `token.revoked`, `sso.*` and
`session.sso_detached` (single sign-on, not ready to use), and
`application.*` (with `application.role.*`), `role.*`, `permission.*`, `user.role.*`, `tenant.*` for administrative
changes. Groups have `group.created`, `group.updated`, `group.deleted`, `group.role.assigned`,
`group.role.unassigned`, `group.member.added` and `group.member.removed`, with the group as the
target. A [webhook](integration.md#receiving-webhooks) with the filter `role.*` or `user.*` does not
get these: add `group.*`. [User fields](user-fields.md#audit-events-and-webhooks) have
`user_field.created`, `user_field.updated` and `user_field.deleted`, which need the filter
`user_field.*`. [Invitations](authentication.md#audit-events-of-invitations) have
`invitation.created`, `invitation.resent`, `invitation.revoked`, `invitation.accepted` and
`invitation.refused`, which need the filter `invitation.*`. Each event records the actor, target, IP
address, user agent and request ID.
