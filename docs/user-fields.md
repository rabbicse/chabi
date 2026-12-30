# User fields

**New, not independently reviewed.** A tenant can declare fields of its own for its users, such as
a department, a badge number or a newsletter setting. Each user can have a value for each field.
It works over REST, GraphQL and gRPC.

- [Read this first](#read-this-first)
- [Declaring a field](#declaring-a-field)
- [The sign-up form](#the-sign-up-form)
- [Setting values](#setting-values)
- [Who sees a value](#who-sees-a-value)
- [Values in tokens and UserInfo](#values-in-tokens-and-userinfo)
- [Changing or deleting a field](#changing-or-deleting-a-field)
- [Audit events and webhooks](#audit-events-and-webhooks)
- [Limits](#limits)
- [Damaged stored values](#damaged-stored-values)
- [Upgrading](#upgrading)

## Read this first

- **Values are stored as they are.** They are not encrypted or hashed, and every administrator of
  the tenant can read them. Do not use a field for a password, a key or another secret.
- **A field with `edit: user` holds what the user claims.** Chabi does not check that it is true,
  and a signed token does not make it true. An app must not give rights because of such a value.
  Rights belong in [roles](authorization.md), or in a field that only administrators edit.
- **Showing a field shows what is already in it.** When you make a field visible to users, or let
  them edit it, every user sees the value that administrators wrote for them before. The change is
  [audited](#audit-events-and-webhooks).

## Declaring a field

An administrator of the tenant, or the root admin key, declares the fields:

```sh
curl -X POST http://localhost:8080/api/v1/tenants/$TENANT_ID/user-fields \
  -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"department","label":"Department","type":"string",
       "options":["Research","Sales"],"edit":"user","required_at_sign_up":true}'
```

| Property | Meaning |
|---|---|
| `name` | The key of the value: 1 to 40 lower-case letters, digits and `_`, with a letter first. Each name once in a tenant (`name_taken`). It cannot be changed |
| `label` | What a form calls the field, up to 80 characters |
| `type` | `string`, `integer` or `boolean`. It cannot be changed |
| `options` | For a string: the only values allowed, up to 50. An empty list allows any text |
| `max_length` | For a string: the most characters, 1 to 500. 200 if you leave it out |
| `edit` | Who sets the value: `admin` (administrators only, the default) or `user` (the user too) |
| `visible_to_user` | Whether the user sees the value. `false` if you leave it out, but always `true` with `edit: user` |
| `required_at_sign_up` | Whether [sign-up needs a value](#required-fields). Only with `edit: user` |

| Operation | Endpoint |
|---|---|
| Declare | `POST /api/v1/tenants/{tenant_id}/user-fields` |
| List | `GET /api/v1/tenants/{tenant_id}/user-fields` (all at once, oldest first, no pages) |
| Read, change, delete | `GET`, `PATCH`, `DELETE /api/v1/tenants/{tenant_id}/user-fields/{id}` |

Declaring takes an [`Idempotency-Key`](api.md#idempotency-keys) and changing an
[`If-Match`](api.md#conditional-requests). For the other two APIs see
[GraphQL](graphql.md#user-fields) and [gRPC](grpc.md#userfieldservice).

## The sign-up form

An app can ask which fields its form needs. This needs the application's ID, and for a confidential
application its secret, which is accepted through HTTP Basic only:

```sh
curl "http://localhost:8080/api/v1/auth/sign-up-fields?client_id=$CLIENT_ID"
```

```json
{"data": [{"name": "department", "label": "Department", "type": "string",
           "options": ["Research", "Sales"], "max_length": 200, "required_at_sign_up": true}]}
```

It lists the fields with `edit: user` only, also while the tenant has
[closed sign-up](authentication.md#closing-sign-up). **Anyone who has the ID of a public application
can read this list**, so put nothing confidential in a label or an option. The same list serves a
form where users change their values later.

The form sends the values in `fields`, by name, to `POST /api/v1/auth/register` or to
`…/auth/opaque/register/start`. An OPAQUE sign-up (experimental) checks them at the start. Its
finish drops a value whose field was deleted or taken from users in between.

### Required fields

`required_at_sign_up` applies to a sign-up with a password or with OPAQUE. Text of spaces only does
not count. **It does not apply** to these:

- a sign-up through Google, GitHub or another provider;
- registration in the [tutorial-compatibility API](legacy-tutorial-api.md);
- users that an administrator creates;
- users who exist when you declare the field.

It does apply when a person accepts an [invitation](authentication.md#invitations). There, a value that
the administrator put into the invitation counts too.

A user can also clear the value later. The app sees the gap: the name is missing in `fields` of
`GET /api/v1/users/me`, and the app can ask for the value then.

## Setting values

| Who | Where | Which fields |
|---|---|---|
| The user, at sign-up | `POST /auth/register`, `POST /auth/opaque/register/start` | `edit: user` |
| The user, later | `PATCH /users/me`, with `fields`, `name` or both | `edit: user` |
| An administrator | `POST` and `PATCH /tenants/{tenant_id}/users…` | All |
| An administrator, in an [invitation](authentication.md#invitations) | `POST /tenants/{tenant_id}/invitations` | All |
| The invited person | `POST /auth/invitations/accept`, `POST /auth/opaque/invitation/start` | `edit: user`; the other values of the invitation stay |

```sh
curl -X PATCH http://localhost:8080/api/v1/users/me \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"fields":{"department":"Sales","nickname":null}}'
```

This changes `department` and clears `nickname`, a second field with `edit: user`. If one name is refused,
nothing is stored: also a `null` needs a field that exists and that the caller may set.

- **A name that is not sent keeps its value. `null` clears it.** `{}` or `null` as a whole changes
  nothing.
- **Strings are kept as they are sent.** Chabi does not trim them. It refuses control characters
  other than tab and newline, and text that is not valid UTF-8.
- **Integers are whole numbers from -9007199254740991 to 9007199254740991**, the range that every
  JSON reader keeps exact.
- **Over REST, an integer must be written as one:** `1.0`, `1e3` and `"5"` are refused. Over GraphQL,
  a decimal is read as a 64-bit float first, rounded to the nearest one, and accepted when that is
  a whole number, so `1.0` is `1`. See
  [numbers in GraphQL](graphql.md#user-fields).
- **A refused value is `validation_failed` on `fields.<name>`**, and the message does not repeat the
  value. A user who names a field that only administrators edit gets the same answer as for a field
  that does not exist.

## Who sees a value

- **Administrators of the tenant** see every value in the answers of the administration operations, such
  as `GET /api/v1/tenants/{tenant_id}/users/{id}`. Their own sign-in and `/users/me` show them what any
  user sees.
- **Users** see the fields with `visible_to_user`: in the answer to a sign-up or sign-in and in
  `GET /users/me`. Hidden fields are not mentioned there.
- **The `ETag` of a user covers only what its reader sees.** A change of a hidden value still changes
  `updated_at`, so a user's `If-Match` can answer `412` although they see no other difference.

## Values in tokens and UserInfo

An application gets values only if an administrator lists their names in its `token_fields`:

```sh
curl -X PATCH http://localhost:8080/api/v1/tenants/$TENANT_ID/applications/$APP_ID \
  -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"token_fields":["department"]}'
```

The access tokens of its users, and `GET /api/v1/oauth/userinfo` with such a token, then have one
more claim:

```json
{"fields": {"department": "Sales"}}
```

- The list has up to 10 names of fields that users can see. `[]` empties it.
- `fields` is Chabi's own claim. OpenID Connect does not define it. ID tokens, client-credentials
  tokens and introspection do not have it.
- **Everyone who has the token can read the values.** A token is signed, not encrypted.
- **A token keeps the values it was issued with** until it expires, also after the value changes or
  the field is hidden or deleted. The next token, for example after a refresh, has the new value.
  UserInfo has it at once.
- **Taking a field off the list** normally works at once for new tokens. With the
  [memory cache](deployment.md#memory-cache), other instances can use the old list for up to
  `CHABI_MEMORY_CACHE_TTL`. If [Redis fails](deployment.md#if-redis-fails) during the change, the
  old list can be used for up to `CHABI_CACHE_TTL`. Hiding a value from the user, or deleting its
  field, does not wait for a cache.
- **Values count towards the [16 KiB of a token](authorization.md#token-size).** A sign-in that would
  need a bigger one fails with `token_too_large`. An administrator can shorten the user's values or
  take a field off the list. **Users can do this to themselves** with long values in a listed field with
  `edit: user`. If they can no longer sign in, they need an administrator.

## Changing or deleting a field

- **Existing values stay as they are.** Fewer `options` or a smaller `max_length` apply to the next
  value that is sent, not to the ones already stored. The same is true for `required_at_sign_up`.
- **A field that an application lists cannot be hidden:** `user_field_in_token`. Take it out of
  `token_fields` first. If it is listed and hidden at the same moment, both can succeed. No token or
  UserInfo has the value then, and `token_fields` in the answers does not name the field. An update of
  the application without `token_fields` keeps it, so it counts again when you show it again. An
  update with `token_fields` replaces the whole list.
- **Deleting a field takes its values out of every answer at once,** and its name out of every
  `token_fields`. They leave the database later, for one user at a time: with the next
  `PATCH /users/me` of the user, or the next update of the user by an administrator. **A sign-in, a new
  password, a password reset or a confirmed email address does not remove them.** See
  [removing the values of a deleted field](#removing-the-values-of-a-deleted-field).
- **A new field with the name of a deleted one starts empty.** Values belong to the declaration, not
  to its name.

### Removing the values of a deleted field

No single call removes them for all users. To be sure that they are gone from the database:

1. Check that every instance runs this version. An older one does not remove them.
2. Delete the field, and wait until the requests that were running at that moment have ended. One of
   them can still store a value.
3. List all users of the tenant (`GET /api/v1/tenants/{tenant_id}/users`), page by page with the cursor.
4. Send each of them an update that changes nothing, `PATCH /api/v1/tenants/{tenant_id}/users/{id}` with
   the body `{}`. A `200` means that this user has no value of a deleted field any more. Repeat the ones
   that failed.

Each such update is audited as `user.updated` and changes the user's `ETag`. Backups made earlier still
have the values, and access tokens keep them until they expire.

## Audit events and webhooks

| Event | Metadata |
|---|---|
| `user_field.created`, `user_field.deleted` | `name` |
| `user_field.updated` | `name`; `changed`, the properties that changed, with spaces between them; `edit` = `admin->user` when users may now edit the field; `visible_to_user` = `false->true` when they now see it |
| `user.registered`, `user.created`, `user.updated` | `fields`: the names of the fields whose value changed, with spaces between them |
| `invitation.created`, `invitation.resent` | `fields`: the names of the fields that have a value in the [invitation](authentication.md#audit-events-of-invitations) |
| `application.created`, `application.updated` | `token_fields`: the names, if the list changed |

The events have the names of fields, never a value, a label or an option. An app that needs the new
value reads the user. A [webhook](integration.md#receiving-webhooks) needs the filter `user_field.*`
for the first three: `user.*` does not match them.

## Limits

| Limit | Value |
|---|---|
| Fields in a tenant | About 30 (`user_field_limit_reached`). Creates at the same moment can exceed it by a few |
| Fields in the `token_fields` of an application | 10 |
| Values of one user | 2048 bytes of JSON for the fields with `edit: user`, and 2048 bytes for the fields with `edit: admin`, visible or hidden |

**Why two halves:** with one limit for all values, users could make their own values longer until
Chabi refuses them. They would learn how long the hidden ones are, and could stop an administrator
from writing. So nothing that users write into their fields stops an administrator from setting a
field with `edit: admin`, and the other way round. Changing `edit` moves the values of the field to
the other half; showing or hiding a field does not. What a user wrote then counts among the values
of the administrators. A user whose values are then over the limit keeps them, and they can still be
changed to something no longer than before. To make room, clear or shorten one, also in the same
request. When a person accepts an [invitation](authentication.md#invitations), only what they send counts
towards their 2048 bytes, not what the administrator filled in. So a new user can be over the limit
from the start; their values can be changed, but not to something longer in all.

## Damaged stored values

Chabi writes only values that fit their field's type. If somebody changes the database by hand, or
it is damaged, a stored value can have another type. Then:

- **An answer that would show it is `500 internal_error`:** `GET` of the user, their profile, a
  sign-in, a refresh or UserInfo. Such a sign-in opens no session, and such a refresh does not use up
  the refresh token.
- **Some answers leave the value out, without saying so:** the lists of users and of a group's
  members, unlocking a user, and an administrator's update of the user without a tag in `If-Match`.
- **In an [invitation](authentication.md#invitations)** the administrators' answers leave the value out, and
  the log has `invitation_id` instead of `user_id`. Accepting it is `internal_error`, unless the person sends
  a new value for the field. Invite the address again.
- **The log names the field, never the value.** Each answer that leaves a value out logs an error,
  `a damaged field value is left out of an answer`, with `user_id` and `field_id`.

**To repair it,** an administrator sends an update **without a tag** in `If-Match` that sets a new
value or clears the field with `null`. `If-Match: *` is accepted too, as it compares nothing. With a
tag, the update answers `internal_error`, because a tag covers every value. The answer to an update
without one has an `ETag`, but sending that one back also answers `internal_error` until the damaged
value is replaced or cleared.

**On a SQL database, all values of a user are one JSON text** (`users.fields`). If that text is not
JSON at all, Chabi cannot read the user's record, nor a list that has it. The log names the user, not
the text. Repair it in the database.

## Upgrading

- **A migration adds the table and two columns** (`0020_user_fields` on PostgreSQL and SQLite,
  `0017_user_fields` on MySQL), and MongoDB gets one new index. With `CHABI_AUTO_MIGRATE=false`, run
  `chabi migrate` before you start this version, also if you do not use fields.
- **Declare fields only once every instance runs this version.** One on the previous version does not
  know them and does not ask for a required value. It refuses `fields` over REST and GraphQL, and over
  gRPC it ignores them without an error, so a sign-up there succeeds and loses its values.
- **With Redis, a change to an application or a tenant made during a rolling upgrade from 0.3.0 can
  take up to `CHABI_CACHE_TTL` (30 seconds by default, 5 minutes at most) to reach instances on the
  other version.** That includes disabling an application and rotating its secret. The two versions do
  not share cached records, so neither clears the copies of the other.
- **After a downgrade, fields no longer count.** The old version neither shows nor asks for them, and its
  tokens and UserInfo have no `fields`; access tokens already issued keep theirs until they expire. The
  declarations, the values and `token_fields` stay in the database, where the old version can neither
  show nor remove them. **After the next upgrade they count again.**
- **The `ETag` of every user and application changes once,** because the answers have a new field.
  See the [changelog](../CHANGELOG.md).
