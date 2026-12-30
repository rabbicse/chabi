# Chabi SDK for Python

`chabi` verifies Chabi's access tokens in an API, and signs users in from a server, a
command-line tool or a desktop program. Python 3.10 or newer.

**New, not independently reviewed, not published.** Install it from a checkout of this
repository:

```sh
pip install ./sdk/python/sdk             # or, with the asyncio classes:
pip install "./sdk/python/sdk[async]"
```

The only dependency is `PyJWT[crypto]`; the `async` extra adds `httpx`.

## Protect an API

Make one `Verifier` for the process and share it between threads. It checks a token offline,
against the keys Chabi publishes (the key set format of RFC 7517), which it caches.

```python
from chabi.verify import Verifier

verifier = Verifier("https://id.example.com", "app_0123")  # CHABI_ISSUER, your client ID

claims = verifier.authenticate(authorization_header)  # "Bearer <token>"
claims.require_permissions("notes:write")             # ForbiddenError: answer 403
```

It accepts RS256, RS384 and RS512, and checks the signature, `exp`, `nbf`, the issuer, that
the audience is one you named, the types of the claims, and that the token is an access token
(an ID token is refused).

**Tokens bound to a key are refused.** A token with a `cnf` claim belongs to a client that must
prove its key with every request (DPoP). The verifier does not check such proofs, so it refuses
the token with `invalid_token` (`error.reason` is `cnf`), whatever `cnf` holds. A service that
wants these tokens can ask Chabi with `ConfidentialClient.introspect(token)`: `raw` has the key's
thumbprint in `cnf["jkt"]`. **`active` does not mean that a proof was checked**; your service has
to check it. In Go, [`src/guard`](../../../src/guard) checks it for you.

| Error | Answer | Codes |
|---|---|---|
| `TokenError` | 401 | `missing_token`, `invalid_token`, `token_expired` |
| `ForbiddenError` | 403 | `forbidden` |
| `KeysUnavailableError` | 503 | `identity_unavailable`: no key, and none could be fetched |

`claims.amr` says how the user signed in, such as `("pwd", "otp", "mfa")`.

`error.reason` of a `TokenError` is for your own records; do not send it to the caller. With
keys cached, verification goes on while Chabi is down.

Offline verification does not see a sign-out or a change of roles: a token stays good until it
expires. Where that matters, ask Chabi with `ConfidentialClient.introspect(token)`. It answers
for the tokens of every application of your tenant, so compare `client_id` as well as `active`.

A FastAPI dependency (not shipped), used as `Depends(require("notes:write"))`:

```python
from fastapi import HTTPException, Request
from chabi import ForbiddenError, KeysUnavailableError, TokenError
from chabi.verify import Claims

def require(*permissions: str):
    def current_user(request: Request) -> Claims:
        try:
            claims = verifier.authenticate(request.headers.get("Authorization"))
            return claims.require_permissions(*permissions)
        except (TokenError, ForbiddenError, KeysUnavailableError) as error:
            raise HTTPException(error.status, error.code)
    return current_user
```

A Flask decorator (not shipped), used as `@signed_in("notes:write")`:

```python
import functools
from flask import g, request
from chabi import ForbiddenError, KeysUnavailableError, TokenError

def signed_in(*permissions):
    def decorate(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            try:
                claims = verifier.authenticate(request.headers.get("Authorization"))
                g.claims = claims.require_permissions(*permissions)
            except (TokenError, ForbiddenError, KeysUnavailableError) as error:
                return {"error": {"code": error.code}}, error.status
            return view(*args, **kwargs)
        return wrapper
    return decorate
```

## Sign users in from a server

A server holds a client secret and uses `ConfidentialClient`. Take the secret from the
server's configuration, never from code.

```python
from chabi import Forwarded, MfaRequiredError
from chabi.client import ConfidentialClient

client = ConfidentialClient("https://id.example.com", "app_0123", client_secret)
user = Forwarded(ip=caller_ip, user_agent=caller_agent)

try:
    tokens = client.login(email, password, forwarded=user)
except MfaRequiredError as need:  # ask the user for a code
    tokens = client.login_mfa(need.mfa_token, ask_for_code(), forwarded=user)
```

`Forwarded` names the user a call is made for. Chabi takes the address from it only with
`CHABI_TRUST_PROXY_HEADERS` set, which is safe only when nothing but your own servers can reach
Chabi. Without it, all your users share one address for Chabi's rate limits.

### A tenant that requires MFA

Where the tenant's rule requires MFA and the user has none, a sign-in raises
`MfaEnrollmentRequiredError` instead: set the second factor up, then finish the sign-in.

```python
from chabi import MfaEnrollmentRequiredError

try:
    tokens = client.login(email, password, forwarded=user)
except MfaEnrollmentRequiredError as need:
    setup = client.begin_mfa_enrollment(need.enrollment_token, forwarded=user)
    code = ask_for_first_code(setup.otpauth_uri)  # show it as a QR code
    tokens = client.login_mfa(enrollment_token=need.enrollment_token, mfa_code=code, forwarded=user)
    show_once(tokens.recovery_codes)              # Chabi does not give them again
```

`PublicClient` has the same methods, and `authorize` and `sign_in_with_pkce` take
`enrollment_token` with `mfa_code` too. The tokens go into a `Session` like any others.

Security keys (WebAuthn) as a second factor have no method here: the routes are reached through
`request`, whose answer is a plain dict that `Session.adopt` does not take.

A browser sends several requests at once with the same expiring session, and a refresh token
works once. `RefreshGate` makes them share one refresh:

```python
from chabi.session import RefreshGate

gate = RefreshGate(client.refresh)  # one for the process
tokens = gate.refresh(refresh_token, session_id, forwarded=user)
if tokens is None:
    ...  # sign in again
```

A gate is per process. With several workers or machines, send all requests of one session to
the same one (sticky sessions), or serialize them with a shared lock of your own; otherwise the
second use of a token ends the session. At sign-out, call `client.logout` and then
`gate.forget(session_id)`.

### Custom user fields

A tenant can declare fields of its own for its users, such as a team or a number of seats. All four
clients (public and confidential, blocking and asyncio) take their values:

```python
for field in client.sign_up_fields():  # what the form asks for, the oldest field first
    ask(field.label, field.type, field.options, field.required_at_sign_up)

user = client.register(email, password, name, fields={"team": "Research", "seats": 12})
user.fields["seats"]  # 12

profile = client.update_profile(access_token, fields={"newsletter": True, "team": None})
```

- **`None` for a value removes it.** A field that is not named keeps its value, and so does the name
  when `name` is not given.
- **A value is a `str`, an `int` or a `bool`,** sent and read back as what it is: `True` is never `1`.
  To Python a `bool` is an `int` too, so ask for `bool` first. A `float` is a `TypeError` before
  anything is sent, `12.0` and `nan` as well. Chabi checks everything else: a value or a name it refuses
  is `validation_failed`, with `fields.<name>` in `details`.
- `User`, `Profile` and `Claims` have `fields`, a mapping by name. It is empty when there are none, and
  with a Chabi that is older than the fields.
- **`Claims.fields` has only the fields that the application lists in its `token_fields`,** with the
  values from when the token was issued. An ID token has none.
- `repr()` of a `User`, a `Profile`, an `Invitation` or `Claims` shows neither the values nor `raw`, which has them too.
  `fields` and `raw` themselves print what is in them: do not log them.
- Declaring fields and setting them for other users is for administrators, through `request`.

### Manage groups

A group gives its roles to every user in it. `ConfidentialClient` and `AsyncConfidentialClient`
have a method for each operation on groups:

```python
group = client.create_group(admin_token, tenant_id, "support", "Answers mail")
client.assign_group_role(admin_token, tenant_id, group.id, role_id)
client.add_group_member(admin_token, tenant_id, group.id, user_id)

client.update_group(admin_token, tenant_id, group.id, description="")  # keeps the name
members = client.list_group_members(admin_token, tenant_id, group.id, limit=100, offset=0)
```

The others are `list_groups`, `get_group`, `delete_group`, `list_group_roles`,
`unassign_group_role`, `remove_group_member` and `list_user_groups`.

- **The first argument is an administrator's access token or Chabi's root key.** Whoever has it
  controls the tenant, or all of Chabi. Keep it on your server, and out of logs and of code.
  These calls do not carry the application's client secret.
- **A token that is bound to a key (DPoP) cannot be used here.** These calls send `Bearer` and no
  proof, and Chabi refuses such a token without one. Take an administrator's token that was issued
  without DPoP.
- A role with the permission `chabi:admin` makes every member of the group an administrator.
- `update_group` sends only what is given. An empty name is refused before it is sent, as in
  `create_group`.
- An ID can be any text and stays one part of the path (`a/b` is sent as `a%2Fb`). Refused before
  anything is sent: an empty one, one with a control character, and one with `.` or `..` as a
  part of a path, such as `../x`, also percent-encoded.
- `list_groups` and `list_group_members` give one page: go on with a higher `offset` until a
  page has fewer entries than its `limit` (20 unless given, at most 100).
- **No `ETag` and no `If-Match`.** An update overwrites what somebody else changed in the
  meantime. `request` does not give or take these headers either: where you need them, call the
  route with an HTTP library.

### Invite people

An administrator can invite a person by email with roles, groups and field values, also while the
tenant has closed sign-up (`sign_up` is `invited`; `register` then answers `sign_up_closed`).
Invitations are new in Chabi too, and not independently reviewed. `ConfidentialClient` and
`AsyncConfidentialClient` manage them:

```python
sent = client.create_invitation(admin_token, tenant_id, "grace@example.com",
                                role_ids=[role_id], group_ids=[group_id], fields={"team": "Research"})
sent.token  # None: Chabi mailed it

waiting = client.list_invitations(admin_token, tenant_id, limit=100, status="pending")
client.resend_invitation(admin_token, tenant_id, sent.invitation.id, expires_in_seconds=86400)
client.revoke_invitation(admin_token, tenant_id, sent.invitation.id)
```

The page behind the link uses the application's own client. All four clients have these two:

```python
info = client.inspect_invitation(token)  # tenant_name, email, name, expires_at
user = client.accept_invitation(token, password, name, fields={"team": None})  # then sign in
```

- **The token is a secret: whoever has it can create the account.** The SDK sends it in the body only,
  and hides it in its errors and in `repr()` of `SentInvitation`. `token` and `raw` themselves
  hold it. Keep it out of logs, load no third-party content on the page of the link, and take it out of the
  address bar.
- **`send_email=False`** makes Chabi mail nothing: the token is in `sent.token`, this once, for you to hand
  over. The address then counts as not verified.
- **The first argument** is an administrator's token or the root key, with the rules of
  [groups](#manage-groups): these calls send no client secret, and a DPoP token cannot be used.
- An argument that is not given is not sent. Without `name` in `accept_invitation` the person has the name
  of the invitation, and an empty one clears it. `None` for a value of `fields` removes the one from the
  invitation.
- The application must be of the invitation's tenant. A bad token is `invalid_verification_token`
  (`Codes.INVALID_VERIFICATION_TOKEN`), whatever is wrong with it.
- **A new invitation for the same address replaces the open one,** whose token stops working. There is no
  `Idempotency-Key`: when an answer is lost, make the invitation again.
- **An invitation that gives `chabi:admin`** works only while the administrator who sent it last is one. One
  that was sent with the root key always does.
- When two administrators invite the same address, or send an invitation again, at the same time, one of them
  gets `conflict` (`Codes.CONFLICT`), and the token of the other works.
- The values of an invitation are gone once it is closed or expired. One that is sent again after it expired
  has lost them.
- `accept_invitation` does not sign the user in. When its answer is lost, the account may have been made: try
  a sign-in with the password.
- Accepting an invitation with OPAQUE has no method here.

## Command-line and desktop programs

A program on a user's device cannot keep a secret: use `PublicClient`, which takes none.
`sign_in_with_pkce` runs the authorization code flow with the S256 method of RFC 7636, and a
`Session` keeps the tokens fresh.

```python
from chabi.client import PublicClient

client = PublicClient("https://id.example.com", "app_0123")
tokens = client.sign_in_with_pkce("com.example.app:/callback", email=email, password=password)

session = client.session(allowed_origins=["https://api.example.com"])
session.adopt(tokens)
response = session.fetch("GET", "https://api.example.com/notes")  # status, headers, body
session.sign_out()
```

`session.fetch` sends the access token to `allowed_origins` only (by default Chabi's own),
refreshes it when it is about to expire or after a 401, follows no redirect and refuses an
answer of more than 1 MiB. It is for API calls, not downloads. `session.access_token()` gives
the token to another HTTP library.

## Where the refresh token lives

A `Session` keeps its refresh token in a `TokenStore`, three methods: `load() -> str | None`,
`save(refresh_token)` and `clear()`. The default, `MemoryTokenStore`, is in memory and is the
only store shipped: **the SDK never writes a file**, and the user signs in again after a
restart.

An application that writes a persistent store takes on the protection of a long-lived
credential: whoever reads it is signed in as that user until the session ends. The operating
system's keyring is the place for it, not a plain file. `save` has to replace the token before
it returns, because the one before is used up.

## asyncio

`chabi.aio` has `AsyncVerifier`, `AsyncPublicClient`, `AsyncConfidentialClient`,
`AsyncSession` and `AsyncRefreshGate`, with the same names and arguments; what sends or waits
is a coroutine. Install the `async` extra. An object belongs to one event loop.

```python
from chabi.aio import AsyncPublicClient

async def main() -> None:
    client = AsyncPublicClient("https://id.example.com", "app_0123")
    session = client.session()
    tokens = await client.login(email, password)
    await session.adopt(tokens)
```

- A caller that is cancelled does not interrupt a refresh: it runs to its end and is saved.
- `httpx` logs the method and URL of every request at level INFO, under the logger `httpx`. A
  secret in the query of a URL given to `fetch` would be in those lines.
- `httpx` looks host names up on the event loop's default thread pool. When your own blocking
  work fills that pool, requests to a host name end as `unavailable` after `timeout`.

## Errors

Every error is a `ChabiError` with a stable `code`. **Branch on `code`**, not on the message.

| Class | When |
|---|---|
| `ChabiApiError` | Chabi answered with an error: `status`, `code` (Chabi's, or `unexpected`: [when](#what-an-error-hides)), `message`, `details`, `request_id`, `retry_after` |
| `MfaRequiredError` | A `ChabiApiError` with `code` `mfa_required`: `mfa_token`, `expires_in` |
| `MfaEnrollmentRequiredError` | A `ChabiApiError` with `code` `mfa_enrollment_required`: `enrollment_token`, `expires_in` |
| `ChabiUnavailableError` | No usable answer: `unavailable` (network, time-out, redirect) or `invalid_response` |
| `SignedOutError` | `signed_out`: there is no session, or not the one the call was made for. The cause is Chabi's refusal, when there was one |
| `TokenError` | 401: `missing_token`, `invalid_token`, `token_expired` |
| `ForbiddenError` | 403: `forbidden` |
| `KeysUnavailableError` | 503: `identity_unavailable` |

`chabi.Codes` holds the known codes. `/api/v1` may add some, so treat another string as an
error you do not know. A wrong argument is a `ValueError` or `TypeError`. `details`, `mfa_token` and
`enrollment_token` can hold secrets and are not printed with the error: do not log them.

### What an error hides

**An error hides what it would repeat of your request.** An answer can come from a proxy or a debugging
server that repeats the request. When its message or its request ID has one of the values below in it,
the message is replaced by one that says so, and `request_id` is `None`. The path of the call is left out of
an error when it has a value of 16 bytes or more in it, or a shorter one as a whole segment.

- **Which values count:** the credentials in `Authorization` (the token, or the application's
  credentials and the client secret alone), and **every text and number in the body and the query**, whatever it
  is for, except those of `client_id`, `email`, `name`, `description`, `redirect_uri`, `scope`,
  `grant_type`, `response_type`, `code_challenge`, `code_challenge_method`, `limit`, `offset`, `status` and
  `expires_in_seconds`.
  A value in `fields` counts whatever its field is called, `name` too, and there `True` and `False` count as well.
- **So a harmless message can be hidden too, and a short value hides many.** After `request` with the
  body `{"mode":"active"}` each message with "active" in it is hidden, and after `{"days":3}` each
  with a "3". After `fields={"newsletter": False}` each message with the word "false" is hidden.
- **A request ID is not hidden for a short value in it.** A value of the body under 16 bytes, such as a small
  number, hides the request ID only when it is all of it. A longer one hides it as a part too, and so do a token,
  a client secret and a value of the query of any length.
- **The code can change.** `code` is Chabi's own unless it equals one of these values, contains one of
  16 bytes or more, or cannot be a code (letters, digits, `_`, `.` and `-`, at most 64). An error answer
  then has the code `unexpected`, as one without an error has, and an answer with a 2xx status is a
  `ChabiUnavailableError` with `invalid_response`.
- **What is found:** a whole value, in any letter case, as it is, percent-encoded, or with the usual escapes
  of JSON.
  A part of one is not noticed: a proxy that cuts a token short still shows that part.
  `details` are not checked.

## Things to know

- **A refresh is never retried.** Chabi's refresh tokens work once, and a second use ends the
  session. When the answer to a refresh is lost, the user may have to sign in again.
- Use one `Session` per stored refresh token. Several over one store (several processes, say)
  must get the same `lock`.
- Plain `http` is refused except for a loopback host, or with `allow_insecure_http`.
- Token times are checked against the system clock: keep it right.
- The `id_token` of a sign-in is returned unchecked, and `Verifier` does not accept it.
- A route without a method here goes through `request(method, path, body=..., bearer=...)`. The path is
  checked before anything is sent: it starts with one `/`, is ASCII without white space, `\` or `#`,
  has no `%` that starts no escape, and before the query no `.` or `..` as a segment, also
  percent-encoded up to four times (`..%2F`, `%252e%252e`). Percent-encode an ID that you put into it.
- A transport of your own takes a `chabi.Request` and returns a `chabi.Response`; its type is
  `chabi.Transport`.

## Tests

`make -C src test-sdk-python` runs the unit tests against a fake Chabi, `mypy --strict` and a
check of the built wheel. CI also runs the live tests in `tests/live` against a real Chabi,
where a skipped test is a failure, and `examples/verify.py` against
[`contract/server.py`](contract/server.py).
