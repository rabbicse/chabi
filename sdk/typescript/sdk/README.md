# @chabi/sdk

A TypeScript and JavaScript SDK for [Chabi](../../../README.md), an identity server with
an API and no pages of its own. It checks Chabi's access tokens in your API, and it signs
users in and keeps them signed in, from your server or from an app on their device.

**New, not independently reviewed, not published.**

This project has put nothing on npm under this name, so do not install it by name. Install
it from a checkout. Build it first, in this directory:

```sh
npm ci && npm run build
```

Then add it to your application as a `file:` dependency:

```json
{ "dependencies": { "@chabi/sdk": "file:../chabi/sdk/typescript/sdk" } }
```

| Import | For |
|---|---|
| `@chabi/sdk/verify` | An API that receives access tokens. |
| `@chabi/sdk/server` | A server that signs users in. It holds a client secret. |
| `@chabi/sdk/client` | An app on the user's device, which cannot keep a secret. |
| `@chabi/sdk` | The error classes, the error codes and the result types. |

You need a running Chabi and an application registered in it. The
[integration guide](../../../docs/integration.md) shows how to get both.

## Protect an API

Make one verifier when the service starts, and use it for every request. It fetches Chabi's
public keys, keeps them, and checks tokens without a call to Chabi for each request.

```ts
import { ForbiddenError, KeysUnavailableError, TokenError } from "@chabi/sdk";
import { createVerifier } from "@chabi/sdk/verify";

const verifier = createVerifier({
  issuer: "https://id.example.com", // Chabi's CHABI_ISSUER
  audience: "app_...",              // your application's client ID
});

export async function listNotes(request: Request): Promise<Response> {
  try {
    const claims = await verifier.authenticate(request.headers.get("authorization"));
    claims.requirePermissions("notes:read");
    return Response.json({ notes: [], reader: claims.sub });
  } catch (error) {
    if (error instanceof TokenError || error instanceof ForbiddenError || error instanceof KeysUnavailableError) {
      return Response.json({ error: { code: error.code, message: error.message } }, { status: error.status });
    }
    throw error;
  }
}
```

`authenticate` takes the value of the `Authorization` header. `verify` takes the token
itself. Both check that:

- the algorithm is RS256, RS384 or RS512, and the key is published for that algorithm. Pass
  `algorithms: ["RS512"]` to accept only the one your Chabi uses;
- the signature is right;
- `iss` is your issuer and `aud` holds your application;
- `exp` is in the future, and `nbf`, when there is one, is not. `leewaySeconds` allows for
  clocks that differ (default 0, at most 300);
- `token_use` is `access`. An ID token has the same issuer and audience, and is refused;
- it has no `cnf` claim: see below.

**Tokens bound to a key are refused.** A token with a `cnf` claim belongs to a client that must
prove its key with every request (DPoP). The verifier does not check such proofs, so it refuses
the token with `invalid_token` (`error.reason` is `cnf`), whatever `cnf` holds. A service that
wants these tokens can ask Chabi with `introspect`: `raw` has the key's thumbprint in `cnf.jkt`.
**`active` does not mean that a proof was checked**; your service has to check it. In Go,
[`src/guard`](../../../src/guard) checks it for you.

| Error | `status` | `code` | Meaning |
|---|---|---|---|
| `TokenError` | 401 | `missing_token` | No bearer token in the header. |
| `TokenError` | 401 | `token_expired` | The token was good and its time is over. The client can refresh. |
| `TokenError` | 401 | `invalid_token` | Any other refusal. `error.reason` says why, for your own log. |
| `ForbiddenError` | 403 | `forbidden` | `requirePermissions` or `requireAnyRole` said no. |
| `KeysUnavailableError` | 503 | `identity_unavailable` | The token's key is not known, and the last fetch of the keys failed. This says nothing about the token. |

Tokens signed with a key that is known still verify while Chabi is down. If your service reaches
Chabi at another address than the issuer, pass `jwksUrl`.

**A verifier does not see a sign-out.** A token stays valid until it expires, also after the
user signed out, was disabled or lost a role. Where that is too late, ask Chabi with
`introspect`:

```ts
import { ConfidentialClient } from "@chabi/sdk/server";

const clientId = "app_...";
const chabi = new ConfidentialClient({
  baseUrl: "https://id.example.com",
  clientId,
  clientSecret: process.env.CHABI_CLIENT_SECRET!,
});

export async function isLive(accessToken: string): Promise<boolean> {
  const live = await chabi.introspect(accessToken);
  return live.active && live.clientId === clientId;
}
```

**Compare `clientId`.** Chabi answers for every application of the same tenant, so a token
that was made for another one is `active` too.

**Do not ask on every request of a busy API.** Chabi limits the calls to `/api/v1/auth/` from
one address, by default to 60 a minute with a burst of 20, and `introspect` always counts for
your server's own address, together with every call you make without `forwarded`. Above that
it fails with `rate_limited`.

## Sign users in from a server

`ConfidentialClient` is for a server that holds the client secret. Make one for the whole
server. It keeps nothing about a user.

```ts
import { MfaRequiredError } from "@chabi/sdk";
import type { Tokens } from "@chabi/sdk";
import { ConfidentialClient } from "@chabi/sdk/server";
import type { Forwarded } from "@chabi/sdk/server";

const chabi = new ConfidentialClient({
  baseUrl: "https://id.example.com",
  clientId: "app_...",
  clientSecret: process.env.CHABI_CLIENT_SECRET!,
});

export async function signIn(email: string, password: string, forwarded: Forwarded): Promise<Tokens | { mfaToken: string }> {
  try {
    return await chabi.login({ email, password }, { forwarded });
  } catch (error) {
    // The password was right. Ask for the code, then call finishSignIn.
    if (error instanceof MfaRequiredError) return { mfaToken: error.mfaToken };
    throw error;
  }
}

export function finishSignIn(mfaToken: string, mfaCode: string, forwarded: Forwarded): Promise<Tokens> {
  return chabi.loginMfa({ mfaToken, mfaCode }, { forwarded });
}
```

After a wrong code (`invalid_mfa_code`) the same `mfaToken` can be tried again. A tenant that
requires MFA answers in another way for a user who has none: see
[When the tenant requires MFA](#when-the-tenant-requires-mfa). The client
also has `register`, `signUpFields`, `inspectInvitation`, `acceptInvitation`, `refresh`, `logout`, `profile`, `updateProfile`, `authorize`, `exchangeCode`,
`introspect` and `clientCredentials`. The last one gets a token for the application itself,
with no user in it.

**`forwarded`** is the user's address and `User-Agent`: `{ ip, userAgent }`. Without it Chabi
sees your server for every user. Chabi uses the address only when it runs with
`CHABI_TRUST_PROXY_HEADERS=true`. Take the address from the connection, or from a proxy that
you run, and never from a header that a user can write.

This entry must not reach a browser. A bundle for browsers gets classes that only throw, and
the constructor throws on a web page. It does not notice a web worker or a mobile app, so
keep it out of those yourself.

### When the tenant requires MFA

A tenant can require a second step from its users
([tenant policy](../../../docs/authentication.md#tenant-policy)). A user who has not set one up
then gets `MfaEnrollmentRequiredError` for the right password, from `login`, `authorize` and
`signInWithPkce`. It is not an `MfaRequiredError`. There is no session yet: the user sets up an
authenticator app first.

```ts
import { MfaEnrollmentRequiredError } from "@chabi/sdk";

// Step 1: keep the enrollment token on the server, and show the URI as a QR code.
export async function startSetUp(email: string, password: string, forwarded: Forwarded) {
  try {
    return { tokens: await chabi.login({ email, password }, { forwarded }) };
  } catch (error) {
    if (!(error instanceof MfaEnrollmentRequiredError)) throw error;
    const { enrollmentToken } = error;
    const { otpauthUri } = await chabi.beginMfaEnrollment({ enrollmentToken }, { forwarded });
    return { enrollmentToken, otpauthUri };
  }
}

// Step 2: the app's first code. tokens.recoveryCodes are sent this once: show them to the user.
export function finishSetUp(enrollmentToken: string, mfaCode: string, forwarded: Forwarded): Promise<Tokens> {
  return chabi.loginMfa({ enrollmentToken, mfaCode }, { forwarded });
}
```

- The `enrollmentToken` is good for `expiresIn` seconds, for the application that got it.
  Whoever has it can set up the user's authenticator, so keep it on your side.
- After a wrong code (`invalid_mfa_code`) the same token can be tried again. A token that is
  no good answers `invalid_enrollment_token`: sign in again.
- `authorize` takes `{ enrollmentToken, mfaCode }` too, and checks the `state` and `iss` of its
  answer as always.
- `PublicClient` has the same `beginMfaEnrollment`. After it, call `loginMfa`, or
  `signInWithPkce` with `enrollmentToken` and `mfaCode`, and give the tokens to
  `session.adopt`.
- **The recovery codes can be lost.** When the code was accepted and the answer then fails the
  `state` or `iss` check (`authorize`, `signInWithPkce`), or the code exchange of
  `signInWithPkce` fails, MFA is on and the codes are gone: the user signs in with the app and
  makes new ones.

**Other sign-ins without a method of their own:**

- **Security keys as the second step.** The error is an `MfaRequiredError`, but `loginMfa` takes
  only a code from an authenticator app or a recovery code. For a key, send the MFA token as
  `mfa_token` to `/api/v1/auth/login/mfa/webauthn`, and then the browser's answer to
  `/api/v1/auth/login/mfa`, as
  [the documentation](../../../docs/authentication.md#security-keys-webauthn) says.
- **Passkeys, Google and GitHub, and OPAQUE** (experimental). Their routes are in
  [the documentation](../../../docs/authentication.md) too. For OPAQUE there is a package,
  [`@chabi/opaque`](../opaque/README.md), which signs up, signs in and
  [accepts invitations](../opaque/README.md#invitations).

All of these answer in Chabi's envelope, so `request` reaches them, and the tokens come back as
Chabi's `data`, with its names (`access_token`). The SDK's tests do not cover them.

### Many users, one refresh each

A Chabi refresh token works once. A second use looks like theft, and Chabi ends the session.
A browser often sends several requests at once with the same expired session, so a server has
to refresh only once for all of them. `RefreshGate` does that:

```ts
import { RefreshGate } from "@chabi/sdk/server";

const gate = new RefreshGate({ refresh: (token, call) => chabi.refresh(token, call) });

export async function renew(refreshToken: string, sessionId: string, forwarded: Forwarded): Promise<Tokens | null> {
  // null: the session is over. Delete it and ask the user to sign in again.
  return gate.refresh(refreshToken, sessionId, { forwarded });
}

export async function signOut(refreshToken: string, sessionId: string): Promise<void> {
  try {
    await chabi.logout(refreshToken);
  } finally {
    gate.forget(sessionId); // after logout, also when it failed
  }
}
```

- Save the new `refreshToken` in place of the old one.
- The gate returns `null` for the four codes that end a session, and for an answer of Chabi
  without usable tokens (see [Errors](#errors)). It throws everything else: keep the session
  then. A wrong client secret
  (`invalid_client`) is one of those, and signs nobody out.
- Callers that share a refresh share the third argument of the first one. That of the others
  is not used, and when the first one's `forwarded` is not valid, the call fails for all of
  them.
- **The gate works within one process.** With several processes or machines, send all requests
  of a session to the same one.
- It keeps the new tokens in memory for requests that still come with the old one. 30 seconds
  (`rememberSeconds`) after the answer arrived, on a clock that a change of the computer's time
  does not move, it does not hand them out any more, but it removes them only at
  the next call of any kind: in a quiet server they can stay in memory for as long as the
  process runs. `forget` removes those of one session at once.

### User fields

A tenant can declare fields of its own for its users, such as a team or a badge number (new in
Chabi, not independently reviewed). Both clients can ask which ones a sign-up form needs, send the
values, and change them later:

```ts
import type { Profile, User } from "@chabi/sdk";

/** What a form has to show: name, label, type, options, maxLength and requiredAtSignUp. */
export const formFields = () => chabi.signUpFields();

export function signUp(email: string, password: string, forwarded: Forwarded): Promise<User> {
  return chabi.register({ email, password, fields: { team: "Research", badge: 1204, newsletter: true } }, { forwarded });
}

/** Changes the badge, clears the team, and leaves everything else as it is. */
export function changeBadge(accessToken: string, badge: number): Promise<Profile> {
  return chabi.updateProfile(accessToken, { fields: { badge, team: null } });
}
```

- **Values are strings, whole numbers and booleans.** They come back in `fields` of a user, a
  profile and the claims of a token, with these types. `fields` is an empty object when there are
  none, also from a Chabi that does not know user fields.
- **Turn the text of a form into the field's type yourself.** `"1204"` is a string, and Chabi
  refuses it for a whole number.
- **Whole numbers are exact, or refused.** The range is that of `Number.isSafeInteger`, which is
  also Chabi's. A number outside it, `NaN`, `Infinity`, a `bigint`, a list or an object is a
  `TypeError` before anything is sent, and the error names the field and not the value. Every other
  rule is Chabi's: `validation_failed`, with `fields.<name>` in `error.details`.
- **`null` clears a field, `undefined` leaves it as it is.** In `register` both mean no value.
- **Results show the values when they are printed.** `console.log` or `JSON.stringify` of a user, a
  profile, an invitation, tokens or claims has them in `fields` and in `raw`: log the ID instead.
- **`fields` has no prototype**, because a field may be called `constructor`. `fields.constructor`
  is the field's value or `undefined`, but `fields.hasOwnProperty` does not exist: use
  `Object.hasOwn(fields, name)`. Where a framework takes only ordinary objects, pass a copy,
  `{ ...fields }`.
- **A token has only the fields that its application lists** (`token_fields`), as they were when it
  was issued. It keeps a value until it expires, and everyone who has the token can read it. The
  verifier refuses a token whose `fields` claim holds anything but such values.
- `introspect` does not give fields. UserInfo does, but the SDK has no method for it. Declaring
  fields, and setting the ones that only administrators edit, goes through
  [`request`](#things-to-know) with an administrator's token.

### Manage groups

A group gives its roles to every user in it. `ConfidentialClient` has a method for each
operation on groups:

```ts
/** Makes a group with one role, and puts a user into it. */
export async function addToSupport(admin: string, tenantId: string, roleId: string, userId: string): Promise<void> {
  const group = await chabi.createGroup(admin, tenantId, { name: "support", description: "Answers mail" });
  await chabi.assignGroupRole(admin, tenantId, group.id, roleId);
  await chabi.addGroupMember(admin, tenantId, group.id, userId);
}
```

- **The first argument is an administrator's access token or Chabi's root key.** Whoever has it
  controls the tenant, or all of Chabi. Keep it on your server, and out of logs, of code and of
  every browser bundle. These calls do not carry the application's client secret.
- **A token that is bound to a key (DPoP) cannot be used here.** These calls send `Bearer` and no
  proof, and Chabi refuses such a token without one. Take an administrator's token that was issued
  without DPoP.
- A role with the permission `chabi:admin` makes every member of the group an administrator.
- The others are `listGroups`, `getGroup`, `updateGroup`, `deleteGroup`, `listGroupRoles`,
  `unassignGroupRole`, `listGroupMembers`, `removeGroupMember` and `listUserGroups`.
  `updateGroup` sends only what is given: `{ description: "" }` clears the description and keeps
  the name. An empty name is refused before it is sent, as in `createGroup`.
- An ID can be any text and stays one part of the path (`a/b` is sent as `a%2Fb`). Refused before
  anything is sent: an empty one, one with a control character, and one with `.` or `..` as a
  part of a path, such as `../x`, also percent-encoded.
- `listGroups` and `listGroupMembers` give one page, `{ limit, offset }`: go on with a higher
  `offset` until a page has fewer entries than its `limit` (20 unless given, at most 100).
- **No `ETag` and no `If-Match`.** An update overwrites what somebody else changed in the
  meantime. `request` does not give or take these headers either: where you need them, call the
  route with `fetch`.

### Invite people

An administrator can invite a person by email, with roles, groups and values of user fields (new
in Chabi, not independently reviewed). It works while the tenant has closed sign-up too:

```ts
import type { InvitationInfo } from "@chabi/sdk";

/** Chabi mails the token to the address. */
export async function invite(admin: string, tenantId: string, email: string, groupId: string): Promise<string> {
  const { invitation } = await chabi.createInvitation(admin, tenantId, { email, groupIds: [groupId], fields: { team: "Research" } });
  return invitation.id;
}

/** The page behind the link: whom to greet. It does not use the token up. */
export const greet = (token: string, forwarded: Forwarded): Promise<InvitationInfo> => chabi.inspectInvitation(token, { forwarded });

/** Makes the account. It does not sign the user in: call login next. */
export function join(token: string, password: string, forwarded: Forwarded): Promise<User> {
  return chabi.acceptInvitation({ token, password }, { forwarded });
}
```

- **The token is a secret.** Whoever has it can create the account. A page that gets it from a link
  should load nothing from others and take it out of the address bar. The SDK sends it in the body
  only, and shows it in no error, as [What an error hides](#what-an-error-hides) says.
- **With `sendEmail: false` Chabi mails nothing**, and the answer has the `token` for you to hand
  over. The address is then not verified by the acceptance. `token` is `undefined` when Chabi mailed
  it. It can be read as a property but is not printed: `console.log`, `JSON.stringify` and
  `{ ...sent }` leave it out, and `raw` of this answer too.
- `createInvitation` also takes `name`, `roleIds` and `expiresInSeconds` (from one hour to 30 days, 7
  days unless given). What you leave out is not sent. A role or a group with the permission
  `chabi:admin` makes the person an administrator.
- **An open invitation of the same address is replaced**, and its token stops working. So after a
  lost answer, call `createInvitation` again.
- `acceptInvitation` takes `name` and `fields` too. What is left out keeps the value in the
  invitation, and `null` clears a field.
- **The application must be one of the invitation's tenant.** One of another tenant gets
  `invalid_verification_token`, for a good token too.
- Every token that is no good answers `invalid_verification_token`, whatever is wrong with it. The other
  codes are `email_taken`, `invitation_in_progress` (try again in a minute) and, for an administrator,
  `invitation_closed` (it was accepted or revoked) and `conflict` (somebody else acted on the same
  invitation at the same time).
- **After a lost answer to `acceptInvitation` the account may exist**: try to sign in.
- An invitation that gives `chabi:admin` works only while the administrator who sent it last is one.
  One that was sent with the root key always works.
- **An invitation shows its field values when it is printed**, in `fields` and in `raw`, also those that
  only administrators see. Only the token is left out: log the ID instead.
- `createInvitation`, `listInvitations`, `getInvitation`, `resendInvitation` and `revokeInvitation` are an
  administrator's: what [Manage groups](#manage-groups) says about the first argument, IDs and pages
  holds here too. `listInvitations` also takes a `status`; an empty one means all.
- `PublicClient` has `inspectInvitation` and `acceptInvitation`, and none of the administrator's.

## Sign users in without a server

`PublicClient` is for an app that runs on the user's device. It takes no client secret, and
throws when it is given one. Register the application in Chabi as `public`, with its redirect
URI. For a web page, add the page's origin to `allowed_origins`.

```ts
import { MfaRequiredError } from "@chabi/sdk";
import { PublicClient } from "@chabi/sdk/client";

const client = new PublicClient({ baseUrl: "https://id.example.com", clientId: "app_..." });
const session = client.session({ allowedOrigins: ["https://api.example.com"] });
const redirectUri = "https://app.example.com/callback";

export async function signIn(email: string, password: string, askForCode: () => Promise<string>): Promise<void> {
  try {
    await session.adopt(await client.signInWithPkce({ email, password, redirectUri }));
  } catch (error) {
    if (!(error instanceof MfaRequiredError)) throw error;
    const { mfaToken } = error;
    await session.adopt(await client.signInWithPkce({ mfaToken, mfaCode: await askForCode(), redirectUri }));
  }
}

export async function listNotes(): Promise<unknown> {
  const response = await session.fetch("https://api.example.com/notes");
  return response.json();
}

export function signOut(): Promise<void> {
  return session.signOut();
}
```

`signInWithPkce` asks for an authorization code and exchanges it, with the S256 method of
RFC 7636. Nothing is redirected: Chabi has no pages, and your app asks for the password. It
needs a secure context, because it uses `crypto.subtle`: in a browser that is `https:` or
`localhost`. `createPkce` has the same need.

A `Session` keeps one user signed in:

- `adopt(tokens)` starts it with the tokens of a sign-in.
- `accessToken()` returns a token that is good for a while yet. It refreshes when it has to,
  and callers that come at the same time share one refresh.
- `fetch(url, init)` sends a request with the access token, only to `allowedOrigins`. Without
  that option it is Chabi's own origin; when you pass a list, it is exactly your list. After a
  `401` it refreshes and sends the request again, once. So the body must be one that can be
  sent twice, not a stream.
- `hasSession()` says whether there is a session to go on with.
- `signOut()` forgets the tokens and ends the session at Chabi. When Chabi cannot be reached it
  rejects, and the tokens are gone from the device all the same.

When the session is over, `accessToken` and `fetch` reject with `SignedOutError`: ask the user
to sign in again.

## Where the refresh token lives

**If you have a backend, keep the refresh token there.** It is worth more than an access
token, and every script on a web page can read what the page can read.

A `Session` keeps the refresh token in memory. That is the default and the only store that
comes with the SDK (`memoryStore`). The user has to sign in again after a reload or a restart.
The SDK never writes to `localStorage`, `sessionStorage`, IndexedDB, cookies or files. The
access token is never given to a store.

To keep users signed in for longer, for example with the secure storage of a phone, write a
`TokenStore`:

```ts
import type { TokenStore } from "@chabi/sdk/client";

interface SecureStorage {
  get(name: string): Promise<string | null>;
  set(name: string, value: string): Promise<void>;
  remove(name: string): Promise<void>;
}

export function secureStore(storage: SecureStorage): TokenStore {
  return {
    load: () => storage.get("chabi-refresh-token"),
    save: (refreshToken) => storage.set("chabi-refresh-token", refreshToken),
    clear: () => storage.remove("chabi-refresh-token"),
  };
}
```

Pass it as `client.session({ store })`. You then take on this:

- **Who can read it.** Whoever has the refresh token has the session.
- **`save` must really have saved** when its promise resolves. If the app stops and the store
  still has the old token, the next start uses that token a second time, and Chabi ends the
  session.
- **Failures are yours to handle.** When `save` fails, the call rejects with the store's error,
  the SDK tries to clear the store, and the session goes on from memory.

### One store, several sessions

Use one `Session` for each stored token. Two that share a store, such as two browser tabs or
two processes, would both use the same refresh token. If you need that, give all of them the
same `lock`. In a browser, the Web Locks API can be one:

```ts
const shared = client.session({ store, lock: (run) => navigator.locks.request("chabi-session", run) });
```

With a shared store you also take on this:

- **The store says who is signed in.** If another tab signs in another user, `signOut`
  signs that user out, and `accessToken` returns that user's token as soon as it has to refresh.
  A `fetch` that finds another user in the store rejects with `SignedOutError` and sends
  nothing. The next one is sent as that user.
- **A sign-out in one tab is not seen at once in the others.** They use the access token they
  have until it is about to expire or is refused.
- **A failed save can bring an earlier user back.** Say a tab signs in a new user, and the store
  can neither save the new token nor be cleared. The earlier user's token is still in it. When
  another tab refreshes with that token and saves the next one, `accessToken` and `signOut` in
  the first tab act on the *earlier* user, and later calls of `fetch` too. So when `adopt`
  rejects with an error of your store, do not go on: call `signOut` at once, and have the user
  sign in again when the store works. Where a mix-up would do harm, compare the user in the
  answers of your API.

## Errors

Every failure to do with Chabi, a token or a session is a `ChabiError` with a `code`. **Branch
on `code`**, not on the message. A wrong argument is a `TypeError`, and an error of your own
store or lock reaches you as it is.

| Class | When | `code` | Also has |
|---|---|---|---|
| `ChabiError` | The base class | | `toJSON()` |
| `ChabiApiError` | Chabi answered with an error | Chabi's code, or `unexpected` ([when](#what-an-error-hides)) | `status`, `details`, `requestId`, `retryAfter` (seconds) |
| `MfaRequiredError` | The password was right and a second step is needed. A `ChabiApiError` | `mfa_required` | `mfaToken`, `expiresIn` |
| `MfaEnrollmentRequiredError` | The password was right and the user has to set up MFA. A `ChabiApiError` | `mfa_enrollment_required` | `enrollmentToken`, `expiresIn` |
| `ChabiUnavailableError` | No usable answer | `unavailable` (network, time limit, redirect) or `invalid_response` | |
| `SignedOutError` | The session is over | `signed_out` | `cause`, when an answer ended it: Chabi's error, or `invalid_response` for a refresh answer without usable tokens |
| `TokenError` | A verifier refused a token | `missing_token`, `invalid_token`, `token_expired` | `status` 401, `reason` |
| `ForbiddenError` | A permission or a role is missing | `forbidden` | `status` 403 |
| `KeysUnavailableError` | A verifier does not have the token's key and could not fetch the keys | `identity_unavailable` | `status` 503 |

`Codes` has names for the codes, and [the API documentation](../../../docs/api.md#error-codes)
explains Chabi's. Chabi may add codes, so have a default case. An error answer without a code,
from a proxy for example, has the code `unexpected`.

```ts
import { ChabiApiError, Codes } from "@chabi/sdk";

export function explain(error: unknown): string {
  if (!(error instanceof ChabiApiError)) return "Sign-in does not work right now.";
  switch (error.code) {
    case Codes.invalidCredentials:
      return "Wrong email or password.";
    case Codes.accountLocked:
    case Codes.rateLimited:
      return `Try again in ${error.retryAfter ?? 60} seconds.`;
    default:
      return "Sign-in failed.";
  }
}
```

**Four codes end a session when they answer a refresh**: `invalid_refresh_token`,
`refresh_token_reused`, `invalid_grant` and `account_disabled`. `Session` then rejects with
`SignedOutError`, and `RefreshGate` returns `null`. Any other failure leaves the session as it
was.

**So does an answer of Chabi without usable tokens.** A `200` with data in Chabi's envelope says
that the refresh token is used up, also when the access token or the refresh token is missing or
a member cannot be read. `Session` and `RefreshGate` end the session then. `Session` says why in
the `cause` of its `SignedOutError`; the gate returns `null` and gives no reason. If you call `refresh`
yourself, it rejects with `invalid_response` or resolves without a `refreshToken`: do not send
the old token again. An answer that is not Chabi's, such as a proxy's page or JSON without a
`data` object, keeps the session.

`details`, `mfaToken`, `enrollmentToken` and `reason` can be read as properties but are not printed with
the error.

### What an error hides

**An error hides what it would repeat of your request.** An answer can come from a proxy or a debugging
server that repeats the request. When its message or its request ID has one of the values below in it,
the message is replaced by one that says so, and `requestId` is left out (a value of the body under 16 bytes, but for a client secret, hides
the ID only when it is all of it). The path of the call is left out of
an error when it has a value of 16 bytes or more in it, or a shorter one as a whole segment.

- **Which values count:** the credentials in `Authorization` (the token, or the application's
  credentials and the client secret alone), and **every text and number in the body and the query**, whatever it
  is for, except those of `client_id`, `email`, `name`, `description`, `redirect_uri`, `scope`,
  `grant_type`, `response_type`, `code_challenge`, `code_challenge_method`, `limit`, `offset`,
  `expires_in_seconds` and `status`.
- **So a harmless message can be hidden too, and a short value hides many.** After `request` with the
  body `{"state":"active"}` each message with "active" in it is hidden, and after `{"days":3}` each
  with a "3". In `fields` every value counts, `true` and `false` too, whatever the name of the field: after
  a registration with a field that is `true`, each message with "true" in it is hidden.
- **The code can change.** `code` is Chabi's own unless it equals one of these values, contains one of
  16 bytes or more, or cannot be a code (letters, digits, `_`, `.` and `-`, at most 64). An error answer
  then has the code `unexpected`, as one without a code has, and an answer with a 2xx status is read
  as if it had no error: mostly that is `invalid_response`.
- **What is found:** a whole value, in any letter case, as it is, percent-encoded, or with the usual escapes
  of JSON.
  A part of one is not noticed: a proxy that cuts a token short still shows that part.
  `details` are not checked.

## Things to know

- **A refresh is never tried again by the SDK.** When the answer to a refresh is lost, nobody
  knows whether Chabi has used the token up. The session is kept, and your next call sends the
  same token again. If Chabi had used it, that call ends the session and the user signs in again.
- **The ID token is not checked.** `tokens.idToken` is what Chabi sent, and a verifier refuses
  ID tokens. `signInWithPkce` takes no `nonce`; `authorize` does. If you rely on an ID token,
  check it yourself, the `nonce` included.
- **Plain HTTP is refused**, except for this machine (`localhost`, `127.0.0.1`, `[::1]` and
  names that end in `.localhost`). `allowInsecureHttp: true` turns that off, and passwords and
  tokens can then be read on their way.
- **Redirects are not followed.** If you pass your own `fetch`, it must honour
  `redirect: "manual"`. One that follows redirects can send a password or a secret to another
  host before the SDK can refuse the answer.
- **Time limits.** A call to Chabi has 10 seconds (`timeoutMs`), and a fetch of the keys 5. Both
  hold for your own `fetch` too: one that ignores its `signal` is no longer waited for.
  `session.fetch` has no limit but the `signal` you pass. An abort rejects with the reason of
  that signal.
- **`session.fetch` sends the URL's `Host`.** A `Host` header that says otherwise is refused.
- **Most other routes of Chabi** go through `request`, with the same errors:

  ```ts
  const sessions = await client.request("GET", "/api/v1/users/me/sessions?limit=50&offset=0", { bearer: await session.accessToken() });
  ```

  Without `bearer` the call carries your application's identification. Pass `identify: false`
  for a route that takes none. A body with a client secret in it is refused. The path is
  checked before anything is sent: it starts with one `/`, is ASCII without white space, `\` or `#`,
  has no `%` that starts no escape, and before the query no `.` or `..` as a segment, also
  percent-encoded up to four times (`..%2F`, `%252e%252e`). Percent-encode an ID that you put into it. Two limits:
  - **It returns `data` only.** The paging facts in `meta` (`total`, `next_cursor`) are lost, so
    a list that is longer than its page is cut without a sign. A page has 20 entries unless you
    say otherwise. Pass `limit` (at most 100) and `offset`, and go on until a page has fewer
    entries than its limit.
  - **It reads Chabi's envelope only.** A route that answers in another form fails with
    `invalid_response`: `/api/v1/oauth/userinfo`, `/readyz` and the metadata documents, for
    example. Call those with `fetch`.
- **Results** are camelCase, and `raw` holds Chabi's answer as it was received.
- **Dependencies.** `@chabi/sdk/verify` uses [`jose`](https://github.com/panva/jose). The other
  imports use no package. `@chabi/sdk/server` uses `node:crypto`.
- **Where it was tested.** The tests run on Node.js 22, and the package asks for 20.9 or newer.
  `@chabi/sdk/client` is written for browsers too, but no test runs in one yet. It has been
  tested nowhere else, and has not been run in React Native.
- **Versions.** A release of Chabi gives the SDK the same version, so SDK `X.Y` is for Chabi
  `X.Y`. A checkout has the version of the last release. CI tests the SDK against a Chabi built from the same commit, and against no other
  version. Chabi's changes within `/api/v1` are meant to be additive, and the SDK ignores
  members of an answer that it does not know (they are in `raw`), so an older SDK should go on
  working with a newer Chabi. Before 1.0 a minor version of either may break something: read the
  [changelog](../../../CHANGELOG.md).
- The SDK does not log.

## Tests

From the root of the repository, with Node.js 22 and npm:

```sh
make -C src test-sdk-typescript
```

It runs the unit tests against a fake Chabi, the type checks, and a check of the packed files.
CI also runs the built package against a real Chabi, in two ways:

- `CHABI_SDK_LIVE=1 npm run test:live`, after `examples/setup.sh`. A skipped test is a failure.
  Chabi needs `CHABI_MFA_KEY`, `CHABI_ID_TOKEN_ALG=RS512` and raised rate limits; the
  `sdk-typescript` job in `.github/workflows/ci.yml` has the exact settings.
- `examples/verify.py` against [`contract/server.mjs`](contract/server.mjs), a small notes API
  that uses only this SDK and Node.js. It is an example of the
  [contract of the examples](../../../examples/README.md#the-contract-every-server-example-implements)
  and not a complete sign-in: for a user with MFA its `/login` answers `mfa_required` without the
  token that the second step needs.

The tests against a real Chabi do not show everything. For example, `deviceToken`,
`rememberDevice` and the rule that `account_disabled` ends a session are tested with the fake
only, and the live tests show that Chabi accepts `forwarded`, not that it uses the address.
