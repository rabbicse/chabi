# @chabi/opaque

A browser and Node client for Chabi's OPAQUE sign-in: the password is turned into a
record and a proof on the user's device, and the password itself never reaches the
server. OPAQUE in Chabi is **experimental, off by default, not independently
reviewed**; the server serves these routes only when `CHABI_OPAQUE_KEY` is set.

The package uses `@serenity-kit/opaque` (opaque-ke 4.0, an implementation of RFC 9807).
Chabi's interop tests show it works with Chabi's Go server.

It is not published. Install it from a checkout as a `file:` dependency:

```json
{ "dependencies": { "@chabi/opaque": "file:../chabi/sdk/typescript/opaque" } }
```

Build it first with `npm ci && npm run build` in this directory.

## Use

```ts
import { fetchTransport, signUp, acceptInvitation, signIn, resetPassword, changePassword, proveLogin } from "@chabi/opaque";

const t = fetchTransport({ baseUrl: "https://id.example.com", clientId: "app_..." });

await signUp(t, { email, password, name });         // register/start + register/finish
await acceptInvitation(t, { token, password, name });  // invitation/start + invitation/finish
const session = await signIn(t, { email, password, deviceToken }); // login/start + login/finish
await resetPassword(t, { token, password });        // token from the reset email
await changePassword(t, { accessToken, password }); // signed in within the last 5 minutes
const proof = await proveLogin(t, { email, password }); // { loginId, ke3, expiresIn }, no login/finish
```

`signIn` resolves with the `login/finish` answer as the transport returns it. If the
account needs a second factor, it rejects with `ChabiOpaqueError` (`code`
`mfa_required`, `details.mfa_token`). A wrong password, and an email Chabi does not
know, both reject with `401 invalid_credentials` after `login/start` only, without
a finish request. A malformed answer from the server rejects with `502 invalid_response`.

## User fields

`signUp` takes `fields`, the values of the tenant's user fields (new in Chabi, not
independently reviewed), and sends them with `register/start`:

```ts
await signUp(t, { email, password, name, fields: { team: "Research", badge: 1204 } });
```

- Values are strings, whole numbers and booleans. A number that JSON does not carry exactly
  (outside `Number.isSafeInteger`, `NaN`, `Infinity`), a list or an object is refused with
  `invalid_input` before a request, by the name of the field and without its value. Every
  other rule is the server's: `validation_failed`, with `fields.<name>` in `details`.
- `GET /api/v1/auth/sign-up-fields` says which fields there are and which are required.
  `signUpFields` of [`@chabi/sdk`](../sdk/README.md#user-fields) calls it.
- **Unlike the password, the values reach the server as they are.**
- `fetchTransport` shows no value in an error: when the message of an answer repeats one, it
  is replaced, and a code that does becomes `unexpected`. A short value, such as `true`, can
  hide a harmless message too.
- A transport of your own gets `fields` as an object among the strings of the body, and has to
  send it as JSON.

## Invitations

`acceptInvitation` makes the account of an invitation (new in Chabi, not independently reviewed),
also while the tenant has closed sign-up. It does not sign the user in.

- **The token is a secret**: whoever has it can create the account. It goes in the body of both
  requests. A page that gets it from a link should load nothing from others and take it out of the
  address bar.
- `name` and `fields` are optional. What is left out keeps the value in the invitation, and `null`
  clears a field. `fields` follows the rules above.
- `fetchTransport` shows the token in no error, as it does with the values of fields.
- The application must be one of the invitation's tenant: one of another tenant gets
  `invalid_verification_token`, for a good token too. After a lost answer the account may exist: try to
  sign in.
- A transport of your own gets the operations `invitation/start` and `invitation/finish`. Both take
  the application's credentials.
- To show whom an invitation is for, call `inspectInvitation` of
  [`@chabi/sdk`](../sdk/README.md#invite-people).

## Fixed configuration

The suite is fixed: ristretto255, SHA-512, 3DH, no identities, Argon2id (t=3,
m=65536 KiB, p=4, 16 zero bytes of salt, 64 bytes of output), record suite `1`. It is
exported as `KEY_STRETCHING` and passed on every call. **Changing any of it locks
every user out**, because their records no longer open.

Passwords are normalized to Unicode NFC before use, so composed and decomposed accents
open the same record. An empty password is refused.

## Transports

- **Public apps** (browser, mobile web) use `fetchTransport` with their `client_id`, and
  register their origin in `allowed_origins`. `fetchTransport` refuses a client secret.
- **Confidential apps** write a transport that talks to their own server, which adds
  the secret and forwards to Chabi. Never embed confidential client credentials in
  frontend code.

A transport is a function `(op, body, accessToken?) => Promise<Record<string, unknown>>`
that returns the `data` of Chabi's answer and throws `ChabiOpaqueError` on an error.
`details` of that error can be read as a property and are not printed with it.

## Things to know

- **Password rules are yours.** Chabi never sees the password, so it cannot check it.
  The app must refuse weak and breached passwords before `signUp`, `acceptInvitation`, `resetPassword` and
  `changePassword`, for example with a k-anonymity range query that sends only a
  5-character SHA-1 prefix. The SDK does not do this.
- **CSP:** the WebAssembly needs `'wasm-unsafe-eval'` in `script-src`.
- **Size:** about 430 KB of JavaScript with the WebAssembly inside. Load it with a
  dynamic `import()` on the pages that need it.
- **Runtime:** Node 20.9 or newer, or a browser with WebAssembly. Each Argon2id run
  takes about a second.
- The SDK never logs, and never returns or sends the export key, the session key, the
  password or the client state.

## Tests

`npm ci && npm run build && npm test` runs the unit and flow tests against an in-memory
fake server. The interop tests, which run this client against Chabi's Go server, are run
with `make -C src test-interop`.
