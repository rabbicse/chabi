# Single sign-on: threat model

**Single sign-on is not ready to use and has not been independently reviewed.** Chabi's
authors wrote this document for the reviewer. It describes what the code does and what its
tests check. It is not a review.

Use it with the [review checklist](sso-review-checklist.md), which lists each rule with its
code, its test and the change that breaks it. The rules and the API are described in the
[low-level design](lld.md#7-data-design).

**In short:** a user signs in once at the tenant's **sign-in app**. That app's server keeps
an `sso_token`, which names a **shared sign-in** in Chabi. With the token and its own client
secret, the sign-in app can get an authorization code for another application of the same
tenant, without a password. A **shared logout** ends the shared sign-in and every session
opened from it.

## 1. Scope

**In scope:** Chabi's part of single sign-on, on every database and on REST, GraphQL and
gRPC: the two sign-in calls, the three settings calls, and every check of a session that was
opened from a shared sign-in.

**Out of scope:**

- **The sign-in app's own pages.** Chabi cannot check them. [Part 8](#8-what-the-sign-in-app-must-do)
  lists what they must do. `examples/sso` is one example of it.
- **The code of the applications,** such as how they check `state` or store their tokens.
- **Mobile applications.** There is no mobile example, and nothing was tried on a phone.
- **Services that check access tokens offline.** They do not ask Chabi, so they do not see
  a logout.
- **Logout started by an application, and telling applications about a logout.** Neither
  exists. So there are no logout hints that someone could forge or replay.
- **Threats that single sign-on does not change,** such as a stolen signing key or a stolen
  database. See the [security model](../security.md).

## 2. What must be protected

| Asset | Where it is | What it gives |
|---|---|---|
| `sso_token` | In clear on the sign-in app's server only. Chabi stores its SHA-256 hash | Together with the client secret: a session in every application that may use single sign-on |
| The sign-in app's client secret | The sign-in app's server. Chabi stores its hash | The right to make the two sign-in calls. By itself it opens nothing |
| Authorization codes | In the browser's address for a moment. Chabi stores the hash | Tokens of one application, once, within 60 seconds, with the PKCE verifier |
| Each application's tokens | That application | That application's session. Nothing in another application |
| An `enrollment_token` | With the sign-in app for up to 10 minutes. Chabi does not store it | Together with the client secret: the right to set up the authenticator app of a user who has none, and to sign in as that user |
| The shared sign-in record | Table or collection `sso_sessions`. Never cached | Whether the shared sign-in still works, until when, and whether a second factor was checked when it was opened |
| The tenant's settings | `sso_application_id` and the policy (`mfa_required`) on the tenant, `sso_enabled` on each application. A copy can be in Redis | Which application is the sign-in app, which ones it can open, and who must use a second factor |

## 3. Who takes part, and what each one holds

| Actor | Holds | Trusted to |
|---|---|---|
| The user's browser | A random session ID for each site. It passes codes on. It never gets the `sso_token` | Nothing |
| The sign-in app's server | Its client secret and every browser's `sso_token` | Keep both secret, and follow part 8. It sees passwords and MFA codes. When a user sets up MFA at sign-in, it also sees the authenticator's secret and the recovery codes |
| An application (web, single-page or mobile) | Its own tokens and PKCE verifiers | Protect its own session. It gets no other application's session |
| A tenant administrator | An access token with administrator rights in one tenant | Choose which applications may use single sign-on, end a user's shared sign-ins, change the tenant's [policy](../authentication.md#tenant-policy) (also turn the MFA rule off), and manage every application of the tenant, **the sign-in app included**: change its client secret and see the new one, disable it or delete it. Only choosing the sign-in app needs the root key |
| The holder of the root key | The root admin key | Everything, including the choice of the sign-in app |
| Another tenant | Its own applications and administrators | Nothing in this tenant |
| An attacker on the network | What is sent without TLS | Nothing. Chabi expects TLS in front of it |
| An attacker with one stolen secret | One of: `sso_token`, client secret, code, application token | Nothing. Part 6 takes each one in turn |
| A second Chabi server | The same database, keys and settings | Apply the same rules. Requests can go to either server |
| An older Chabi server | The same database, without the rules of single sign-on | It must not run while a sign-in app is set (T15) |
| The database | Hashes, settings, sessions and audit events | Answer correctly. It is the source of truth |
| Redis (optional) | Encrypted copies of applications and tenants, and rate limits | Not needed for any single sign-on rule. Without it, each server counts the address limit alone (T7) |

A tenant administrator can add an application and allow it to use single sign-on. There is no
consent page, so that application then gets a session for each signed-in user who opens it.
**Every application of a tenant must belong to the same owner.**

## 4. Trust boundaries

[![Six trust boundaries. The user's browser sends forms to the sign-in app and codes to App A and App B. The sign-in app sends its client secret and the sso_token to Chabi. App A and App B send codes and their own tokens to Chabi. Administrators send settings. Chabi asks the database at every check and uses Redis for cached copies and rate limits.](diagrams/sso-trust-boundaries.drawio.svg)](diagrams/sso-trust-boundaries.drawio.svg)

What crosses each boundary:

1. **The user's device to the sign-in app.** The password, the MFA code and a cookie with a
   random ID. An application's authorization request arrives here too, and anyone can make
   the browser send one.
2. **The user's device to an application.** The code, `state` and `iss` come back through the
   browser. In a single-page or mobile application, the application is on the user's device,
   and so are its tokens.
3. **The sign-in app to Chabi.** The client secret, with the `sso_token` or a password. This
   is the most sensitive line in the picture.
4. **An application to Chabi.** A code with its PKCE verifier, a refresh token or an access
   token.
5. **An administrator to Chabi.** The root key or an administrator's access token.
6. **Chabi to its data stores.** The database decides. Redis can hold an old copy, so the two
   sign-in calls never read settings from it.

Chabi serves no page, sets no cookie and redirects nobody. `redirect_to` is text in an
answer. The sign-in app decides whether to send the browser there.

## 5. Entry points

**Sign-in calls.** Only for the tenant's sign-in app, with its client secret.

| REST | GraphQL | gRPC (`SSOService`) |
|---|---|---|
| `POST /api/v1/sso/authorize` | `ssoAuthorize` | `Authorize` |
| `POST /api/v1/sso/logout` | `ssoLogout` | `Logout` |

**Settings calls.** The first needs the root key. The others need an administrator of the
tenant.

| REST | GraphQL | gRPC |
|---|---|---|
| `PUT /api/v1/tenants/{tenant_id}/sso-application` | `setTenantSSOApplication` | `SetTenantSSOApplication` |
| `PUT /api/v1/tenants/{tenant_id}/applications/{id}/sso` | `setApplicationSSO` | `SetApplicationSSO` |
| `DELETE /api/v1/tenants/{tenant_id}/users/{id}/sso-sessions` | `endUserSSO` | `EndUserSSO` |

**Calls that check a session.** If the session came from a shared sign-in, each one also
checks that the shared sign-in has not ended (`checkSSOLink`). For every session, each one also
checks the tenant's MFA rule (`checkSessionPolicy`):

- exchanging a code for tokens
- refreshing tokens
- using an access token on Chabi's own API
- introspection, over both REST routes and their GraphQL and gRPC form.

**Token revocation** (`POST /api/v1/oauth/revoke`, `revokeToken`, `Revoke`) needs no such check,
because it only ends a session. As with the application's own sign-out, only that session ends: the
shared sign-in and the sessions of other applications go on.

**Other changes that end shared sign-ins:** a password change or reset, MFA turned on (also by
setting it up at sign-in) or off, a disabled user, a sign-in app that is disabled or deleted, and
a suspended tenant. **Turning on the tenant's MFA rule ends none.** The rule is checked at every
use instead (T13).

**The first step of setting up MFA** (`POST /api/v1/auth/login/mfa/enroll`, `beginMfaEnrollment`,
`BeginMFAEnrollment`) is a call of the normal sign-in, with the sign-in app's credentials. The
code of the new authenticator then goes to `/sso/authorize`.

## 6. Threats

Each row names tests that fail if the rule is broken. Paths are below `src/`, unless they
start with `examples/`. **"Suite"** means a group of `internal/service/ssotest`, which runs on
every database under the runner names listed in the
[checklist](sso-review-checklist.md#the-suite-that-runs-on-every-database). Some
of these tests were seen to fail with the rule removed, and some were not. The checklist says
which.

On 2026-12-28, at commit `26d06f8`, the authors ran the two-server single sign-on tests on
PostgreSQL, MySQL and MongoDB, with Redis. They passed, and nothing was skipped. **The subtest
`SSORedisOutage` has never been seen to fail,** so do not count it as proof yet.

### From the approved design

| # | What the attacker does | The rule that stops it | Test | What remains |
|---|---|---|---|---|
| T1 | Steals an application's access or refresh token, and tries to open another application with it | `/sso/*` accepts only an `sso_token`, and only from the sign-in app with its secret | `TestSSOAppCredentialsOpenNothing` (`internal/service`); `TestSSOJourneys`, step 7 (`tests/e2e`) | The token still works for its own application |
| T2 | Steals an `sso_token` | It is useless without the sign-in app's client secret, which is checked against the database on every call | `TestSSOOnlyTheCurrentSignInApp` (`internal/service`); `TestSSOAuthorizeNeedsSignInAppCredentials` (`internal/httpapi`, `transport/graphql`, `transport/grpc`) | Someone with both can open every allowed application until the shared sign-in ends or expires. A tenant administrator can get a new client secret (T8). Expiry does not close sessions that are already open (part 7) |
| T3 | Steals a code on its way through the browser | It needs the PKCE verifier, works once, lasts 60 seconds and belongs to one application. Using it twice ends its session | `TestPKCEVerifierIsEnforced`, `TestAuthorizationCodeIsSingleUseAndShortLived`, `TestAuthorizationCodeIsBoundToItsClient` (`internal/httpapi`); `TestSSOCodeNeedsItsVerifier` and `TestWhatEndsASharedSignIn`, case "code used twice" (`internal/service`); `TestSSOJourneys`, step 7 (`tests/e2e`) | The application's device may be compromised, and the verifier with it. The three `httpapi` tests use codes from the normal sign-in. For a code from single sign-on, a wrong or missing verifier and using a code twice are tested in `internal/service`, on the memory store and not through the APIs. Both kinds use the same function (`exchangeCode`) |
| T4 | Installs a fake mobile app that claims the real app's address, and gets a code silently | Every redirect address of the application must be `https`. This is checked when single sign-on is turned on, when addresses change, and at each sign-in | `TestSetApplicationSSO`, `TestSSOApplicationKeepsHTTPSRedirects`, `TestSSOChecksTheRequestFirst` (`internal/service`) | Chabi cannot see whether an `https` address is a verified app link. A compromised domain is not covered. Not tried on a real device |
| T5 | Makes a user continue in the attacker's account | The application checks `state`. The sign-in app protects its forms and changes its browser session at every sign-in | `TestCallbackRefusesUnknownState`, `TestCallbackRefusesOtherBrowsersState` (`examples/sso/webapp`); `TestCSRFRequired`, `TestLoginSendsOldTokenAndRotatesSession` (`examples/sso/signin`) | These rules are in the apps, not in Chabi. Either app may be built incorrectly |
| T6 | Puts the sign-in app in a frame on another site, or forges a request to it | The sign-in app refuses to be framed, and its forms need a CSRF token | `TestSecureHeaders` (`examples/sso/internal/web`); `TestCSRFRequired` (`examples/sso/signin`) | Another site can still start a silent sign-in, so an application must refuse a callback it did not ask for |
| T7 | Guesses passwords through the sign-in app | The same password check, account lock and per-address limit as the normal sign-in | `TestSSOThrottled` (`internal/httpapi`), `TestSSOThrottledGraphQL` (`transport/graphql`), `TestSSOThrottledGRPC` (`transport/grpc`); `TestBruteForceLockout` (`internal/service`) | The lock is tested on the normal sign-in only. Single sign-on calls the same function (`verifyCredentials`). All users share the sign-in app's address limit (T19). **Several servers share one limit only through Redis.** Without Redis, or while it is stopped, each server counts alone, so N servers allow about N times the attempts (part 7) |
| T8 | Gets the sign-in app's client secret | It opens nothing without a user's `sso_token` or password | `TestSSOTokenRefusals` and `TestSSOPromptAndMaxAge` (no token: `login_required`) (`internal/service`) | The attacker can try passwords from another address. Change the secret **and** set the sign-in app again. Changing only the secret ends no shared sign-in. A tenant administrator can change the secret and see the new one, so they have what this row describes |

### Added in the last stage

| # | What the attacker does, or what goes wrong | The rule that stops it | Test | What remains |
|---|---|---|---|---|
| T9 | A sign-out misses a session that is being opened at the same moment | Logout first marks the shared sign-in as ended, then revokes its sessions. A sign-in first saves its session, then checks the shared sign-in again. Every later check of the session does so too | Suite `LogoutDuringUse`, `LogoutDuringRenewal`, `LogoutDuringExchange`, `LogoutAgainstManyUses`; `TestMongoSSOLogoutHoldsAcrossAStepDown` (`store/mongodb`) | A code can be created and then refused ([part 7](#7-what-is-accepted-and-why)) |
| T10 | A sign-in replaces the `sso_token`, then fails. Nobody has the new token, so nobody can sign out | If a step fails after the token was created or replaced, the shared sign-in ends with its sessions. An unknown result of the replacement counts as a failure. This work goes on if the caller has gone | `TestSSOUndeliveredTokenEndsTheSharedSignIn`, `TestSSOUndoOutlivesTheRequest` (`internal/service`); Suite `UndeliveredToken` | A crash, a lost answer, a server stop or a failed end can still leave one behind (part 7) |
| T11 | Uses a setting that was just turned off, from an old copy in Redis | The two sign-in calls read the sign-in app, its secret, the tenant, the target application and the user from the database | `TestSSONeverUsesTheLookup`, `TestAuthenticateSSOClientIgnoresCache` (`internal/service`); `TestRedisWithEachDatabase/<db>/<mode>/SSOIgnoresAnOldCopy` (`tests/e2e`) | The end-to-end test covers an old copy of the **tenant**. An old copy of an **application** has no end-to-end test, only the service tests |
| T12 | Uses the new `redirect_to` in an error to send a user to another site | Chabi adds `redirect_to` only to the three `prompt` errors, and only after it accepted the application and its redirect address. It holds the error code, `state` and `iss`, never a secret | `TestSSONoErrorRedirectBeforeTheRedirectIsAccepted`, `TestSSOPromptErrorsCarryARedirect` (`internal/service`); `TestErrorRedirectOnlyToChabisAnswer` (`examples/sso/signin`) | The address was accepted when the request began. If it is removed while the request runs, the answer can still name it (part 7) |
| T13 | Uses a shared sign-in without a second factor after the tenant's rule (`mfa_required`) began to cover the user, or opens one while the rule is being turned on | A use checks the rule against the database, and answers `login_required` with `redirect_to`, also for `prompt=none`. Nothing is opened, and nothing ends. The rule is checked again when a code is exchanged, at each refresh, on Chabi's own API and at introspection. A new sign-in that began before the change is refused, and its shared sign-in ends. The sign-in that follows asks for the second step, or for setting up MFA, which ends the old shared sign-in and starts a new one | `TestTenantMFARuleRefusesSharedSignInWithoutIt`, `TestSSOPromptNoneUnderTheMFARule`, `TestMFARuleTurnedOnDuringSSO`, `TestSSOEnrollmentReplacesTheSharedSignIn`, `TestSSORefusesNonPasswordEnrollment` (`internal/service`); Suite `MFARule` | A use, or a sign-in with an old `sso_token`, that runs while the rule is turned on can still return a code, which cannot be exchanged. The first set-up trusts the password alone. A tenant administrator can turn the rule off, and shared sign-ins without a second factor then work again. All three are in [part 7](#the-tenants-mfa-rule) |
| T14 | An older database is restored, and shared sign-ins that had ended work again | **No rule in the code.** Chabi cannot see that a database is old. The security stamp does not help, because the old password hash comes back too | None | The old settings come back too: a sign-in app that was changed, cleared, disabled or deleted since the backup, a sign-in app secret that was replaced, single sign-on that was turned off for an application, and a tenant's policy: an `mfa_required` turned on since the backup is off again. An operator must put all of this right before users come back. See [below](#after-restoring-a-database) |
| T15 | An older Chabi server, which does not check the shared sign-in, answers a request | Logout also revokes each session, and an older server checks that. The security stamp catches a password or MFA change made by an older server | For the revoked sessions: `TestWhatEndsASharedSignIn`, case "shared logout". For the stamp: `TestSSOTokenRefusals`, case "password changed elsewhere", and `TestSSOSecurityStamp` (all `internal/service`) | Until every session is revoked, an older server still accepts it. No test runs a real older server. Update **every** server before choosing a sign-in app, and before going back, clear every sign-in app and then check that the sessions opened through single sign-on have ended |
| T16 | Someone treats the refusal of `Origin` as proof that the caller is a server | A request with an `Origin` header is refused before any credential is checked. **It catches mistakes in browser code, and proves nothing.** Any program can leave the header out. The client secret is the proof | `TestSSORefusesBrowsers`, `TestAuthenticateSSOClientRefusesOrigin` (`internal/service`); `TestSSOOriginRefusedREST` (`internal/httpapi`), `TestSSOOriginRefusedGraphQL` (`transport/graphql`), `TestSSOOriginRefusedGRPC` (`transport/grpc`) | A sign-in app that puts its secret in browser code has given it away |
| T17 | Keeps using a shared sign-in after the user changed the password or MFA | These changes end the user's shared sign-ins. A security stamp also stops them at the next use, even if ending them failed | `TestWhatEndsASharedSignIn`, `TestSSOSecurityStamp`, `TestSecurityChangeReportsAFailedEnd`, `TestMFAChangeWithAFailedEnd` (`internal/service`); Suite `SecurityChangeDuringUse` | If ending them failed **when MFA was turned off**, the sessions already opened from them stay open, because the stamp does not stop sessions. After the other changes, they are revoked all the same. The error is logged and audited, and returned, **except when MFA is turned on: then the user sees success** (part 7) |
| T18 | Another tenant tries to use or change this tenant's single sign-on | Another tenant's application answers like an unknown one. An administrator cannot change another tenant | `TestSSOChecksTheRequestFirst` (`internal/service`); conformance subtest `SSOSessions`, "other tenant's hash", on every database (`internal/store/storetest`), for an `sso_token` of another tenant; `TestSSOCrossTenantREST` (`internal/httpapi`), `TestSSOCrossTenantGraphQL` (`transport/graphql`), `TestSSOCrossTenantGRPC` (`transport/grpc`) | Nothing known |
| T19 | Uses up the rate limit of the sign-in app's server, so that other users cannot sign in or out | None in Chabi. All calls of one sign-in app come from one address and share one limit | None | In the example, any visitor can do it with `prompt=none`, without an account (part 7) |

### After restoring a database

The [deployment guide](../deployment.md#backup-and-restore) has the steps: start Chabi where users
cannot reach it. Check the policy of **every** tenant, also of those without a sign-in app, and set it
again where it is old. Then set or clear the sign-in app of every tenant that has one. Both go through
all pages of the tenant list. Setting or clearing the sign-in app ends all shared sign-ins of the tenant
and revokes the sessions opened from them, even if the same application is set again. A disabled or
deleted sign-in app cannot be set again; an empty value always can.

Settings come back with the old database: the choice of the sign-in app, a replaced secret, single
sign-on that was turned off, and the tenant's policy. If `mfa_required` was turned on after the backup, it
is off again, so a password alone starts a shared sign-in, and shared sign-ins without a second factor work
again. **The choice of the sign-in app is the easiest to miss:** an operator who sets the application
that the old database names brings back a sign-in app that was replaced or cleared, perhaps because it was
not safe. No test covers this procedure as a whole.

## 7. What is accepted, and why

These are known. The reviewer decides whether they are acceptable.

### Known from the design

- **A code can be created and then refused.** The check of the shared sign-in runs after the
  session is saved and before the code is stored. If a shared logout runs between the two, the
  call still returns a code. The logout has already revoked the session, so the code cannot be
  exchanged. The suite shows this on every database. *Reason:* closing the window would need a
  transaction, and sign-ins do not use one on MongoDB.
- **An unrelated change can refuse a sign-in.** "A new shared sign-in also needs the tenant's
  `updated_at` to be unchanged since the sign-in read it; any other change to the tenant at that
  moment refuses that sign-in too (`login_required`). `updated_at` is stored to the millisecond,
  so a change within the same millisecond as the tenant's previous one is not seen."
  *Reason:* without this check, setting the same sign-in app again could miss a shared sign-in
  that is just starting. A refusal is the safe side.
- **An administrator's call can miss a sign-in that is under way.** "A password sign-in through
  the sign-in app whose password check finished before an administrator's `EndUserSSO` can still
  start a new shared sign-in after it: the call ends what exists, and changes nothing that
  sign-in relies on." *Reason:* the call is not a ban. Disabling the user is.

The quoted sentences are from the [low-level design](lld.md#7-data-design), "Known limits".
Two more limits there are choices, not risks: device tokens are ignored, and only a password,
with an authenticator or recovery code if one is needed, can start a shared sign-in.

### The tenant's MFA rule

The [low-level design](lld.md#tenant-policy) describes the rule for all of Chabi. For single
sign-on, this is accepted:

- **A code can be created and then refused.** A use checks the rule once, before it opens the
  session. If the rule is turned on after that, the call still returns a code. The exchange checks
  the rule again and refuses it (`invalid_grant`). The same happens to a sign-in with an old
  `sso_token` that passed its password check before the change: the answer has a code that gives no
  tokens, and a new `sso_token` that opens nothing but still ends the shared sign-in. If the rule
  is turned on while the exchange itself runs, the application gets tokens, and Chabi refuses them
  at their next check. *Reason:* the last check decides, and nobody holds a session that works.
- **The refusal does not end the shared sign-in.** It stays until it expires or something else ends
  it, and works again if the rule is turned off or no longer covers the user. *Reason:* a rule that
  is turned on by mistake can be undone. A shared logout with its token still works.
- **The first set-up is trust on first use.** Whoever knows the password of a covered user without
  MFA can set up their own authenticator through the sign-in app, as in the normal sign-in. The
  user gets an email.
- **Recovery codes can be lost.** If a sign-in that sets up MFA fails after the code was accepted,
  MFA is on, the new shared sign-in ends (T10), and nobody has seen the recovery codes. The user
  signs in with the next code of the authenticator and can then replace them. *Reason:* the codes
  are shown only once, in the answer that failed.
- **An old shared sign-in can stay behind when MFA is set up at sign-in.** If the database fails both to end
  the user's old shared sign-ins and to revoke their sessions, the sign-in still succeeds, the sign-in app
  keeps only the new token, and the old sessions, refused while the rule covers the user, work again if it
  is turned off or no longer covers them, until an administrator ends them (`EndUserSSO`).
- **Any change of the policy refuses a sign-in that is starting a shared sign-in at that moment**
  (`login_required`), also a change that has nothing to do with MFA. See "An unrelated change can
  refuse a sign-in" above. A tenant administrator can cause it, and not only the holder of the
  root key.
- **With `mfa_required=admins`,** a user counts as an administrator by the roles at the moment of
  each check, those of their groups included. A shared sign-in without a second factor is refused
  while its user is one, and works again if they stop being one.

### A new token that is lost

If a sign-in replaces the token and the sign-in app never gets the new one, the old token no
longer works. A logout with the old token answers as usual and ends nothing. The shared sign-in
itself then only expires (after 1 hour without use by default). **But sessions that were already
opened from it keep working,** and each refresh extends them, until the password or MFA
changes or an administrator ends them (`EndUserSSO`). Rule T10 ends the shared sign-in when
Chabi sees the failure. These cases are left:

- **Chabi stops or crashes** between replacing the token and ending the shared sign-in.
- **The answer is lost** on its way from Chabi to the sign-in app, or the sign-in app loses it.
  Chabi has no way to know.
- **The end itself fails.** The caller gets the error, the log has both errors, and the audit
  event `sso.ended` has `incomplete=true`.
- **A server is stopped during a database problem.** The default shutdown timeout is 20 seconds,
  which can cut this work short.
- **Two audit writes both run out of time.** Each can take 20 seconds, and a sign-in writes at
  least two. Together they exceed the default HTTP write timeout of 30 seconds. The answer, with
  the new token, is then lost, although nothing failed and the shared sign-in stays. This needs a
  database that answers everything except audit writes.

If the very first save of a new shared sign-in succeeds but answers with an error, a record
stays until it expires. No session was opened from it, and nobody has its token.

*Reason:* closing these cases needs something new, such as a second call in which the sign-in app
confirms that it has the token. That would change the API.

### A database that does not answer

- **One request can be held for about 50 seconds:** 10 to replace the token, 10 to end the shared
  sign-in, 20 for its audit event and 10 to revoke the new session. Reads between these steps
  have only the request's own limit, and earlier audit events can add 20 seconds each. *Reason:*
  the work must finish, or a shared sign-in stays that nobody can end. The caller must already
  have passed the password or MFA check.
- **An audit event can be lost** if it cannot be written within 20 seconds. The log then has its
  type, its tenant and the error, not the whole event. *Reason:* the trail never blocks a
  sign-in. The limit is longer than the 15 seconds that Chabi gives a MongoDB operation.
- **The check just before the renewal is not a lock.** Chabi does not start a renewal for a
  request that is already cancelled. If it is cancelled a moment later, the renewal still runs,
  and the shared sign-in may then end. *Reason:* the user signs in again, which is the safe
  side.
- **A failed renewal signs the user out.** If the database answers a renewal with an error, the
  shared sign-in ends even if the renewal never happened. *Reason:* Chabi cannot tell the two
  apart.
- **Some other writes that outlive their request have no time limit of their own.** They are
  older than this work and belong to MFA, OPAQUE, social login, known devices and idempotency
  keys. A wrong password at the sign-in app that locks the account reaches the one that forgets
  the user's devices.
- **A cancelled use can leave a session behind.** If the caller goes away during a use, the new
  session may be saved and not revoked. It has no code and no tokens, so nobody can use it, and a
  shared logout revokes it too.

### Other

- **Access tokens checked offline work until they expire.** Chabi's own API and introspection
  refuse them at once. *Reason:* this is true for every logout in Chabi. Use a short lifetime, or
  introspection.
- **The address limit counts per server when Redis does not share it.** This is so with several
  servers and no Redis, and while Redis is stopped. N servers then allow about N times the attempts,
  also password attempts through `/sso/authorize`. The account lock is in the database, so all servers
  still count wrong passwords for one user together. *Reason:* the limit must not stop sign-ins when
  Redis stops. Put a limit at the proxy too.
- **Expiry does not end sessions.** When a shared sign-in expires, it opens nothing more, but the
  sessions already opened from it keep working, and each refresh extends them. So whoever opened one
  with a stolen `sso_token` keeps it, until something ends it: a shared logout, a password change or
  reset, MFA turned on or off, a disabled user, a sign-in app that is set again, cleared, disabled or
  deleted, a suspended tenant, an administrator, or that application's own sign-out or token revocation. A shared logout
  still works after expiry, if the sign-in app kept the token. *Reason:* each application has its own
  session length.
- **If ending the shared sign-ins fails when MFA is turned on, the user is not told.** They see success
  and their recovery codes, because the codes are shown only once. The failure is logged, and
  `sso.ended` has `incomplete=true`. The stamp refuses the shared sign-ins, and the user's other sessions
  are revoked in a separate step. If that step fails too, it is only logged, and those sessions stay
  open. *Reason:* an error would hide the recovery codes, and MFA is on already.
- **If it fails when MFA is turned off, the sessions stay open.** The user or the administrator gets the
  error, but MFA is off already. An administrator can end the sessions (`EndUserSSO`). *Reason:* the
  person is told, and turning MFA off keeps the sessions of a normal sign-in open too.
- **All users of one sign-in app share its rate limit.** Chabi limits by address, and every call
  comes from the sign-in app's server. **In the example, any visitor's `prompt=none` spends this
  limit**, with no account and no form. A page on another site can make its visitors' browsers
  do it too. Sign-ins, silent sign-ins and "Sign out everywhere" of other users then answer
  `rate_limited` until the limit refills. *Reason:* only Chabi can say whether a redirect address
  belongs to the application, so the example must ask. A real sign-in app should limit each
  browser address before it calls Chabi.
- **A late `login_required` can name an address that was just removed.** `redirect_to` uses the
  address that was accepted when the request began. If an administrator removes it while the
  request runs, and the shared sign-in ends too, the answer still names it. It holds only the
  error code, `state` and `iss`.
- **A MongoDB primary that is about to lose its role** can briefly answer reads with older data
  during a network split. The check of the shared sign-in uses a linearizable read, so it cannot
  miss an end that finished earlier. Reads of the tenant, the applications, the user and the
  session do not. *Reason:* this is true for all of Chabi on MongoDB.
- **A request that passed its check goes on.** An access token can be accepted by a check that
  had already started when the logout came.
- **Turning single sign-on off for an application ends nothing.** It stops new sign-ins through
  it. Sessions that are already open keep working.
- **A sign-in app that breaks its own rules** can leak every `sso_token` it holds. Chabi cannot
  prevent it. *Reason:* one well-protected server holds the secret, so that no application has to.

## 8. What the sign-in app must do

Chabi cannot check these. The last column shows where the example does each one, below
`examples/sso/`. The example keeps its state in memory, so it is not a base for production.

| The sign-in app must | In the example |
|---|---|
| Run on a host name of its own. Cookies ignore the port, so any other program on the same host can read and set its cookies | **Not done in the example:** all three programs share `localhost` |
| Call `/sso/authorize` and `/sso/logout` only from its server, with its secret and without `Origin` | `signin/chabi.go` (`call`) |
| Keep the `sso_token` only on its server, encrypted, and never in a URL, log, page or application | `signin/session.go` (`Sealer`), `signin/server.go` (`signedIn`, `logged`) |
| Keep the token after it expires, so that a shared logout still works | `signin/server.go` (`signedIn`, `logout`, `endIdle`) |
| Give the browser a random session ID in a `__Host-` cookie with `Secure`, `HttpOnly` and `SameSite=Lax` | `internal/web/web.go` (`SetCookie`, `RandomID`) |
| Change that ID at every sign-in | `signin/session.go` (`Rotate`) |
| Protect its forms against forged requests | `internal/web/web.go` (`CSRFOK`), `signin/server.go` (`postForm`) |
| Refuse to be framed, use HTTPS and load no scripts it does not trust | `internal/web/web.go` (`Secure`), `internal/devtls/` |
| Keep each authorization request separate, so that two open tabs cannot mix them | `signin/session.go` (`AddRequest`, `TakeRequest`) |
| Pass the application's request on unchanged | `signin/server.go` (`checkRequest`, `authorize`) |
| Redirect only to the `redirect_to` that Chabi returned, for a code and for an error | `signin/server.go` (`leadsBack`, `redirect`, `authorize`) |
| Send the old `sso_token` with a new sign-in, so that Chabi can renew or end the old one | `signin/server.go` (`login`, `mfa`) |
| Let a user set up MFA when Chabi answers `mfa_enrollment_required`: show the secret and the recovery codes once, only to that browser, and never store or log them or the `enrollment_token` | **Not done in the example:** it shows an error page |
| Show which account is used, and offer "Use another account" and "Sign out everywhere" | `signin/pages.go`, `signin/server.go` (`loginForm`, `account`, `logout`) |
| Limit how often one browser address can cause a call to Chabi | **Not done in the example** (T19) |

**Each application must** create and check `state` for every sign-in, use PKCE with S256, and
refuse a callback that it did not start. In the example, this is `webapp/oauth.go` and
`webapp/server.go` (`login`, `callback`). A code proves which application asked, not which
browser.
