# Single sign-on: review checklist

**Single sign-on is not ready to use and has not been independently reviewed.** This list is
for the independent reviewer. Chabi's authors filled in parts 1, 2 and 4. Part 3 is for the
reviewer, and part 5 for the reviewer and the owner.

Read the [threat model](sso-threat-model.md) first. It explains the words used here.

1. [How to build, run and break it](#1-how-to-build-run-and-break-it)
2. [The rules](#2-the-rules)
3. [Questions only a reviewer can answer](#3-questions-only-a-reviewer-can-answer)
4. [What was not tested](#4-what-was-not-tested)
5. [Sign-off](#5-sign-off)

## 1. How to build, run and break it

All commands run from the root of the repository.

```sh
make -C src build       # the server: src/bin/chabi
make -C src check       # format, vet and every module's tests with -race; needs no services
make -C src test-e2e    # real server processes, without a database server or Redis
```

**A skipped test looks like a pass.** Tests that need PostgreSQL, PgBouncer, MySQL, MongoDB or
Redis skip if their address is not set, and `go test` still reports success. Always set
`CHABI_TEST_REQUIRE_SERVICES=1` for these tests. A missing service then fails them. Also search
the `go test -v` output for `SKIP`.

Start the services as [the testing guide](../testing.md) shows, with the same pinned images as
CI. Set `CHABI_TEST_POSTGRES_DSN`, `CHABI_TEST_PGBOUNCER_DSN`, `CHABI_TEST_MYSQL_DSN`,
`CHABI_TEST_MONGODB_DSN` and `CHABI_TEST_REDIS_URL`. **Use services that nothing else uses:** the
tests make the MongoDB primary step down, cut connections and empty a schema.

```sh
export CHABI_TEST_REQUIRE_SERVICES=1
make -C src test-integration      # everything that needs a service

# Only the single sign-on parts:
(cd src/cmd/chabi && go test -count=1 -race -v -run 'SSORules$' .)
(cd src/store/mongodb && go test -count=1 -race -v -run 'SSO' .)
(cd src/tests && go test -count=1 -race -v -run '^Test(InstancesShareState(MySQL|MongoDB)?|RedisWithEachDatabase)$' ./e2e/)
```

On 2026-12-28, at commit `26d06f8`, the authors ran the two-server single sign-on tests (the last line
above) on PostgreSQL, MySQL and MongoDB, with Redis. They passed, and nothing was skipped. The
suite's database runners were last run at `587229e`, and passed too, with nothing skipped. Between the
two commits, only end-to-end tests, the example, CI and documents changed. **The tenant's MFA rule and
the group `MFARule` were added after these runs.** Run the suite again on every database.

Without services:

```sh
(cd src && go test -count=1 -race ./internal/service/... ./internal/store/cached/)
(cd src/tests && go test -count=1 -race -v -run 'TestSSO|TestRedact' ./e2e/)
(cd examples/sso && go vet ./... && go test -race -count=1 ./...)
```

The browser example and the walk-through without a browser are described in
[`examples/sso`](../../examples/sso/README.md).

### The suite that runs on every database

`src/internal/service/ssotest` is one set of rules and timing cases. It pauses a request at a
chosen store call and runs a second request there. It uses a clock that the test controls, and
it never skips. In this document, **Suite `X`** means the group `X` under each of these runners:

| Runner | Package | Runs on |
|---|---|---|
| `TestSSORules` | `src/internal/service` | Memory |
| `TestSSORulesThroughTheCache` | `src/internal/store/cached` | The cache wrapper, in both modes |
| `TestSQLiteSSORules` | `src/cmd/chabi` | SQLite |
| `TestPostgresSSORules` | `src/cmd/chabi` | PostgreSQL |
| `TestPgBouncerSSORules` | `src/cmd/chabi` | PostgreSQL through PgBouncer |
| `TestMySQLSSORules` | `src/cmd/chabi` | MySQL |
| `TestMongoSSORules` | `src/store/mongodb` | MongoDB |

So Suite `LogoutDuringUse` on MySQL is `TestMySQLSSORules/LogoutDuringUse`.

### How to break a rule

1. Work in a copy of the repository.
2. Remove one rule from part 2.
3. Run the tests that part 2 names. At least one must fail, for the reason given.
4. Put the code back, and see the tests pass again.

A test that passes with its rule removed is a finding.

## 2. The rules

Each rule has a box for the reviewer. File paths are below `src/`, unless they start with
`examples/`. Service files are in `internal/service`.

- **Broken in this stage** lists changes that the authors made on purpose, and the tests that
  then failed. Unless it says otherwise, they were tried on the memory store or with
  `TestSSOJourneys`.
- **Not broken in this stage** means that no such result is on record here. The rule and its test
  come from an earlier stage: stage 2 (the rules, pull request 42), stage 3 (the API, pull
  request 45) or stage 4a (the web example, merge `23e8c4b`). **The break reports of those stages
  are not in the repository, so treat the test as unproven and break it yourself.**

### Who may call

- [ ] **R1. Only the tenant's current sign-in app may call, with its secret. This is read from the
  database, never from the cache.**
  - Code: `ssoSignInApp` and `ssoTarget` (`sso.go`), `AuthenticateSSOClient` (`auth.go`),
    `Gate.SSOClient` (`internal/access/access.go`).
  - Tests: `TestSSOOnlyTheCurrentSignInApp`, `TestSSONeverUsesTheLookup`,
    `TestAuthenticateSSOClientIgnoresCache` (`internal/service`);
    `TestRedisWithEachDatabase/<db>/<mode>/SSOIgnoresAnOldCopy` (`tests/e2e`). The subtest `/SSO`
    beside it does **not** prove this rule: while Redis works, the shared copy is correct.
  - Broken in this stage:
    - In `ssoSignInApp`, `s.lookup.GetTenant` instead of `s.store.GetTenant` →
      `SSOIgnoresAnOldCopy` fails in both modes (tried on PostgreSQL only), and
      `TestSSONeverUsesTheLookup` fails. `/SSO` still passes. `SSOIgnoresAnOldCopy` was changed
      after the first try, in `40e1eb9`. On 2026-12-28, at `26d06f8`, the authors broke the rule again:
      `SSOIgnoresAnOldCopy` failed in both modes on PostgreSQL, and `/SSO` passed.
    - Without the check `t.SSOApplicationID != app.ID` → `TestSSOAppCredentialsOpenNothing` fails,
      and `TestSSOJourneys` fails at step 7.
    - Without the comparison of the secret's hash and the check for a confidential application →
      `TestSSOAppCredentialsOpenNothing` fails.
  - Not broken in this stage: `AuthenticateSSOClient` reading the cache (stage 3). Reading the target
    application from the cache in `ssoTarget` only. From reading the code, no end-to-end test would
    notice that one, because `ssoTargetStillValid` reads the database again.
- [ ] **R2. A request with an `Origin` header is refused before any credential is checked.**
  - Code: the first lines of `AuthenticateSSOClient` (`auth.go`), `SSOAuthorize` and `SSOLogout`
    (`sso.go`).
  - Tests: `TestSSORefusesBrowsers`, `TestAuthenticateSSOClientRefusesOrigin` (`internal/service`);
    `TestSSOOriginRefusedREST` (`internal/httpapi`), `TestSSOOriginRefusedGraphQL`
    (`transport/graphql`), `TestSSOOriginRefusedGRPC` (`transport/grpc`); `TestSSOJourneys`, step 6
    (`tests/e2e`).
  - Broken in this stage: without the refusal in `AuthenticateSSOClient` **and** in `SSOAuthorize` →
    `TestSSOJourneys` fails at step 6, on all three transports. The same with `SSOLogout`.
    `TestSSOJourneys` needs both removed, because each one covers for the other.
- [ ] **R14. An application's access token, refresh token, code or client credentials open nothing
  through `/sso/*`.**
  - Code: `usableSSO` (the token is looked up by its hash) and `ssoSignInApp` (`sso.go`).
  - Tests: `TestSSOAppCredentialsOpenNothing` (`internal/service`); `TestSSOJourneys`, step 7
    (`tests/e2e`).
  - Broken in this stage: the two changes to `ssoSignInApp` under R1. In `exchangeCode` (`oauth.go`),
    without the check that the code belongs to the calling application → `TestSSOJourneys` fails at
    step 7.
  - Not broken: an application's token sent as `sso_token`. No single line holds this rule.
  - Also refused: an `mfa_token` or `enrollment_token` that did not follow an email and a password.
    Code: `passwordOnly` in `completeMFAStep` (`mfa.go`) and `completeEnrollment` (`enrollment.go`).
    Tests: `TestSSOOnlyAPasswordFirstStep`, `TestSSORefusesNonPasswordEnrollment`
    (`internal/service`); `TestSSOWithOPAQUEREST`, `TestSSOWithOPAQUEGraphQL`,
    `TestSSOWithOPAQUEGRPC`. Broken after the merge with OPAQUE over GraphQL and gRPC: either check
    removed → the three transport tests fail.
- [ ] **R16. The two sign-in calls spend the per-address limit for credentials.**
  - Code: `ServeHTTP` (`internal/httpapi/middleware.go`), `throttled`
    (`transport/graphql/resolver.go`), `credentialServices` (`transport/grpc/interceptors.go`).
  - Tests: `TestSSOThrottled` (`internal/httpapi`), `TestSSOThrottledGraphQL`
    (`transport/graphql`), `TestSSOThrottledGRPC` (`transport/grpc`).
  - Broken in this stage, on REST: only `/api/v1/sso/logout` is limited, not `/api/v1/sso/authorize` →
    `TestSSOThrottled` fails. Before this stage, that test did not call `/sso/authorize`.
  - Not broken in this stage (stage 3): GraphQL and gRPC. To try it, remove the call to `throttled` from
    `SsoAuthorize` (`transport/graphql/resolvers_sso.go`), or `SSOService` from `credentialServices`.
  - Limit: the count is shared between servers only through Redis. See R20.
- [ ] **R17. Another tenant's application answers like an unknown one, and an administrator cannot
  change another tenant.**
  - Code: `ssoTarget` (`sso.go`), `Gate.TenantAdmin` (`internal/access/access.go`).
  - Tests: `TestSSOChecksTheRequestFirst`, case "target in another tenant" (`internal/service`), for
    the application; `TestSSOCrossTenantREST` (`internal/httpapi`), `TestSSOCrossTenantGraphQL`
    (`transport/graphql`), `TestSSOCrossTenantGRPC` (`transport/grpc`), for the administrator. For an
    `sso_token` of another tenant, see R6.
  - Broken in this stage: `ssoTarget` without the comparison of the tenants →
    `TestSSOChecksTheRequestFirst/target_in_another_tenant` fails.
  - Not broken in this stage (stage 3): the administrator. To try it, remove `!p.CanManage(tenantID)`
    from `Gate.TenantAdmin`.

### What is checked before a sign-in

- [ ] **R3. The request and the target application are checked before any password.**
  - Code: the order in `SSOAuthorize`, and `ssoTarget` (`sso.go`).
  - Test: `TestSSOChecksTheRequestFirst` (`internal/service`).
  - Broken in this stage: `SSOAuthorize` checks the password before `ssoTarget` →
    `TestSSOChecksTheRequestFirst` fails in every case. For the order of `prompt` and the target, see
    R5.
- [ ] **R4. `prompt` and `max_age` work as OpenID Connect Core section 3.1.2.1 describes.
  `prompt=none` never checks a password.**
  - Code: `ssoPrompt`, `maxAgeMet`, `ssoUse` (`sso.go`).
  - Tests: `TestSSOPromptAndMaxAge` (`internal/service`); `TestSSOPromptNoneREST`
    (`internal/httpapi`), `TestSSOPromptNoneGraphQL` (`transport/graphql`), `TestSSOPromptNoneGRPC`
    (`transport/grpc`); `TestSSOJourneys`, steps 2 to 5 (`tests/e2e`).
  - Broken in this stage. Each of the first four fails all three `TestSSOPromptNone…` tests:
    - `prompt=none` with a password signs in.
    - The password is checked first, then the answer is `login_required`.
    - `none` together with another value is not refused.
    - `prompt=none` is always refused.
    - Without the `maxAgeMet` check in `ssoUse` → `TestSSOJourneys` fails at step 5.
- [ ] **R5. An error carries `redirect_to` only for the three `prompt` errors, and only after the
  redirect address was accepted. It carries no secret.**
  - Code: `ssoPromptError` and its two calls in `SSOAuthorize` (`sso.go`).
  - Tests: `TestSSOPromptErrorsCarryARedirect`,
    `TestSSONoErrorRedirectBeforeTheRedirectIsAccepted`, `TestSSOPromptErrorKeepsItsDetails`
    (`internal/service`); the three tests of R4 for the transports.
  - Broken in this stage:
    - `prompt` checked before `ssoTarget` →
      `TestSSONoErrorRedirectBeforeTheRedirectIsAccepted` fails, also for an address that is not
      registered.
    - Without the filter on the three codes → the same test fails.
    - The shared error value changed instead of copied → `TestSSOPromptErrorsCarryARedirect` fails.
    - `redirect_to` not attached → the three `TestSSOPromptNone…` tests fail, and `TestSSOJourneys`
      fails at step 3.
  - Good to know: passing the errors of `ssoTarget` through `ssoPromptError` fails no test. It
    changes nothing, because `ssoTarget` never returns one of the three codes.

### When a shared sign-in works

- [ ] **R6. An `sso_token` that cannot be used always gets the same answer, and opens nothing.**
  - Code: `usableSSO`, `ssoUser` (`sso.go`).
  - Tests: `TestSSOTokenRefusals` (`internal/service`). Its case "another tenant's" uses a separate
    store, so there the token is only unknown. That a token of another tenant is not found is shown by
    the conformance subtest `SSOSessions`, "other tenant's hash", on every database
    (`internal/store/storetest`).
  - Broken in this stage: `ssoUser` without the check that the user is active →
    `TestSSOTokenRefusals/user_disabled` fails. For the time limits, see R8.
  - Not broken in this stage (stages 1 and 2): the other cases, and the tenant in
    `GetSSOSessionByHash` of each store.
- [ ] **R7. A password or MFA change stops the shared sign-in, even if ending it failed.**
  - Code: `ssoStamp`, `ssoUser` (`sso.go`), `endUserSSO` (`sso_events.go`).
  - Tests: `TestSSOSecurityStamp`, `TestSecurityChangeReportsAFailedEnd`,
    `TestMFAChangeWithAFailedEnd` (`internal/service`).
  - Broken in this stage: `ssoUser` without the comparison of the stamp → `TestSSOSecurityStamp` and
    `TestMFAChangeWithAFailedEnd` fail. `DisableMFA` (`mfa.go`) does not return the error of the failed
    end → `TestMFAChangeWithAFailedEnd/turned_off_by_the_user` fails.
  - Good to know: the stamp stops the shared sign-in, not the sessions that are already open. If ending
    fails, those stay open after MFA is turned off. After the other changes they are revoked in a
    separate step, and stay open only if that fails too. When MFA is turned **on**, a failed end is
    only logged and audited, and the user sees success. See
    [part 7 of the threat model](sso-threat-model.md#7-what-is-accepted-and-why).
- [ ] **R8. Both time limits hold at their exact edges, as each database stores times.**
  - Code: `usableSSO` (`sso.go`).
  - Tests: `TestSSOTimeLimits` (`internal/service`); Suite `TimeLimitsAtTheEdge`.
  - Broken in this stage: `now.After(…)` instead of `!now.Before(…)` for the idle limit → the case
    `idle` fails, and `total` at one step. The same for the total limit → `total` fails.
- [ ] **R13. Each event in the table "what ends a shared sign-in" ends exactly what the table says.**
  - Code: `SetTenantSSOApplication`, `endTenantSSO` (`sso_settings.go`), `endUserSSO`, `keepSession`
    (`sso_events.go`).
  - Tests: `TestWhatEndsASharedSignIn` (one case for each row),
    `TestChangingTheSignInAppEndsSharedSignIns`, `TestSignInAppOrTenantGoneEndsSharedSignIns`,
    `TestOtherChangesKeepSharedSignIns` (`internal/service`). `TestSSORevokedTokenEndsOnlyItsSession`:
    revoking an application's token, or its own logout, ends that session only.
  - Broken after the merge with token revocation: `revokeForToken` (`revoke.go`) also ends the user's
    shared sign-ins → `TestSSORevokedTokenEndsOnlyItsSession` fails for both kinds of token.
  - Broken in this stage: `UpdateUser` (`manage.go`) without its call to `endUserSSO` →
    `TestWhatEndsASharedSignIn/user_disabled` fails. `ConfirmTOTP` (`mfa.go`) without it → the case
    `MFA_turned_on` fails.
  - Not broken in this stage: the other rows of the table (stage 2). To try one, remove its call to
    `endUserSSO` or `endTenantSSO`.

### Things that happen at the same moment

- [ ] **R9. After a shared logout returns, no session opened from that shared sign-in works, whatever
  ran at the same moment. A code returned at that moment cannot be exchanged.**
  - Code: the order in `endSSO`, `ssoOpen` and `ssoStillValid` (`sso.go`); `checkSSOLink`
    (`sso_settings.go`), called by `exchangeCode` (`oauth.go`), `Refresh` and `liveUser`
    (`auth.go`); on MongoDB, the linearizable read in `CheckSSOSession` (`store/mongodb/sso.go`).
  - Tests: Suite `LogoutDuringUse`, `LogoutDuringRenewal`, `LogoutDuringExchange`,
    `LogoutAgainstManyUses`; `TestSSOLogoutDuringUse`, `TestSSOLogoutDuringRenewal`,
    `TestSSOLinkedSessionChecks` (`internal/service`); `TestMongoSSOLogoutHoldsAcrossAStepDown`,
    `TestMongoSSOCheckIsLinearizable` (`store/mongodb`).
  - Broken in this stage:
    - `ssoOpen` without `ssoStillValid` → `LogoutDuringUse` fails at `after-touch`,
      `before-create-session` and `after-create-session`. Seen on memory, PostgreSQL, MySQL and
      MongoDB. On memory, `LogoutDuringRenewal` fails too.
    - `endSSO` revokes the sessions first and ends the shared sign-in second →
      `LogoutDuringExchange/after-end` fails.
    - `endSSO` without `RevokeSSOSessions` → `TestSSORules/Flow` fails.
    - `checkSSOLink` removed from `exchangeCode`, from `Refresh` or from `liveUser` →
      `LogoutDuringExchange/after-end` fails each time.
  - Good to know: `LogoutDuringUse/before-code` expects a code. That is the accepted window.
    `LogoutAgainstManyUses` depends on chance. The exact order is held by
    `LogoutDuringExchange/after-end`. The case `LogoutDuringExchange/before-tokens` has no change of
    its own that breaks only it, because the session is refused twice.
  - Not broken in this stage: the linearizable read (stage 1), and the step-down test.
- [ ] **R10. If several requests renew one shared sign-in at once, one wins. A renewal never makes an
  ended one work again.**
  - Code: `ssoSignIn` (`sso.go`) and the condition in `RenewSSOSession` of each store
    (`internal/store/memory/sso.go`, `internal/store/sqlstore/sso.go`, `store/mongodb/sso.go`).
  - Tests: Suite `TwoRenewalsAtOnce`, `ManyRenewalsAtOnce`, `LogoutDuringRenewal/before-renew`;
    `TestSSOTwoRenewalsAtOnce`, `TestSSOManyRenewalsAtOnce` (`internal/service`).
  - Broken in this stage, in the memory store only: without the comparison of the old token's hash →
    `TwoRenewalsAtOnce` and `ManyRenewalsAtOnce` fail. Without the check that it has not ended →
    `LogoutDuringRenewal/before-renew` fails.
  - Not broken in this stage: the same conditions in the SQL stores and in MongoDB (stage 1).
- [ ] **R11. A change that ends shared sign-ins, made while a sign-in runs, leaves no shared sign-in
  and no code.**
  - Code: `ssoStillValid`, with the tenant as it was read before the sign-in (`startedUnder`), and
    `ssoTargetStillValid` (`sso.go`).
  - Tests: Suite `ChangeDuringSignIn`, `SecurityChangeDuringUse`; `TestSSOChangeDuringSignIn`,
    `TestSecurityChangeDuringSSO`, `TestSSOTargetChangedDuringUse` (`internal/service`).
  - Broken in this stage: without the comparison with `startedUnder` → `ChangeDuringSignIn` fails
    where the sign-in app is set again, and where it is cleared and set again. `ssoOpen` without
    `ssoStillValid` → `ChangeDuringSignIn` and `SecurityChangeDuringUse` fail.
- [ ] **R12. A shared sign-in ends if its new token was not delivered. A failed use ends nothing.**
  - Code: `ssoUndelivered`, `ssoFinish`, `ssoSignIn`, `ssoOpen` (`sso.go`), `audit` (`service.go`).
  - Tests: `TestSSOUndeliveredTokenEndsTheSharedSignIn`, `TestSSOUndoOutlivesTheRequest`,
    `TestSSOCancelledBeforeTheRenewalKeepsTheSharedSignIn`, `TestSSOFailedEndLogsTheFirstError`,
    `TestSSOCheckErrorKeepsTheSharedSignIn`, `TestAuditWriteHasADeadline` (`internal/service`);
    Suite `UndeliveredToken`.
  - Broken in this stage, on memory and SQLite:
    - Nothing ends after a failure → `TestSSOUndeliveredTokenEndsTheSharedSignIn`,
      `TestSSOTargetChangedDuringUse` (cases `/sign-in`) and most cases of `UndeliveredToken` fail.
    - A failed **use** ends it too → `UndeliveredToken/use_read_failed` and
      `TestSSOCheckErrorKeepsTheSharedSignIn` fail.
    - A renewal with an unknown result ends nothing → `UndeliveredToken/renewal_answer_lost` and
      `/renewal_not_stored` fail.
    - The renewal, or the work after a failure, stops with the request → on SQLite,
      `/renewal_cancelled_while_storing` or the `/renewal_request_cancelled…` cases fail; on memory,
      `TestSSOUndoOutlivesTheRequest` fails.
    - No time limit → `TestSSOUndoOutlivesTheRequest` fails. No limit on audit writes →
      `TestAuditWriteHasADeadline` fails too.
    - No check for a cancelled request before the renewal →
      `TestSSOCancelledBeforeTheRenewalKeepsTheSharedSignIn` fails.
    - The error of a failed end is ignored → `UndeliveredToken/renewal_end_failed` fails.
  - No test: the case where `RedirectURL` fails after the code was stored. The address was accepted
    before, so no test can reach it.

### Secrets, MFA, the example and several servers

- [ ] **R15. `sso_token` and client secrets are never logged, audited or sent back.** The answer to a
  sign-in, which carries the new token once, is the only exception.
  - Code: no single place. Start with `auditSSO` and `endSSO` (`sso.go`) and the request log in
    `internal/httpapi/middleware.go`.
  - Tests: `TestSSOFlowREST` (`internal/httpapi`), `TestSSOStartAndUse` (`internal/service`);
    `TestSSOJourneys`, step 10 (the server's log), and `TestRedact` (`tests/e2e`);
    `TestSSOEventsInTheAuditExport` (`internal/service`: every single sign-on event as exported).
  - Broken after the merge with the audit export: `auditSSO` with the token's hash in the metadata →
    `TestSSOEventsInTheAuditExport` fails.
  - Broken in this stage: a log line with the `sso_token` → `TestSSOJourneys` fails at step 10, on
    all three transports.
  - Limits: the log scan looks for the two `sso_token`s, the three client secrets and the password. It
    does not look for codes, access tokens, refresh tokens, ID tokens or HTTP Basic headers. It runs at
    the default log level only.
- [ ] **R18. The tenant's rule that a user must have a second factor also holds for single sign-on.**
  A shared sign-in without one opens nothing while the rule covers its user, also with
  `prompt=none`. If the rule is turned on while a call runs, no tokens that work are left. Setting
  up MFA at sign-in ends the old shared sign-in and returns the token of a new one.
  - Code: `ssoUse` and `ssoSignIn` (`sso.go`), `checkSessionPolicy` (`policy.go`), called by `ssoUse`,
    `exchangeCode` (`oauth.go`), `Refresh` and `liveUser` (`auth.go`); `completeEnrollment`
    (`enrollment.go`).
  - Tests: `TestTenantMFARuleRefusesSharedSignInWithoutIt`, `TestSSOPromptNoneUnderTheMFARule`,
    `TestMFARuleTurnedOnDuringSSO`, `TestSSOEnrollmentReplacesTheSharedSignIn`,
    `TestSSORefusesNonPasswordEnrollment` (`internal/service`); Suite `MFARule`.
  - Broken in this stage, on memory, and the suite also on SQLite:
    - No check of the rule in `ssoUse` → `TestSSOPromptNoneUnderTheMFARule`,
      `TestTenantMFARuleRefusesSharedSignInWithoutIt` and `MFARule/password_only` fail.
    - No check in `exchangeCode` → `MFARule/rule_on_before_code` fails, and
      `TestMFARuleTurnedOnDuringSSO` at `before-code` and at every other step of a use.
    - No check in `liveUser`, or none in `Refresh` → `TestMFARuleTurnedOnDuringSSO/before-tokens`
      fails.
    - Without the comparison with `startedUnder` → `TestMFARuleTurnedOnDuringSSO/before-create-sso`
      fails.
    - The refusal carries no `redirect_to`, or it ends the shared sign-in →
      `TestSSOPromptNoneUnderTheMFARule` and `MFARule/password_only` fail.
    - The new session does not record how the shared sign-in was opened → the cases
      `password_and_totp` fail.
    - Setting up MFA does not end the old shared sign-in, or renews it →
      `TestSSOEnrollmentReplacesTheSharedSignIn` and `MFARule/enrolment` fail.
    - A new token that was not delivered ends nothing → `MFARule/enrolment_not_delivered` fails.
  - What runs where: the suite runs on every store. It covers the refusal, a shared sign-in with a second
    factor, a refused refresh, setting up MFA, and the rule turned on just before the code of a use is
    stored, with the check when that code is exchanged. **On the memory store only:** the rule turned on at
    the other steps of a use, during a first sign-in, during a renewal and during the exchange itself; the
    check on Chabi's own API (`liveUser`); and `mfa_required=admins`.
  - Limit: a call that runs while the rule is turned on can still return a code. It cannot be
    exchanged. See [part 7 of the threat model](sso-threat-model.md#the-tenants-mfa-rule).
- [ ] **R19. The example's sign-in app redirects only to an address that Chabi returned, for errors
  too.**
  - Code: `leadsBack`, `redirect`, `authorize` (`examples/sso/signin/server.go`).
  - Tests: `TestRedirectOnlyToChabisAnswer`, `TestErrorRedirectOnlyToChabisAnswer`,
    `TestPromptNoneFailureGoesBackToTheApp` (`examples/sso/signin`); two browser tests about
    `prompt=none` (`examples/sso/e2e/sso.spec.ts`).
  - Broken in this stage:
    - An error redirects without `leadsBack` → `TestErrorRedirectOnlyToChabisAnswer` fails.
    - `leadsBack` without the prefix check, or without the check for line breaks, spaces, tabs and
      `#` → both `…OnlyToChabisAnswer` tests fail.
    - Errors never redirect → the browser test "prompt=none without a shared sign-in returns
      login_required to the app" fails.
- [ ] **R20. Two servers act as one. A stopped Redis changes no single sign-on rule.** The address
  limit is different: Redis shares it. Without Redis, or while it is stopped, each server counts
  alone, so N servers allow about N times the attempts.
  - Code: all state is in the database (`sso.go`, `sso_settings.go`). Nothing about a shared sign-in
    is kept in memory.
  - Tests: `TestSSOAcrossInstances`, `TestInstancesShareState/SSO`,
    `TestInstancesShareStateMySQL/SSO`, `TestInstancesShareStateMongoDB/SSO`,
    `TestRedisWithEachDatabase/<db>/<mode>/SSO` and `…/SSORedisOutage` (`tests/e2e`).
  - Broken in this stage, with `TestSSOAcrossInstances`: `ssoSignInApp` keeps the tenant in memory →
    it fails at step 3. `ssoTarget` and `ssoTargetStillValid` keep applications in memory → step 4.
    `SSOLogout` ends nothing → step 2.
  - **Never seen to fail: `SSORedisOutage`.** Its check that can fail because of the cache is "the new
    secret". It uses a refresh by an application, not `/sso/*`. Two protections stand behind it. On
    2026-12-28, on PostgreSQL, the authors removed both: `Guard.TrustedSince`
    (`internal/cache/guard.go`) and `clearLater` (`internal/store/cached/uncleared.go`).
    `TestRedisWithEachDatabase` then failed in both cache modes, but earlier, at its step "sign in
    while Redis recovers". So `SSORedisOutage` did not run.

## 3. Questions only a reviewer can answer

- [ ] Is the order of steps (save, check again, then issue the code) enough without transactions, above
  all on MongoDB?
- [ ] On MongoDB, only the check of the shared sign-in is linearizable. Can an old read of the tenant,
  the applications, the user or the session break a rule?
- [ ] Is the security stamp made of the right fields (tenant, user ID, password hash, MFA record)? Should
  a change of email address or of roles count too?
- [ ] Is anything built on the `Origin` check that should not be?
- [ ] Is "`https` addresses only" enough for mobile applications, when Chabi cannot see whether a link is
  verified?
- [ ] Is `redirect_to` in an error safe, also for a sign-in app that is built worse than the example?
- [ ] There is no consent page. Is "every application of a tenant belongs to one owner" clear enough to
  the people who run Chabi?
- [ ] Is ending the shared sign-in the right answer when a new token was not delivered? Is it acceptable
  that a database error can sign a user out?
- [ ] Is a request that can be held for about 50 seconds acceptable?
- [ ] When MFA is turned on and ending the shared sign-ins fails, the user sees success. Should they be
  told, and how, without losing the recovery codes?
- [ ] Is one rate limit for all users of a sign-in app acceptable, or does Chabi need the address of the
  user's browser?
- [ ] Should Chabi itself detect a restored database or an older server?
- [ ] Is each item in [part 7 of the threat model](sso-threat-model.md#7-what-is-accepted-and-why)
  acceptable? Which ones must be closed first?
- [ ] Is a threat missing?

## 4. What was not tested

- **Real devices.** No phone, no verified app link, no private browser window on a phone, no fake app.
  There is no mobile example.
- **The tenant's MFA rule with single sign-on in real server processes** (R18), on two servers, or
  turned on during a call under `mfa_required=admins`. Some cases run on the memory store only; R18 lists
  them. Setting up MFA through `/sso/authorize` is tested on REST, GraphQL and gRPC in their own
  packages.
- **A real network split.** One MongoDB test makes the primary step down. No test separates servers from
  each other.
- **Other database versions** than the ones CI pins.
- **A sign-in app other than the example,** and the example with separate host names. On one machine, all
  three programs share `localhost`, so cookies behave differently there.
- **An older Chabi server** next to a new one, and going back to an older version.
- **A restored database,** and the steps to make it safe.
- **An old copy of an application** in Redis, end to end (R1).
- **The time limits against a database that really hangs.** The tests check which limit each call gets.
  They do not wait for it. The limit on audit writes was not tried against a real MongoDB election.
- **A server that is stopped** while it ends a shared sign-in.
- **The shared rate limit** of a sign-in app being used up. The threat model describes it from the code.
- **A wrong PKCE verifier for a code from single sign-on, through the APIs.** The rule is tested in
  `internal/service` on the memory store (`TestSSOCodeNeedsItsVerifier`). It is the same code as for the
  normal sign-in, which is tested over REST.
- **The address limit with several servers and no Redis,** for single sign-on. The documents describe it
  from the code.
- **The account lock through `/sso/authorize`.** It is the same code as the normal sign-in, which is
  tested.
- **ID token signatures in the end-to-end single sign-on tests.** Those only decode the token. Other
  tests check signatures.
- **The new CI steps on GitHub.** The authors ran the tests on their own server. Read the first CI run of
  this work, and look for skipped tests there.

## 5. Sign-off

The reviewer fills in this table. **Only the owner fills in the last line.** Until the owner has done
that, every document and API description keeps the words "not ready".

| | |
|---|---|
| Reviewer | |
| Independent of the authors? | yes / no |
| Date | |
| Commit reviewed (full hash) | |
| Databases and versions used | |
| Tests run, and any that were skipped | |
| Rules broken again by the reviewer | |
| Findings (number, severity, link) | |
| Findings that must be fixed first | |
| Accepted risks that the reviewer does not agree with | |

**The "not ready" label may be removed: yes / no — owner's signature and date:** ______________________
