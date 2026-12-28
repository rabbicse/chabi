# Single sign-on through the API, with no browser

> **Not ready: single sign-on is still being built and has not been independently reviewed.**
> This example shows how the pieces fit. Do not use it as the base of a production system.

[`walkthrough.py`](walkthrough.py) goes through Chabi's single sign-on with API calls only.
One Python program plays the three servers of the [browser example](../README.md): the
sign-in app, which alone holds the `sso_token`, and App A and App B, which hold only their
own tokens. Read it to see which server makes which call. It checks every answer, so it is
also a test.

This uses OAuth 2.0 with PKCE and OpenID Connect ID tokens as Chabi implements them. It
makes no claim of OpenID certification or conformance.

## Run it

You need Python 3.8 or newer (no packages), bash, curl and openssl, and a running Chabi
started with its **root** admin key. From the repository root:

```sh
CHABI_ADMIN_KEY=... examples/setup.sh     # tenant and settings: examples/.env
examples/sso/configure.sh                 # three applications and examples/sso/.env
python3 examples/sso/api/walkthrough.py
python3 examples/sso/api/walkthrough.py --transport graphql
```

The three programs of the browser example need not be running. With
`--transport graphql`, the single sign-on calls and the token calls (exchange, refresh and
sign out) go through `POST /graphql`; registering and `/users/me` stay on REST. gRPC is not
in this example, because it needs generated code and a package.

Each step prints one line, `ok` or `FAIL` with its name. A failure adds the HTTP status and
Chabi's error code, and never a token, a code, a secret or a password. The exit status is 1
if a step failed. Each run registers a new user.

One run makes about 15 calls that count against Chabi's rate limit. With the default
limits, a second run straight after the first can fail with `rate_limited`: wait a minute,
or start a test server with a higher `CHABI_RATE_LIMIT_BURST`.

## What it shows

1. App A registers a user. The sign-in app signs the user in for App A with email and
   password, keeps the `sso_token`, and App A exchanges its code with PKCE.
2. App B opens with `prompt=none` and the `sso_token`, without a password. Both ID tokens
   have the same user and `auth_time`; each has its own `aud` and `nonce`.
3. `prompt=none` without an `sso_token` answers `login_required`, with a `redirect_to` that
   leads back to App B. Chabi redirects nobody: the sign-in app sends the browser there.
4. App A's refresh token and access token do not work as an `sso_token`.
5. App A's own sign-out ends only App A's session. App B still works.
6. The shared logout ends App B's session too: its refresh fails, and Chabi answers 401 to
   its access token. A second shared logout is accepted as well.

## What it does not do

- **It does not check the signatures of ID tokens.** Python's standard library has no RSA,
  and an example should not teach a hand-written check. It only decodes the claims. A real
  application checks the signature with a JWT library; see
  [Verifying a token correctly](../../README.md#verifying-a-token-correctly).
- It covers no two-step sign-in, and none of the rules for pages, cookies and redirects that
  a real sign-in app must follow. Those are in [the browser example](../README.md).
