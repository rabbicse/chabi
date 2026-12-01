# Interactive diagrams

These five diagrams were made with [Archify](https://github.com/tt-a1i/archify) 3.3.4. For
a step-by-step introduction, start with [Chabi in pictures](../visual-guide.md).

Each one is also **an interactive page** where you can zoom, search and follow the
connections. GitHub shows a page's code instead of opening it, so **download the `.html`
file and open it in a browser.** The pages load nothing from the internet.

These diagrams have their own colours, which are not the ones in the
[notation](../README.md#notation). Every box has a label, so you never need the colours to
follow a diagram.

## The whole system

How your apps, your API and Chabi fit together.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="system-overview-dark.svg">
  <img src="system-overview-light.svg" alt="A browser talks to your web backend, which holds the secret and tokens. The backend and a mobile app sign in with Chabi and send access tokens to your API. Your API checks them with public keys from Chabi. Chabi uses its own database and private signing keys.">
</picture>

[Interactive page](system-overview.html) · [source](system-overview.architecture.json)

## Chabi in production

Several servers, using PostgreSQL. PgBouncer and Redis are optional.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="production-deployment-dark.svg">
  <img src="production-deployment-light.svg" alt="Clients connect through a load balancer to two Chabi instances on a private network. Both use PostgreSQL through an optional PgBouncer, the same signing keys, and Redis if it is enabled.">
</picture>

[Interactive page](production-deployment.html) · [source](production-deployment.architecture.json)

## Signing in with MFA

Chabi opens no session until both steps succeed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="sign-in-with-mfa-dark.svg">
  <img src="sign-in-with-mfa-light.svg" alt="In step 1, your app sends the email and password, and Chabi answers mfa_required with an mfa_token. In step 2, your app sends a code. Chabi counts the guess, uses up the code, saves the session and returns tokens.">
</picture>

[Interactive page](sign-in-with-mfa.html) · [source](sign-in-with-mfa.sequence.json)

## How your API checks a request

Your API checks the token itself, without calling Chabi for each request.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="api-request-check-dark.svg">
  <img src="api-request-check-light.svg" alt="Your API checks the signature, the claims and then the permission. A token that is not valid gets 401, and a missing permission gets 403. Public keys are fetched from Chabi when needed, then cached.">
</picture>

[Interactive page](api-request-check.html) · [source](api-request-check.workflow.json)

## The life of a session

How a session starts, ends and is removed.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="session-lifecycle-dark.svg">
  <img src="session-lifecycle-light.svg" alt="A session opens after sign-in and stays active while it is refreshed. It expires if it is not refreshed in time, or is revoked if it is ended early. Chabi removes it 24 hours or more after its expiry time.">
</picture>

[Interactive page](session-lifecycle.html) · [source](session-lifecycle.lifecycle.json)

## Changing a diagram

Edit the `.json` source, not the `.html` or `.svg` files, which are made from it. You
cannot edit these diagrams in draw.io. The [pictures](../README.md#editing-the-diagrams)
cover most of the same subjects, and you can edit those.

1. Get [Archify 3.3.4](https://github.com/tt-a1i/archify/tree/v3.3.4). It needs Node.js.
2. Make the page and both SVGs again. For example, from this folder, with `ARCHIFY` set to
   the path of `archify/bin/archify.mjs` in your copy:

   ```bash
   export ARCHIFY_UPDATE_CHECK_DISABLED=1 ARCHIFY_UPDATE_NOTICE_DISABLED=1
   node "$ARCHIFY" render sequence sign-in-with-mfa.sequence.json sign-in-with-mfa.html --quality showcase
   node "$ARCHIFY" export-svg sequence sign-in-with-mfa.sequence.json sign-in-with-mfa --theme both --quality showcase
   ```

   The type, here `sequence`, is the part of the source file's name before `.json`.
3. Look at both themes, and update the alt text above if the meaning changed.

The sources do not use Archify's `cloud`, `region` or `waiting` types, because those are
drawn in yellow or amber. They also set `feedback_links` to `false`, which hides Archify's
feedback and GitHub star links. Do not put real passwords, keys, addresses or customer
names in a diagram.

## Licences

What the diagrams say about Chabi is covered by [Chabi's licence](../../../LICENSE). The
pages and SVGs also contain Archify's code and styles (Apache License 2.0, with some
earlier parts under the MIT License) and the JetBrains Mono font (SIL Open Font License
1.1). **Each file includes the full text of these licences and Archify's notices, so keep
them.** The notices mention other companies' logos, but these diagrams contain none.
