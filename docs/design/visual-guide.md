# Chabi in pictures

This guide explains Chabi from the beginning, one picture at a time. You do not need to
know about OAuth, tokens or Go. Each part links to more detail, for when you want it.

1. [What does Chabi do?](#1-what-does-chabi-do)
2. [Words to know](#2-words-to-know)
3. [The whole system](#3-the-whole-system)
4. [Signing in](#4-signing-in)
5. [Calling an API](#5-calling-an-api)
6. [Staying signed in](#6-staying-signed-in)
7. [Where data is kept](#7-where-data-is-kept)
8. [Inside Chabi](#8-inside-chabi)
9. [Running several servers](#9-running-several-servers)
10. [Where to go next](#10-where-to-go-next)

**What the colours mean**

| Colour | Meaning |
|---|---|
| Purple | People, and the devices they use |
| Teal | Your own apps. In the pictures of Chabi's insides, also its APIs |
| Dark blue | Chabi, or the most important part of the picture |
| Light blue | A part of Chabi, or a step |
| Green | Stored data, or a good result |
| Rose | Secrets, security checks and errors |
| Grey | Something outside Chabi, or optional |
| Orange | A question with more than one answer, or something that has run out |

The labels say the same thing, so you never need the colours to follow a picture.
**Select a picture to see it full size.**

## 1. What does Chabi do?

Most apps need to know two things: **who is this person**, and **what may they do?**
Building that safely is hard, so your app can ask Chabi instead. Chabi keeps the
accounts, checks passwords and gives your app proof that someone has signed in.

Chabi has no web pages. Your app shows its own sign-in form, then sends what the user
typed to Chabi. This picture shows everyone and everything that talks to Chabi:

[![Users use your application, which signs them in with Chabi. Your application calls your API with an access token, and your API gets public keys from Chabi. An administrator manages Chabi with curl or a script. Chabi can also send email and be monitored.](diagrams/c4-context.drawio.svg)](diagrams/c4-context.drawio.svg)

## 2. Words to know

Think of a hotel. You show your ID at reception once, and get a key card. The card opens
your door without anyone calling reception, but it stops working after a while.

| Word | What it means | In the hotel |
|---|---|---|
| **Tenant** | A separate group of users, apps and roles, such as one company. Tenants cannot see each other's data | One hotel in a chain |
| **Application** | An app that is allowed to use Chabi | A reception desk |
| **User** | A person with an account | A guest |
| **Session** | One sign-in by one user to one application | One stay |
| **Access token** | Short-lived proof that someone has signed in. It lasts 15 minutes by default | A key card |
| **Refresh token** | Used once to get a new access token and a new refresh token. It lasts 30 days by default | A slip that you swap for a new card and a new slip |
| **Permission** | One allowed action, such as `notes:write` | May use the pool |
| **Role** | A named set of permissions, such as `editor` | "Gold guest" |
| **Hash** | A one-way fingerprint of a value. Chabi can check a password against its hash, but cannot turn the hash back into the password. Weak passwords can still be guessed | – |
| **Private key** | Chabi's secret for signing access tokens | The machine that makes the cards |
| **Public key** | Lets anyone check a signature, but not make one | The lock on your door |
| **MFA** | Multi-factor authentication: a second step after the password, such as a code from an app | Showing a second proof of who you are |

Like any comparison, this one has limits. For example, **anyone who copies an access
token can use it until it expires**, so keep tokens secret.

## 3. The whole system

This example has a web app, a mobile app and an API. Follow the numbers:

[![A browser uses your web backend with a cookie. The web backend and the mobile app sign in with Chabi, then call your API with an access token. Your API sometimes gets public keys from Chabi. Chabi uses a database and private signing keys.](diagrams/system-overview.drawio.svg)](diagrams/system-overview.drawio.svg)

1. The browser opens your web app. It holds only a cookie and **never sees a token**.
2. The web app's backend signs the user in with Chabi. A mobile app signs in directly
   with **PKCE**, which protects the code it exchanges for tokens.
3. The backend or the mobile app calls your API with the access token.
4. Your API checks the token with Chabi's public keys. It fetches them only when needed,
   so **it does not call Chabi for every request**.

**Never put a client secret in a browser or mobile app.** Anyone could find it there.

More detail: [system design](system-design.md#1-the-whole-system).

## 4. Signing in

### Checking the password

Chabi asks a few questions in order. Any problem stops the sign-in:

[![Chabi finds the user, then checks whether the account is locked, the password is right, the account is active and MFA is on. A problem returns an error. If MFA is on, Chabi asks for a second step. Otherwise, sign-in continues.](diagrams/lld-password-check.drawio.svg)](diagrams/lld-password-check.drawio.svg)

- **An unknown email and a wrong password get the same answer.** Chabi also does similar
  work for both, which makes it harder to find out who has an account.
- **Too many wrong passwords lock the account for a while.** By default, 5 wrong
  passwords lock it for 15 minutes.

### The second step

A user can turn on MFA if the server has it set up. They then need their password **and**
a code from an authenticator app. If they lose the app, they can use one of the recovery
codes they saved:

[![In step 1, the user's password is checked and Chabi replies mfa_required with an mfa_token. In step 2, the user enters a code, the app sends it with the mfa_token, and Chabi opens a session.](diagrams/sign-in-with-mfa.drawio.svg)](diagrams/sign-in-with-mfa.drawio.svg)

**There is no session until the code is accepted.** The `mfa_token` only shows that step 1
succeeded. It lasts 5 minutes and cannot sign anyone in by itself.

This is what Chabi does when the code arrives:

[![Chabi opens the mfa_token, checks that it is still valid, that the MFA secret can be read and that MFA is not locked. It saves the guess, then checks the code. An unused, correct code opens a session.](diagrams/lld-mfa-check.drawio.svg)](diagrams/lld-mfa-check.drawio.svg)

Chabi **counts the guess before checking it**, so sending many guesses at once does not
get around the limit. Codes from an authenticator app can still be stolen by a fake
sign-in page, so MFA does not stop every attack.

More detail: [authentication](../authentication.md) and the
[security model](../security.md#multi-factor-authentication).

## 5. Calling an API

Every request to your API carries an access token. Before it does any work, your API:

1. **Checks the signature** with a public key, to confirm Chabi made the token.
2. **Checks that the token is current and meant for this API.** It must not have expired,
   and must be an access token, not another kind.
3. **Checks the user's permissions.** For example, adding a note might need
   `notes:write`.

If the token fails a check, the API answers **401**. The app should then refresh its
tokens, or ask the user to sign in again. If the user does not have permission, the API
answers **403**: you may not do this.

**Signing out does not cancel access tokens that were already issued.** An API that
checks them this way accepts them until they expire, which is why they are short-lived.
If that is too long, the API can ask Chabi each time. This is called **introspection**.

More detail: [calling an API](system-design.md#4-calling-an-api) and
[authorization](../authorization.md).

## 6. Staying signed in

Access tokens expire quickly, but users should not have to keep typing their password.
Instead, the app swaps its refresh token for new tokens. **Each refresh token works only
once:**

[![Normally, the app sends refresh token R1. Chabi marks it as used, and the app gets R2 and a new access token. If R1 is sent again, Chabi revokes the session, so R2 stops working too.](diagrams/lld-refresh.drawio.svg)](diagrams/lld-refresh.drawio.svg)

If a used token comes back, someone may have stolen it. Chabi cannot tell who sent it, so
it ends the session. **Your app must send only one refresh at a time, and must not retry
it automatically.** To Chabi, a retry can look the same as theft.

This is how a session starts and ends:

[![A successful sign-in opens an active session, and each refresh extends it. It expires if it is not refreshed in time, or is revoked if it is ended early. An hourly cleanup removes old sessions.](diagrams/lld-session-states.drawio.svg)](diagrams/lld-session-states.drawio.svg)

More detail:
[keeping users signed in, and signing out](system-design.md#5-keeping-users-signed-in-and-signing-out).

## 7. Where data is kept

Chabi keeps data in up to three places, and each needs different care:

[![The database holds tenants, apps, users, roles, sessions, MFA records and audit events. Files and settings hold the signing keys, admin key and MFA key. Redis is optional and holds encrypted copies and rate limits.](diagrams/hld-data.drawio.svg)](diagrams/hld-data.drawio.svg)

| Place | If you lose it |
|---|---|
| **Database** | You lose the accounts, so restore a backup |
| **Signing keys** | Chabi needs new keys. APIs reject the old access tokens once they stop trusting the old keys. Apps can still refresh |
| **MFA key** (`CHABI_MFA_KEY`) | Users with MFA cannot sign in until you put the **same** key back. If it is gone for good, an administrator must [reset their MFA](../deployment.md#the-mfa-key) |
| **Redis** (optional) | Chabi keeps working without it |

**Hashed and encrypted are different.** Encrypted data can be turned back into the
original by anyone with the key, so keep keys away from the data they protect. A hash
cannot be turned back.

These are the main database tables. Each line label shows how many records can be linked:

[![The main tables are tenants, applications, users, roles, permissions, audit_events, sessions, user_mfa, user_roles, role_permissions, refresh_tokens, authorization_codes and verification_tokens. Users and applications have many sessions, and a user has at most one MFA record.](diagrams/lld-data-model.drawio.svg)](diagrams/lld-data-model.drawio.svg)

More detail: [every table and column](lld.md#7-data-design) and
[backups](../deployment.md).

## 8. Inside Chabi

Software designs are often explained at several levels, like zooming in on a map:

| Name | Question it answers | Like looking at |
|---|---|---|
| **System design** | How does everything work together? | A journey from start to finish |
| **C4 model** | What are the parts, at four zoom levels? | Country, city, street, building |
| **High-level design (HLD)** | What does each part do, and why? | A building's plan |
| **Low-level design (LLD)** | How exactly does each part work? | The wiring and pipes |

You have already seen C4 level 1, the first picture in this guide.

### C4 level 2: what runs, and what stores data

In C4, a **container** is something that runs or stores data. It does not mean a Docker
container.

[![Your application, your API and administrators reach the Chabi server through a reverse proxy. The server uses a database and signing keys. Redis and an email relay are optional.](diagrams/c4-containers.drawio.svg)](diagrams/c4-containers.drawio.svg)

Chabi is one program. The reverse proxy in front of it handles **TLS**, the encryption
behind `https://`.

### C4 level 3: the parts inside the Chabi server

[![The REST, GraphQL and gRPC APIs use the access gate, which uses the rate limiter and the identity service. The identity service uses security tools, JWT, the mailer and the store interface. SQL, MongoDB and memory stores implement that interface.](diagrams/c4-components.drawio.svg)](diagrams/c4-components.drawio.svg)

C4 level 4 shows the code. Read it [in the C4 model](c4-model.md#level-4-code) if you plan
to change Chabi.

### HLD: the job of each layer

Each layer has one main job:

[![A request enters through REST, GraphQL or gRPC. If the caller must be checked, it goes through the access layer first. The service layer makes every decision, and uses storage, email and security tools.](diagrams/hld-layers.drawio.svg)](diagrams/hld-layers.drawio.svg)

**REST, GraphQL and gRPC share the same access and service layers.** The access layer
checks who is calling and which tenant they may manage. The service layer contains the
rules for sign-in, sessions, tokens and roles. The rules are not written again for each
API.

The LLD explains how the parts work in detail. The password, MFA code, refresh, session
and table pictures in this guide are simpler versions of its diagrams.

## 9. Running several servers

With one server, sign-ins stop when that server stops. With several, the others can keep
working:

[![Clients connect through a load balancer to two Chabi instances. Both use PostgreSQL through an optional PgBouncer, the same signing keys, and Redis if it is enabled.](diagrams/production-deployment.drawio.svg)](diagrams/production-deployment.drawio.svg)

- **Any instance can handle almost any request,** because sessions are in the database.
  The exception is an unfinished [legacy sign-in](../legacy-tutorial-api.md), which is
  kept in one instance's memory.
- **Every instance needs the same signing keys and important settings,** including
  `CHABI_MFA_KEY` if you use MFA.
- **The database is still shared.** Several Chabi servers do not help if it stops, so it
  needs its own backups and plan for failures.
- **Without Redis, each instance counts rate limits separately.**

This picture uses PostgreSQL. MySQL and MongoDB also work with several instances, but
SQLite is for a single server. Read [deployment](../deployment.md) and the
[checklist](system-design.md#9-before-you-go-live) before going live.

## 10. Where to go next

| You want to | Read |
|---|---|
| Try Chabi on your computer | [Getting started](../getting-started.md) |
| Add sign-in to an app | [Authentication](../authentication.md) and the [examples](../../examples/README.md) |
| Follow everything from start to finish | [System design](system-design.md) |
| Zoom in, search and follow connections | [Interactive diagrams](archify/README.md) |
| See more structure diagrams | [C4 model](c4-model.md) |
| Know why it is designed this way | [High-level design](hld.md) |
| Change the code | [Low-level design](lld.md) and [code layout](../architecture.md) |
| Run it for real users | [Deployment](../deployment.md) and [security](../security.md) |
| Edit these pictures | [Editing the diagrams](README.md#editing-the-diagrams) |
