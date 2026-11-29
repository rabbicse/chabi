# iOS app (Swift, SwiftUI)

A small native app that creates an account, signs in, shows the user's profile and
signs out, with its own screens. It has no third-party dependencies.

It signs in with the **authorization code flow with PKCE** as a **public** application.
There is no client secret, because anything shipped inside an app can be extracted
from it.

## Prerequisites

- Xcode 26 or newer with an iOS simulator (the app supports iOS 17 and newer)
- A running Chabi, prepared with `examples/setup.sh`

## Configure and run

From the repository root:

```sh
cp examples/swift/ios/Chabi.example.plist examples/swift/ios/ChabiDemo/Chabi.plist
grep CHABI_PKCE_CLIENT_ID examples/.env    # put this value in Chabi.plist as CHABI_CLIENT_ID
open examples/swift/ios/ChabiDemo.xcodeproj
```

Choose a simulator and press Run. To use a real device, choose your development team
under Signing & Capabilities, and use a Chabi that the device can reach over `https`.

| Key in `Chabi.plist` | Meaning |
|---|---|
| `CHABI_URL` | Where the app reaches Chabi. Must be `https`, except for `localhost`. |
| `CHABI_ISSUER` | Chabi's own `CHABI_ISSUER`. Sign-in fails if they differ. |
| `CHABI_CLIENT_ID` | Client ID of the **public** application. Never use the confidential one. |
| `CHABI_REDIRECT_URI` | Must equal a registered `redirect_uris` entry. Chabi never visits it. |

## Test

The sign-in code is a Swift package, so its tests run on a Mac without a simulator:

```sh
cd examples/swift/ios/ChabiAuth
swift test

# also sign in to the running Chabi (creates a user)
(set -a; . ../../../.env; set +a; CHABI_LIVE_TEST=1 swift test)
```

The tests do not cover the screens or the Keychain.

## How it works

| File | What it does |
|---|---|
| `ChabiAuth/…/ChabiAPI.swift` | The HTTP calls: PKCE sign-in, refresh, profile, sign-out |
| `ChabiAuth/…/AuthSession.swift` | Owns the tokens; runs one refresh at a time |
| `ChabiAuth/…/RefreshTokenStore.swift` | Keychain storage |
| `ChabiDemo/` | SwiftUI screens and error messages |

- **The refresh token is in the Keychain**, readable only while the device is unlocked,
  and never synced or moved to another device. The access token stays in memory.
- **Only one refresh runs at a time.** Refresh tokens work once, and Chabi revokes the
  session if one is used twice. Create only one `AuthSession` in your app.
- **`invalid_grant` ends the session; a network error does not.** If the connection
  drops after Chabi accepts a refresh but before the app gets the answer, the app still
  has the old token. Its next refresh is refused, and the user has to sign in again.
- **Sign-out always clears the device**, even offline. If Chabi could not be reached,
  the session stays valid on the server until it expires or is revoked there.
- **Redirects are refused**, and plain HTTP works only for `localhost`.

Roles and permissions are shown for information only. Hiding a button is not access
control: your API must verify the access token and check permissions itself. See
[Verifying a token correctly](../../README.md#verifying-a-token-correctly), and use the
**public** client ID as the expected audience.

## Troubleshooting

| What you see | Cause |
|---|---|
| "Not configured" | `ChabiDemo/Chabi.plist` is missing, has no client ID, or uses `http` for a remote server. |
| "The sign-in response did not match" | `CHABI_ISSUER` is not the issuer Chabi uses, or the response was not what the app expected. |
| `invalid_redirect_uri` | `CHABI_REDIRECT_URI` must match a registered value exactly. |
| `invalid_client` | The client ID is wrong, or belongs to the confidential application. |
