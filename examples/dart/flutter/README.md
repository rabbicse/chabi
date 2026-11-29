# Flutter app (Dart, Android and iOS)

One app for Android and iOS that creates an account, signs in, shows the user's profile
and signs out, with its own screens.

It signs in with the **authorization code flow with PKCE** as a **public** application.
There is no client secret, because anything shipped inside an app can be extracted
from it.

## Prerequisites

- Flutter 3.50 or newer, plus the Android SDK or Xcode for the platform you run
- A running Chabi, prepared with `examples/setup.sh`

## Configure and run

From the repository root:

```sh
cd examples/dart/flutter
cp config.example.json config.json
grep CHABI_PKCE_CLIENT_ID ../../.env    # put this value in config.json as CHABI_CLIENT_ID
flutter pub get
flutter run --dart-define-from-file=config.json
```

On the **Android emulator**, set `CHABI_URL` to `http://10.0.2.2:8080`, the emulator's
name for your computer. Keep `CHABI_ISSUER` as it is. The iOS simulator can use
`localhost`.

| Setting | Meaning |
|---|---|
| `CHABI_URL` | Where the app reaches Chabi. Must be `https`, except for `localhost`, `127.0.0.1` and `10.0.2.2`. Android allows plain HTTP only in debug builds. |
| `CHABI_ISSUER` | Chabi's own `CHABI_ISSUER`. Sign-in fails if they differ. |
| `CHABI_CLIENT_ID` | Client ID of the **public** application. Never use the confidential one. |
| `CHABI_REDIRECT_URI` | Must equal a registered `redirect_uris` entry. Chabi never visits it. |

These values are compiled into the app, so never add a secret to `config.json`.

## Test

No emulator is needed:

```sh
flutter analyze
flutter test

# also sign in to the running Chabi (creates a user)
(set -a; . ../../.env; set +a; CHABI_LIVE_TEST=1 flutter test)
```

The tests include the main screens, but not secure storage on a device.

## How it works

| File | What it does |
|---|---|
| `lib/auth/chabi_api.dart` | The HTTP calls: PKCE sign-in, refresh, profile, sign-out |
| `lib/auth/auth_session.dart` | Owns the tokens; runs one token operation at a time |
| `lib/auth/secure_token_store.dart` | Refresh-token storage |
| `lib/auth_controller.dart`, `lib/main.dart` | State, error messages and screens |

- **The refresh token is kept by `flutter_secure_storage`**: in the Keychain on iOS
  (this device only) and encrypted with a Keystore key on Android. Android backups and
  device transfers are turned off. The access token stays in memory.
- **Only one refresh runs at a time.** Refresh tokens work once, and Chabi revokes the
  session if one is used twice. Create only one `AuthSession` in your app.
- **`invalid_grant` ends the session; a network error does not.** If the connection
  drops or times out after Chabi accepts a refresh but before the app gets the answer,
  the app still has the old token. Its next refresh is refused, and the user has to
  sign in again.
- **Sign-out always tries to clear the device first**, even offline. If Chabi could not
  be reached, the session stays valid on the server until it expires or is revoked there.
- **Redirects are refused.**

Roles and permissions are shown for information only. Hiding a button is not access
control: your API must verify the access token and check permissions itself. See
[Verifying a token correctly](../../README.md#verifying-a-token-correctly), and use the
**public** client ID as the expected audience.

Release builds on Android are signed with debug keys so that `flutter run --release`
works. Set up your own signing key and application ID before publishing an app.

## Troubleshooting

| What you see | Cause |
|---|---|
| "Not configured" | Run with `--dart-define-from-file=config.json`, and set the client ID. |
| "Could not reach Chabi" on an Android emulator | Use `http://10.0.2.2:8080`, not `localhost`, and a debug build. |
| "The sign-in response did not match" | `CHABI_ISSUER` is not the issuer Chabi uses, or the response was not what the app expected. |
| `invalid_redirect_uri` | `CHABI_REDIRECT_URI` must match a registered value exactly. |
| `invalid_client` | The client ID is wrong, or belongs to the confidential application. |
