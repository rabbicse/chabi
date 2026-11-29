# Android app (Kotlin, Jetpack Compose)

A small native app that creates an account, signs in, shows the user's profile and
signs out, with its own screens.

It signs in with the **authorization code flow with PKCE** as a **public** application.
There is no client secret, because anything shipped inside an app can be extracted
from it.

## Prerequisites

- Android Studio that supports Android Gradle plugin 9.5, with the Android SDK Platform
  37.1 (`platforms;android-37.1`). The app supports Android 8.0 (API 26) and newer.
- JDK 17 or newer for the command line
- A running Chabi, prepared with `examples/setup.sh`

## Configure and run

From the repository root:

```sh
cp examples/kotlin/android/chabi.properties.example examples/kotlin/android/chabi.properties
grep CHABI_PKCE_CLIENT_ID examples/.env    # put this value in chabi.properties as CHABI_CLIENT_ID
```

Open `examples/kotlin/android` in Android Studio and run `app` on an emulator. Or build
it from the command line:

```sh
cd examples/kotlin/android && ./gradlew :app:assembleDebug
```

| Setting | Meaning |
|---|---|
| `CHABI_URL` | Where the app reaches Chabi. Must be `https`, except for `localhost`, `127.0.0.1` and `10.0.2.2`, the emulator's name for your computer. |
| `CHABI_ISSUER` | Chabi's own `CHABI_ISSUER`, usually `http://localhost:8080` in development, even when `CHABI_URL` uses `10.0.2.2`. |
| `CHABI_CLIENT_ID` | Client ID of the **public** application. Never use the confidential one. |
| `CHABI_REDIRECT_URI` | Must equal a registered `redirect_uris` entry. Chabi never visits it. |

Plain HTTP works only in debug builds. Release builds need `https`.

## Test

The sign-in code is a separate Gradle build, so its tests need a JDK but no Android SDK:

```sh
cd examples/kotlin/android
./gradlew -p chabi-auth test

# also sign in to the running Chabi (creates a user)
(set -a; . ../../.env; set +a; CHABI_LIVE_TEST=1 ./gradlew -p chabi-auth test)
```

The tests do not cover the screens or `KeystoreTokenStore`.

## How it works

| File | What it does |
|---|---|
| `chabi-auth/…/ChabiApi.kt` | The HTTP calls: PKCE sign-in, refresh, profile, sign-out |
| `chabi-auth/…/AuthSession.kt` | Owns the tokens; runs one refresh at a time |
| `app/…/KeystoreTokenStore.kt` | Encrypted refresh-token storage |
| `app/…/AuthViewModel.kt`, `MainActivity.kt` | State, error messages and Compose screens |

- **The refresh token is encrypted with AES-256-GCM.** The key is in the Android
  Keystore and cannot be exported. Backups and device transfers are turned off. The
  access token stays in memory.
- **Only one refresh runs at a time, and closing a screen cannot cancel it.** Refresh
  tokens work once, and Chabi revokes the session if one is used twice. Create only one
  `AuthSession` in your app; here it belongs to `ChabiApp`.
- **OkHttp's connection retries are off**, because resending a refresh could use the
  same token twice. Redirects are refused too.
- **`invalid_grant` ends the session; a network error does not.** If the connection
  drops (or Android stops the app) after Chabi accepts a refresh but before the new
  token is saved, the stored token has already been used. Its next refresh is refused,
  and the user has to sign in again.
- **Sign-out always tries to clear the device first**, even offline. If Chabi could not
  be reached, the session stays valid on the server until it expires or is revoked there.

Roles and permissions are shown for information only. Hiding a button is not access
control: your API must verify the access token and check permissions itself. See
[Verifying a token correctly](../../README.md#verifying-a-token-correctly), and use the
**public** client ID as the expected audience.

## Troubleshooting

| What you see | Cause |
|---|---|
| "Not configured" | `chabi.properties` is missing, has no client ID, or uses `http` for a remote server. Build again after changing it. |
| "Could not reach Chabi" on an emulator | Use `http://10.0.2.2:8080`, not `localhost`, and a debug build. |
| "The sign-in response did not match" | `CHABI_ISSUER` is not the issuer Chabi uses, or the response was not what the app expected. |
| `invalid_redirect_uri` | `CHABI_REDIRECT_URI` must match a registered value exactly. |
| `invalid_client` | The client ID is wrong, or belongs to the confidential application. |
