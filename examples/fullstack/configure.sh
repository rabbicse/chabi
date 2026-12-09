#!/usr/bin/env bash
# Configures the full-stack example from the settings examples/setup.sh wrote
# to examples/.env: adds a "writer" role to the tenant and writes
#   examples/fullstack/api/.env for the Go API
#   examples/fullstack/web/.env for the Next.js server
# Both follow the .env.example next to them; to configure the apps by hand
# instead, copy each .env.example to .env and fill it in.
# It also turns on security keys (WebAuthn) for the application.
# Needs bash, curl and openssl.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
envfile="$here/../.env"
[ -f "$envfile" ] || { echo "error: $envfile not found; run examples/setup.sh first" >&2; exit 1; }
# shellcheck disable=SC1090
set -a; . "$envfile"; set +a

T="$CHABI_URL/api/v1/tenants/$CHABI_TENANT_ID"
auth=(-H "Authorization: Bearer $CHABI_ADMIN_KEY")

field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

# A role between reader and editor: may write notes and delete their own.
status="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$CHABI_URL/api/v1/tenants/$CHABI_TENANT_ID/roles" \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"writer","description":"Write notes, delete own","permissions":["notes:read","notes:write"]}')"
case "$status" in
  201) echo "created the writer role" ;;
  409) echo "the writer role already exists" ;;
  *) echo "error: creating the writer role returned $status" >&2; exit 1 ;;
esac

# Security keys (WebAuthn) as a second factor. An application uses them only
# when it has a relying party ID and the origins its pages are served from; the
# browser tests and the web app's Security page need them. Production values
# are your domain and your https origin. Needs the application's id, which the
# settings file does not hold: find it by client ID.
app_id="$(curl -sS "${auth[@]}" "$T/applications?limit=100" | tr '{' '\n' |
  sed -n "s/.*\"id\":\"\([^\"]*\)\".*\"client_id\":\"$CHABI_CLIENT_ID\".*/\1/p" | head -n 1)"
[ -n "$app_id" ] || { echo "error: no application with client ID $CHABI_CLIENT_ID" >&2; exit 1; }
status="$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$T/applications/$app_id" "${auth[@]}" \
  -H "Content-Type: application/json" \
  -d '{"webauthn_rp_id":"localhost","webauthn_origins":["http://localhost:3000"]}')"
[ "$status" = 200 ] || { echo "error: turning on security keys for the application returned $status" >&2; exit 1; }
echo "turned on security keys for the application (relying party localhost, origin http://localhost:3000)"

# Sign in with Google (new, not independently reviewed). Only when Chabi has a
# social key: CHABI_SOCIAL_KEY must have been set on the server, and is set in
# this script's environment to say so. The application gets the callback URL
# registered, and the tenant gets a Google provider with PLACEHOLDER
# credentials: they let the sign-in start and reach Google's address, nothing
# more. A real sign-in needs a client ID and secret from the Google Cloud
# Console (see the README). The existing redirect URI is kept.
social=""
if [ -n "${CHABI_SOCIAL_KEY:-}" ]; then
  app_origin="${APP_ORIGIN:-http://localhost:3000}"
  uris="\"$app_origin/auth/callback\""
  [ -n "${CHABI_VERIFY_REDIRECT_URI:-}" ] && uris="\"$CHABI_VERIFY_REDIRECT_URI\",$uris"
  status="$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$T/applications/$app_id" "${auth[@]}" \
    -H "Content-Type: application/json" -d "{\"redirect_uris\":[$uris]}")"
  [ "$status" = 200 ] || { echo "error: registering the callback URL returned $status" >&2; exit 1; }
  status="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "$T/identity-providers/google" "${auth[@]}" \
    -H "Content-Type: application/json" \
    -d '{"client_id":"placeholder-google-client-id.apps.googleusercontent.com","client_secret":"placeholder-google-client-secret","enabled":true,"allow_sign_up":false}')"
  [ "$status" = 200 ] || { echo "error: configuring the Google provider returned $status" >&2; exit 1; }
  social="google"
  echo "registered $app_origin/auth/callback and configured Google with placeholder credentials"
fi

# OPAQUE sign-up and sign-in (experimental, not independently reviewed): offered
# only when Chabi has an OPAQUE key, which is said by CHABI_OPAQUE_KEY being set
# in this script's environment (the key itself is not written anywhere here).
opaque=false
[ -n "${CHABI_OPAQUE_KEY:-}" ] && opaque=true

# Sign-in with a passkey (new, not independently reviewed): offered only when
# Chabi was started with CHABI_PASSKEYS=true, which is said by the same
# variable, set to true, in this script's environment.
passkeys=false
[ "${CHABI_PASSKEYS:-}" = "true" ] && passkeys=true

umask 077 # both files hold the client secret
cat > "$here/api/.env" <<ENV
CHABI_URL=$CHABI_URL
CHABI_ISSUER=$CHABI_ISSUER
CHABI_CLIENT_ID=$CHABI_CLIENT_ID
API_ADDR=127.0.0.1:9020
ENV

secret="$(openssl rand -base64 32)"
if [ -f "$here/web/.env" ]; then
  # Keep the existing session secret so signed-in browsers stay signed in.
  old="$(sed -n 's/^SESSION_SECRET=//p' "$here/web/.env")"
  [ -n "$old" ] && secret="$old"
fi
cat > "$here/web/.env" <<ENV
CHABI_URL=$CHABI_URL
CHABI_CLIENT_ID=$CHABI_CLIENT_ID
CHABI_CLIENT_SECRET=$CHABI_CLIENT_SECRET
API_URL=http://127.0.0.1:9020
APP_ORIGIN=${APP_ORIGIN:-http://localhost:3000}
SESSION_SECRET=$secret
SOCIAL_PROVIDERS=$social
OPAQUE_SIGN_IN=$opaque
PASSKEY_SIGN_IN=$passkeys
ENV
echo "wrote $here/api/.env and $here/web/.env"
