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
ENV
echo "wrote $here/api/.env and $here/web/.env"
