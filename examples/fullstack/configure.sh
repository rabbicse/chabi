#!/usr/bin/env bash
# Configures the full-stack example from the settings examples/setup.sh wrote
# to examples/.env: adds a "writer" role to the tenant and writes
#   examples/fullstack/api/.env for the Go API
#   examples/fullstack/web/.env for the Next.js server
# Both follow the .env.example next to them; to configure the apps by hand
# instead, copy each .env.example to .env and fill it in.
# Needs bash, curl and openssl.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
envfile="$here/../.env"
[ -f "$envfile" ] || { echo "error: $envfile not found; run examples/setup.sh first" >&2; exit 1; }
# shellcheck disable=SC1090
set -a; . "$envfile"; set +a

field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

# A role between reader and editor: may write notes and delete their own.
status="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$KEYORA_URL/api/v1/tenants/$KEYORA_TENANT_ID/roles" \
  -H "Authorization: Bearer $KEYORA_ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"writer","description":"Write notes, delete own","permissions":["notes:read","notes:write"]}')"
case "$status" in
  201) echo "created the writer role" ;;
  409) echo "the writer role already exists" ;;
  *) echo "error: creating the writer role returned $status" >&2; exit 1 ;;
esac

umask 077 # both files hold the client secret
cat > "$here/api/.env" <<ENV
KEYORA_URL=$KEYORA_URL
KEYORA_ISSUER=$KEYORA_ISSUER
KEYORA_CLIENT_ID=$KEYORA_CLIENT_ID
API_ADDR=127.0.0.1:9020
ENV

secret="$(openssl rand -base64 32)"
if [ -f "$here/web/.env" ]; then
  # Keep the existing session secret so signed-in browsers stay signed in.
  old="$(sed -n 's/^SESSION_SECRET=//p' "$here/web/.env")"
  [ -n "$old" ] && secret="$old"
fi
cat > "$here/web/.env" <<ENV
KEYORA_URL=$KEYORA_URL
KEYORA_CLIENT_ID=$KEYORA_CLIENT_ID
KEYORA_CLIENT_SECRET=$KEYORA_CLIENT_SECRET
API_URL=http://127.0.0.1:9020
APP_ORIGIN=${APP_ORIGIN:-http://localhost:3000}
SESSION_SECRET=$secret
ENV
echo "wrote $here/api/.env and $here/web/.env"
