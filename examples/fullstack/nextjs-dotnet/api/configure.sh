#!/usr/bin/env bash
# Writes examples/fullstack/nextjs-dotnet/api/.env for the .NET backend from the settings
# examples/setup.sh wrote to examples/.env, and adds the "writer" role to the tenant.
# To configure by hand instead, copy .env.example to .env and fill it in.
# Uses the shared helpers in examples/fullstack/contract/lib.sh. Needs bash.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
envfile="$here/../../../.env"
[ -f "$envfile" ] || { echo "error: $envfile not found; run examples/setup.sh first" >&2; exit 1; }
# shellcheck disable=SC1090
set -a; . "$envfile"; set +a
# shellcheck source=../../contract/lib.sh
. "$here/../../contract/lib.sh"

chabi_writer_role

# /api accepts tokens of this application and, when setup.sh made one, of the public
# (PKCE) application that mobile apps and the Bearer checks use.
audiences="$CHABI_CLIENT_ID"
[ -n "${CHABI_PKCE_CLIENT_ID:-}" ] && audiences="$audiences,$CHABI_PKCE_CLIENT_ID"

# Keep an existing session secret so signed-in browsers stay signed in.
secret="$(keep_or_new_secret "$here/.env")"

write_env "$here/.env" \
  "CHABI_URL=$CHABI_URL" \
  "CHABI_ISSUER=${CHABI_ISSUER:-$CHABI_URL}" \
  "CHABI_ACCESS_TOKEN_ALG=${CHABI_ACCESS_TOKEN_ALG:-RS512}" \
  "CHABI_CLIENT_ID=$CHABI_CLIENT_ID" \
  "CHABI_CLIENT_SECRET=$CHABI_CLIENT_SECRET" \
  "CHABI_TRANSPORT=${CHABI_TRANSPORT:-rest}" \
  "CHABI_GRPC_TARGET=${CHABI_GRPC_TARGET:-127.0.0.1:9090}" \
  "API_AUDIENCES=$audiences" \
  "APP_ORIGIN=http://localhost:3002" \
  "SESSION_SECRET=$secret" \
  "SESSION_COOKIE=chabi-nextjs-dotnet" \
  "LISTEN_ADDR=127.0.0.1:9022" \
  "TRUST_PROXY_HEADERS=false"
echo "wrote $here/.env"
