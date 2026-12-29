#!/usr/bin/env bash
# Configures the angular-go backend from the settings examples/setup.sh wrote to
# examples/.env: makes sure the tenant has the "writer" role and writes
# api/.env (this directory), keeping an existing SESSION_SECRET so signed-in
# browsers stay signed in. To configure by hand instead, copy .env.example to
# .env and fill it in.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../contract/lib.sh
. "$here/../../contract/lib.sh"
# The settings examples/setup.sh wrote, if lib.sh has not loaded them.
envfile="$here/../../../.env"
if [ -z "${CHABI_CLIENT_ID:-}" ]; then
  [ -f "$envfile" ] || { echo "error: $envfile not found; run examples/setup.sh first" >&2; exit 1; }
  # shellcheck disable=SC1090
  set -a; . "$envfile"; set +a
fi
# /api accepts tokens of this application and, when setup.sh made one, of the
# public (PKCE) application that mobile apps and the Bearer checks use.
audiences="$CHABI_CLIENT_ID${CHABI_PKCE_CLIENT_ID:+,$CHABI_PKCE_CLIENT_ID}"

chabi_writer_role
secret="$(keep_or_new_secret "$here/.env")"

write_env "$here/.env" \
  "CHABI_URL=$CHABI_URL" \
  "CHABI_ISSUER=${CHABI_ISSUER:-$CHABI_URL}" \
  "CHABI_ACCESS_TOKEN_ALG=${CHABI_ACCESS_TOKEN_ALG:-RS512}" \
  "CHABI_CLIENT_ID=$CHABI_CLIENT_ID" \
  "CHABI_CLIENT_SECRET=$CHABI_CLIENT_SECRET" \
  "CHABI_TRANSPORT=${CHABI_TRANSPORT:-rest}" \
  "API_AUDIENCES=$audiences" \
  "LISTEN_ADDR=127.0.0.1:3005" \
  "APP_ORIGIN=http://localhost:3005" \
  "SESSION_COOKIE=chabi-angular-go" \
  "SESSION_SECRET=$secret"
echo "wrote $here/.env"
