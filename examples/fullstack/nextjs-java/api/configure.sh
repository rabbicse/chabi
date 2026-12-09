#!/usr/bin/env bash
# Writes .env next to this script for the Java backend of the Next.js + Java
# stack, from the settings examples/setup.sh wrote to examples/.env, and adds
# the "writer" role to the tenant. Uses the shared helpers of
# examples/fullstack/contract/lib.sh. To configure by hand instead, copy
# .env.example to .env and fill it in.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
envfile="$here/../../../.env"
[ -f "$envfile" ] || { echo "error: $envfile not found; run examples/setup.sh first" >&2; exit 1; }
# shellcheck disable=SC1090,SC1091
set -a; . "$envfile"; set +a
# shellcheck disable=SC1091
. "$here/../../contract/lib.sh"

chabi_writer_role

# The /api surface accepts tokens of the BFF's own application and of the
# public (PKCE) application mobile apps and the checks sign in with.
audiences="$CHABI_CLIENT_ID"
[ -n "${CHABI_PKCE_CLIENT_ID:-}" ] && audiences="$audiences,$CHABI_PKCE_CLIENT_ID"

# The session secret survives a re-run, so signed-in browsers stay signed in.
secret="$(keep_or_new_secret "$here/.env")"

write_env "$here/.env" \
  CHABI_URL="$CHABI_URL" \
  CHABI_ISSUER="${CHABI_ISSUER:-$CHABI_URL}" \
  CHABI_ACCESS_TOKEN_ALG="${CHABI_ACCESS_TOKEN_ALG:-RS512}" \
  CHABI_CLIENT_ID="$CHABI_CLIENT_ID" \
  CHABI_CLIENT_SECRET="$CHABI_CLIENT_SECRET" \
  CHABI_TRANSPORT="${CHABI_TRANSPORT:-rest}" \
  API_AUDIENCES="$audiences" \
  APP_ORIGIN=http://localhost:3001 \
  SESSION_SECRET="$secret" \
  SESSION_COOKIE=chabi-nextjs-java \
  LISTEN_ADDR=127.0.0.1:9021 \
  TRUST_PROXY_HEADERS=false
echo "wrote $here/.env"
