#!/usr/bin/env bash
# Configures the nextjs-python backend from the settings examples/setup.sh wrote to
# examples/.env (loaded by the shared contract/lib.sh): adds the "writer" role to the
# tenant and writes api/.env, which follows .env.example next to this script.
# SESSION_SECRET is kept across runs, so signed-in browsers stay signed in.
# CHABI_TRANSPORT in the environment (rest, graphql or grpc) is written too; the
# environment still wins over api/.env when the backend starts.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../../contract/lib.sh
. "$here/../../contract/lib.sh"
load_examples_env

: "${CHABI_URL:?CHABI_URL is not set: run examples/setup.sh first}"
: "${CHABI_CLIENT_ID:?CHABI_CLIENT_ID is not set: run examples/setup.sh first}"
: "${CHABI_CLIENT_SECRET:?CHABI_CLIENT_SECRET is not set: run examples/setup.sh first}"

chabi_writer_role

envfile="$here/.env"
secret="$(keep_or_new_secret "$envfile")"
write_env "$envfile" \
  "CHABI_URL=$CHABI_URL" \
  "CHABI_ISSUER=${CHABI_ISSUER:-$CHABI_URL}" \
  "CHABI_CLIENT_ID=$CHABI_CLIENT_ID" \
  "CHABI_CLIENT_SECRET=$CHABI_CLIENT_SECRET" \
  "CHABI_TRANSPORT=${CHABI_TRANSPORT:-rest}" \
  "CHABI_GRPC_TARGET=${CHABI_GRPC_TARGET:-127.0.0.1:9090}" \
  "API_AUDIENCES=${API_AUDIENCES:-$CHABI_CLIENT_ID${CHABI_PKCE_CLIENT_ID:+,$CHABI_PKCE_CLIENT_ID}}" \
  "APP_ORIGIN=http://localhost:3003" \
  "SESSION_SECRET=$secret" \
  "SESSION_COOKIE=chabi-nextjs-python" \
  "LISTEN_ADDR=127.0.0.1:9023" \
  "TRUST_PROXY_HEADERS=false"
echo "wrote $envfile"
