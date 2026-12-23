#!/usr/bin/env bash
# Configures the whole Next.js + Python stack: the backend (api/configure.sh writes api/.env
# from the settings examples/setup.sh wrote to examples/.env) and the web (web/.env, which
# holds no secret). Run it before starting either. To configure by hand instead, copy
# api/.env.example and web/.env.example to .env files and fill them in.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../contract/lib.sh
. "$here/../contract/lib.sh"

"$here/api/configure.sh"

# The web only needs to know where the backend listens and which origin browsers use.
write_env "$here/web/.env" \
  "BFF_URL=http://127.0.0.1:9023" \
  "APP_ORIGIN=http://localhost:3003"
echo "wrote $here/web/.env"
