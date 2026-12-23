#!/usr/bin/env bash
# Builds and starts the admin console example: Chabi (SQLite) and the console
# backend, which also serves the built web page. Stops both on Ctrl-C.
#
#   ./run.sh
#
# The first run also calls configure.sh, which prints the administrator's
# sign-in details and TOTP secret once. Settings (all optional):
#   CHABI_HTTP_ADDR  where Chabi listens (default 127.0.0.1:8080)
#   CHABI_ADMIN_KEY  Chabi's root key; default is a random one for this run,
#                    set it yourself to run configure.sh again later
#   ./run.sh stop    stops a run.sh started earlier (from another shell)
# Chabi's data, signing keys and MFA key live in .data/ (git-ignored). Needs
# Go, openssl, curl, python3 (for configure.sh), and Node.js with npm for the
# web page.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
# Run as "bash <full path>/run.sh", so that "stop" and a second run.sh can tell
# this script from any other run.sh by its full path.
[ "$0" = "$here/run.sh" ] || exec bash "$here/run.sh" "$@"
root="$(cd "$here/../.." && pwd)"
data="$here/.data"
chabi_addr="${CHABI_HTTP_ADDR:-127.0.0.1:8080}"
chabi_url="http://$chabi_addr"
pidfile="$data/run.pid"

# The pid of a run.sh of this directory that is still running, if any.
running() {
  local pid
  pid="$(cat "$pidfile" 2> /dev/null || true)"
  [ -n "$pid" ] && kill -0 "$pid" 2> /dev/null && ps -ww -p "$pid" -o args= | grep -qF "bash $here/run.sh" && echo "$pid"
  return 0
}
# Every process below a pid, children first.
descendants() {
  local child
  for child in $(pgrep -P "$1" 2> /dev/null || true); do descendants "$child"; echo "$child"; done
}

# ./run.sh stop: the running run.sh stops Chabi and the backend itself (its
# trap). Its other children (a build, npm ci, configure.sh) get TERM too, so a
# stop during startup does not wait for them to finish.
if [ "${1:-}" = stop ]; then
  pid="$(running)"
  if [ -n "$pid" ]; then
    kids="$(descendants "$pid")"
    kill -TERM "$pid"
    # shellcheck disable=SC2086 # one pid per word
    [ -z "$kids" ] || kill -TERM $kids 2> /dev/null || true
    for _ in $(seq 1 30); do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
    if kill -0 "$pid" 2> /dev/null; then echo "error: run.sh ($pid) did not stop" >&2; exit 1; fi
    echo "stopped"
  else
    echo "not running"
  fi
  rm -f "$pidfile"
  exit 0
fi

pid="$(running)"
if [ -n "$pid" ]; then echo "error: run.sh is already running here (pid $pid); use ./run.sh stop" >&2; exit 1; fi

pids=()
cleanup() {
  local pid
  for pid in "${pids[@]:-}"; do [ -n "$pid" ] && kill "$pid" 2> /dev/null || true; done
  wait 2> /dev/null || true
  [ "$(cat "$pidfile" 2> /dev/null || true)" = "$$" ] && rm -f "$pidfile"
  return 0
}
# A signal ends the script, also during startup; the EXIT trap then stops
# whatever was started.
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

# Every tool, before anything is built or started: a check that fails after
# Chabi has started would leave a database without api/.env.
for tool in go curl openssl; do
  command -v "$tool" > /dev/null || { echo "error: $tool is needed and was not found" >&2; exit 1; }
done
if [ ! -f "$here/api/.env" ] || [ ! -f "$data/chabi.db" ]; then "$here/configure.sh" --check; fi
(umask 077 && mkdir -p "$data")
echo "$$" > "$pidfile"

# The web page: build it if a build is missing and the sources exist.
if [ ! -f "$here/web/dist/index.html" ]; then
  if [ -f "$here/web/package.json" ]; then
    (cd "$here/web" && npm ci && npm run build)
  else
    echo "warning: $here/web/dist is missing and there is no web/ to build; only the /bff API will work" >&2
  fi
fi

make -C "$root/src" build > /dev/null
umask 077
mkdir -p "$data"
(cd "$here/api" && go build -o "$data/console" .)
# The MFA key must stay the same for as long as the database holds MFA secrets.
[ -s "$data/mfa.key" ] || openssl rand -hex 32 > "$data/mfa.key"
admin_key="${CHABI_ADMIN_KEY:-$(openssl rand -hex 32)}"

new_db=true
[ -f "$data/chabi.db" ] && new_db=false
if [ "$new_db" = false ] && [ ! -f "$here/api/.env" ]; then
  echo "error: $data/chabi.db exists but api/.env does not, so the console's client secret is lost (an earlier setup may have stopped halfway)." >&2
  echo "Remove $data/chabi.db (and chabi.db-shm, chabi.db-wal if present) to start over; nothing was changed." >&2
  exit 1
fi
curl -fs -o /dev/null "$chabi_url/readyz" && { echo "error: something already answers at $chabi_url" >&2; exit 1; }
# The keys are exported inside the subshell, so they are not in any argument list.
(cd "$data" && export CHABI_HTTP_ADDR="$chabi_addr" CHABI_ISSUER="$chabi_url" \
  CHABI_DB_DRIVER=sqlite CHABI_DB_DSN="$data/chabi.db" CHABI_KEYS_DIR="$data/keys" \
  CHABI_ADMIN_KEY="$admin_key" && CHABI_MFA_KEY="$(cat "$data/mfa.key")" && export CHABI_MFA_KEY && \
  exec "$root/src/bin/chabi" serve > "$data/chabi.log" 2>&1) &
pids+=("$!")
for _ in $(seq 1 60); do curl -fs -o /dev/null "$chabi_url/readyz" && break; sleep 1; done
curl -fs -o /dev/null "$chabi_url/readyz" || { echo "error: Chabi did not start; see $data/chabi.log" >&2; exit 1; }

# Setup counts as done only with both the settings and the database. A new
# database with an old api/.env would hold a client the database does not know,
# so the old file is moved aside, not reused.
if [ -f "$here/api/.env" ] && [ "$new_db" = true ]; then
  stamp="$data/env.old-$(date +%Y%m%d%H%M%S)"
  mv "$here/api/.env" "$stamp"
  echo "note: the database is new, so the old api/.env was moved to $stamp"
fi
if [ ! -f "$here/api/.env" ]; then
  CHABI_URL="$chabi_url" CHABI_ADMIN_KEY="$admin_key" "$here/configure.sh"
fi

# The backend reads api/.env itself; the root key is not passed to it.
(cd "$here/api" && exec env -u CHABI_ADMIN_KEY WEB_DIST="$here/web/dist" "$data/console") &
pids+=("$!")
origin="$(sed -n 's/^APP_ORIGIN=//p' "$here/api/.env")"
echo "Chabi: $chabi_url   console: ${origin:-http://localhost:3010}   (Ctrl-C stops both)"
wait "${pids[1]}"
