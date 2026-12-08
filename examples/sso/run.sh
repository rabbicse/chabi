#!/usr/bin/env bash
# Builds and runs the single sign-on example: the sign-in app on
# https://localhost:4000, App A on :4001 and App B on :4002. Needs Go and the
# examples/sso/.env that configure.sh wrote. Stops all three on exit.
#
# Not ready: single sign-on is still being built and has not been
# independently reviewed.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[ -f "$here/.env" ] || { echo "error: $here/.env not found; run examples/sso/configure.sh first" >&2; exit 1; }
# shellcheck disable=SC1091
set -a; . "$here/.env"; set +a

bin="$(mktemp -d)"
pids=()
cleanup() {
  trap - EXIT INT TERM
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$bin"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(cd "$here" && go build -o "$bin/signin" ./signin && go build -o "$bin/webapp" ./webapp)

"$bin/signin" &
pids+=($!)

start_app() { # name port cookie client-id client-secret other-port
  APP_NAME="$1" APP_ADDR=":$2" APP_ORIGIN="https://localhost:$2" APP_COOKIE="$3" \
    APP_CLIENT_ID="$4" APP_CLIENT_SECRET="$5" OTHER_APP_URL="https://localhost:$6" \
    SIGNIN_URL="https://localhost:4000" "$bin/webapp" &
  pids+=($!)
}
start_app "App A" 4001 "$APP_A_COOKIE" "$APP_A_CLIENT_ID" "$APP_A_CLIENT_SECRET" 4002
start_app "App B" 4002 "$APP_B_COOKIE" "$APP_B_CLIENT_ID" "$APP_B_CLIENT_SECRET" 4001

for port in 4000 4001 4002; do
  ok=""
  for _ in $(seq 1 60); do
    if curl -ksf "https://localhost:$port/" >/dev/null 2>&1; then ok=1; break; fi
    for pid in "${pids[@]}"; do
      kill -0 "$pid" 2>/dev/null || { echo "error: a program exited before https://localhost:$port/ was ready" >&2; exit 1; }
    done
    sleep 0.5
  done
  [ -n "$ok" ] || { echo "error: https://localhost:$port/ did not come up" >&2; exit 1; }
done

cat <<MSG
Ready (not ready for production: single sign-on is still being built).
  Sign-in app  https://localhost:4000
  App A        https://localhost:4001
  App B        https://localhost:4002
The certificate is self-signed: accept the browser warning for each address.
Press Ctrl-C to stop.
MSG
wait
