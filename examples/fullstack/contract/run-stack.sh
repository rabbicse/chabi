#!/usr/bin/env bash
# Starts Chabi and one full-stack example for the shared checks.
#
#   run-stack.sh STACK TRANSPORT     STACK is a name in stacks.json, TRANSPORT rest|graphql|grpc
#   run-stack.sh chabi-only          just Chabi, set up with examples/setup.sh
#   run-stack.sh stop                stops what the last start began
#   RUN_STACK_DRY=1 run-stack.sh STACK TRANSPORT   prints the parsed stacks.json entry, starts nothing
#
# Meant for a throwaway container or CI runner: it writes examples/.env and the stack's own
# .env files, and starts servers. Everything binds to 127.0.0.1:
#
#   Chabi   HTTP 8080 (memory store), gRPC 9090, a throwaway MFA key and admin key,
#           raised rate limits, its log discarded (its log mailer prints live tokens)
#   witness 8090, in the given mode; the backend's CHABI_URL points at it while its
#           CHABI_ISSUER stays Chabi's own issuer. The witness also forwards TCP from 8091 to
#           Chabi's gRPC port, counting connections and bytes; the backend's
#           CHABI_GRPC_TARGET is 8091 in every mode (a REST or GraphQL run that dials gRPC
#           shows up as a connection). TRUST_PROXY_HEADERS is false for the backend.
#           Residual limit: a backend that reaches Chabi's HTTP port directly by its own
#           issuer URL (not CHABI_URL) is not seen by the witness.
#   stack   the commands of stacks.json (build the stack first; see its README)
#
# The backend also gets API_AUDIENCES with the confidential and the public application, so
# verify.py can use a public client's token on /api. Prints the PIDs, and keeps them in
# $RUN_STACK_DIR/pids (default ${TMPDIR:-/tmp}/chabi-run-stack).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
state="${RUN_STACK_DIR:-${TMPDIR:-/tmp}/chabi-run-stack}"
chabi_http="127.0.0.1:8080"
chabi_grpc="127.0.0.1:9090"
witness_addr="127.0.0.1:8090"
grpc_proxy="127.0.0.1:8091" # the witness's counting forwarder in front of Chabi's gRPC port

# Each part runs in its own process group (spawn below), so stopping it stops everything it
# started: next-server under npm, the server under go run, mvnw or dotnet run. The pids file
# holds this boot's ID, then "name pid start-time" per part; a group is signalled only while
# its leader is the process that was started (same start time), or, once the leader has
# gone, only in the same boot (the kernel does not reuse a PID still in use as a group ID).
boot_id() { cat /proc/sys/kernel/random/boot_id 2>/dev/null || sysctl -n kern.boottime 2>/dev/null || echo unknown; }
started_at() { ps -o lstart= -p "$1" 2>/dev/null | sed 's/^ *//; s/ *$//'; }
group_alive() { [ -n "$(ps -A -o pgid= 2>/dev/null | awk -v g="$1" '$1 == g' | head -1)" ]; }
ours() { # pid start-time: the group is still the one this script started
  local now; now="$(started_at "$1")"
  if [ -n "$now" ]; then [ "$now" = "$2" ]; else group_alive "$1"; fi
}
stop_all() {
  [ -f "$state/pids" ] || { echo "nothing to stop"; return 0; }
  local first name pid started groups=() g i
  first="$(head -1 "$state/pids")"
  if [ "$first" = "boot $(boot_id)" ]; then
    while read -r name pid started; do
      [ "$name" != boot ] && [ -n "${pid:-}" ] || continue
      ours "$pid" "$started" && groups+=("$pid")
    done < "$state/pids"
  else
    echo "the pids file is from another boot: nothing signalled" >&2
  fi
  for g in ${groups[@]+"${groups[@]}"}; do kill -TERM -- "-$g" 2>/dev/null || true; done
  for i in $(seq 1 50); do
    local left=0
    for g in ${groups[@]+"${groups[@]}"}; do group_alive "$g" && left=1; done
    [ $left = 0 ] && break
    sleep 0.2
  done
  for g in ${groups[@]+"${groups[@]}"}; do group_alive "$g" && kill -KILL -- "-$g" 2>/dev/null || true; done
  rm -f "$state/pids"
  echo "stopped"
}

usage() { sed -n '2,6p' "$0" >&2; exit 2; }
[ $# -ge 1 ] || usage
if [ "$1" = stop ]; then stop_all; exit 0; fi

if [ "$(uname -s)" = Darwin ] && [ "${RUN_STACK_ALLOW_LOCAL:-}" != 1 ] && [ "${RUN_STACK_DRY:-0}" != 1 ]; then
  echo "error: run-stack.sh starts servers and writes .env files; run it in a throwaway container (RUN_STACK_ALLOW_LOCAL=1 overrides)" >&2
  exit 1
fi

stack="$1" transport="${2:-}"
if [ "$stack" != chabi-only ]; then
  case "$transport" in rest|graphql|grpc) ;; *) usage ;; esac
  entry="$(python3 - "$here/stacks.json" "$stack" <<'PY'
import json, sys
for s in json.load(open(sys.argv[1])):
    if s["name"] == sys.argv[2]:
        web = s["start"]["web"] or ""
        # Without a web part the api is the whole stack: check the api port, not the web port.
        print(s["health"] if web else s["api_health"]); print(s["api_health"]); print(s["start"]["api"]); print(web)
        print(s.get("configure", "api/configure.sh")); print(",".join(s.get("transports", ["rest", "graphql", "grpc"]))); break
else:
    sys.exit("unknown stack " + sys.argv[2])
PY
)" || exit 1
  # The third line is empty for stacks without a web command: read returns 1 at the end of
  # input, which must not stop the script.
  { read -r health || true; read -r api_health || true; read -r start_api || true; read -r start_web || true; read -r configure || true; read -r transports || true; } <<< "$entry"
  case ",$transports," in *",$transport,"*) ;; *) echo "error: $stack supports only: ${transports//,/ } (not $transport)" >&2; exit 1 ;; esac
  stackdir="$root/examples/fullstack/$stack"
  if [ "${RUN_STACK_DRY:-0}" = 1 ]; then
    # Prints what would be started and starts nothing (the script's test uses it).
    printf 'stack=%s\ntransport=%s\nhealth=%s\napi_health=%s\nconfigure=%s\napi=%s\nweb=%s\ngrpc_target=%s\ntrust_proxy_headers=false\n' \
      "$stack" "$transport" "$health" "$api_health" "$configure" "$start_api" "$start_web" "$grpc_proxy"
    exit 0
  fi
  [ -d "$stackdir" ] || { echo "error: $stackdir does not exist yet" >&2; exit 1; }
  [ -x "$stackdir/$configure" ] || { echo "error: $stackdir/$configure is missing or not executable" >&2; exit 1; }
fi

if [ -f "$state/pids" ]; then echo "error: $state/pids exists: run '$0 stop' first" >&2; exit 1; fi
# A port that already answers would make wait_for succeed against an old server.
port_of() { python3 -c 'import sys, urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).port or 80)' "$1"; }
ports=(8080 9090 8090 8091)
[ "$stack" = chabi-only ] || ports+=("$(port_of "$api_health")" "$(port_of "$health")")
for p in "${ports[@]}"; do
  if (exec 3<> "/dev/tcp/127.0.0.1/$p") 2> /dev/null; then
    echo "error: something already listens on 127.0.0.1:$p (an earlier run still going?)" >&2; exit 1
  fi
done
mkdir -p "$state"; chmod 700 "$state"
rm -rf "$state/keys"
: > "$state/pids"; chmod 600 "$state/pids"
echo "boot $(boot_id)" > "$state/pids"
fail() { echo "error: $*" >&2; stop_all >&2; exit 1; }
remember() { echo "$1 $2 $(started_at "$2")" >> "$state/pids"; }
# spawn CMD...: runs CMD in the background as the leader of a new session and process group
# (its PID is the group ID), so stop_all can signal everything it starts.
spawn() { python3 -c 'import os, sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' "$@" & }
pids_line() { awk '$1 != "boot" {printf "%s %s ", $1, $2}' "$state/pids"; }
wait_for() { # url seconds label
  local i
  for i in $(seq 1 "$2"); do curl -fs -o /dev/null "$1" && return 0; sleep 1; done
  fail "$3 did not become ready at $1 (see $state/*.log)"
}

bin="$root/src/bin/chabi"
[ -x "$bin" ] || make -C "$root/src" build >&2

# Secrets exist only in this script's variables and in the environment of the processes that need them.
admin_key="${CHABI_ADMIN_KEY:-$(openssl rand -hex 32)}"
mfa_key="$(openssl rand -hex 32)"

spawn env CHABI_DB_DRIVER=memory CHABI_HTTP_ADDR="$chabi_http" CHABI_ISSUER="http://$chabi_http" \
    CHABI_KEYS_DIR="$state/keys" CHABI_ADMIN_KEY="$admin_key" CHABI_MFA_KEY="$mfa_key" \
    CHABI_GRPC_ADDR="$chabi_grpc" CHABI_TRUST_PROXY_HEADERS=true \
    CHABI_RATE_LIMIT_PER_MINUTE=100000 CHABI_RATE_LIMIT_BURST=10000 \
    "$bin" serve > /dev/null 2>&1
remember chabi $!
wait_for "http://$chabi_http/readyz" 60 Chabi

env CHABI_URL="http://$chabi_http" CHABI_ADMIN_KEY="$admin_key" "$root/examples/setup.sh" > /dev/null \
  || fail "examples/setup.sh failed"

if [ "$stack" = chabi-only ]; then
  echo "PIDS $(pids_line)"
  exit 0
fi

(cd "$stackdir/$(dirname "$configure")" && "./$(basename "$configure")" > /dev/null) || fail "$stack/configure.sh failed"

spawn python3 "$here/witness.py" --listen "$witness_addr" --upstream "http://$chabi_http" --mode "$transport" \
  --grpc-listen "$grpc_proxy" --grpc-upstream "$chabi_grpc"
remember witness $!
wait_for_witness() { local i; for i in $(seq 1 20); do curl -fs "http://$witness_addr/_witness" > /dev/null && return 0; sleep 0.5; done; return 1; }
wait_for_witness || fail "the witness did not start"

client_id="$(sed -n 's/^CHABI_CLIENT_ID=//p' "$root/examples/.env")"
pkce_id="$(sed -n 's/^CHABI_PKCE_CLIENT_ID=//p' "$root/examples/.env")"
backend_env=(CHABI_URL="http://$witness_addr" CHABI_ISSUER="http://$chabi_http" CHABI_TRANSPORT="$transport"
             CHABI_GRPC_TARGET="$grpc_proxy" API_AUDIENCES="$client_id,$pkce_id" TRUST_PROXY_HEADERS=false)

(cd "$stackdir" && spawn env "${backend_env[@]}" bash -c "$start_api" > "$state/api.log" 2>&1; echo $! > "$state/last")
remember api "$(cat "$state/last")"
if [ -n "$start_web" ]; then
  (cd "$stackdir" && spawn env "${backend_env[@]}" bash -c "$start_web" > "$state/web.log" 2>&1; echo $! > "$state/last")
  remember web "$(cat "$state/last")"
fi
wait_for "$api_health" 180 "$stack api"
[ "$health" = "$api_health" ] || wait_for "$health" 180 "$stack web"

echo "PIDS $(pids_line)"
echo "READY $stack $transport $health"
