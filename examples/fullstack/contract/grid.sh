#!/usr/bin/env bash
# The whole grid: every stack on each transport stacks.json lists for it, each with the shared checks (verify.py) and
# the shared browser suite (e2e/contract.spec.ts), then a summary table.
#
#   grid.sh                      all seven stacks, each on the transports stacks.json lists for it
#   grid.sh vite-go go-htmx      only these stacks
#   TRANSPORTS="rest grpc" grid.sh vite-go
#
# Run it in a throwaway container with the stacks built (it starts servers through
# run-stack.sh and writes .env files). GRID_SKIP_BROWSER=1 skips the browser suite,
# GRID_SKIP_SLOW=1 passes --skip-slow to verify.py. Exits 1 when any run failed.
set -uo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
transports="${TRANSPORTS:-rest graphql grpc}"
if [ $# -gt 0 ]; then stacks=("$@"); else
  mapfile -t stacks < <(python3 -c 'import json,sys; [print(s["name"]) for s in json.load(open(sys.argv[1]))]' "$here/stacks.json")
fi

results=() failed=0 notrun=0
field() { python3 -c 'import json,sys
for s in json.load(open(sys.argv[1])):
    if s["name"] == sys.argv[2]:
        v = s.get(sys.argv[3], ["rest", "graphql", "grpc"] if sys.argv[3] == "transports" else "")
        print(" ".join(v) if isinstance(v, list) else v)' "$here/stacks.json" "$1" "$2"; }

for stack in "${stacks[@]}"; do
  origin="$(field "$stack" origin)"
  health="$(field "$stack" health)"
  base="${health%/bff/info}"
  for t in $transports; do
    v="skip" b="skip"
    echo "=== $stack / $t"
    if ! case " $(field "$stack" transports) " in *" $t "*) true ;; *) false ;; esac; then
      echo "=== $stack / $t: not supported (n/a)"
      results+=("$(printf '%-15s %-8s %-8s %-8s' "$stack" "$t" n/a n/a)")
      continue
    fi
    if [ ! -d "$root/examples/fullstack/$stack" ]; then
      echo "=== $stack / $t: NOT RUN, folder missing" >&2
      results+=("$(printf '%-15s %-8s %-8s %-8s' "$stack" "$t" "NOT RUN" "folder missing")")
      notrun=$((notrun + 1))
      continue
    fi
    if "$here/run-stack.sh" "$stack" "$t"; then
      slow=(); [ "${GRID_SKIP_SLOW:-0}" = 1 ] && slow=(--skip-slow)
      if python3 -I "$here/verify.py" --base "$base" --stack "$stack" --transport "$t" --origin "$origin" \
           --witness "http://127.0.0.1:8090" ${slow[@]+"${slow[@]}"}; then v=ok; else v=FAIL; fi
      if [ "${GRID_SKIP_BROWSER:-0}" != 1 ]; then
        # A missing suite is a failure: a skip must never pass. E2E_SPEC is needed because
        # playwright.config.ts matches only fullstack.spec.ts without it.
        spec="${GRID_SPEC:-$root/examples/fullstack/e2e/contract.spec.ts}"
        if [ ! -f "$spec" ]; then echo "error: $spec is missing" >&2; b=FAIL
        elif (cd "$root/examples/fullstack/e2e" && E2E_SPEC=contract.spec.ts E2E_STACK="$stack" E2E_BASE_URL="$origin" E2E_TRANSPORT="$t" \
              npx playwright test contract.spec.ts); then b=ok; else b=FAIL; fi
      fi
    else
      v=FAIL b=FAIL
    fi
    "$here/run-stack.sh" stop > /dev/null 2>&1
    [ "$v" = FAIL ] || [ "$b" = FAIL ] && failed=1
    results+=("$(printf '%-15s %-8s %-8s %-8s' "$stack" "$t" "$v" "$b")")
  done
done

echo
printf '%-15s %-8s %-8s %-8s\n' stack transport verify browser
printf '%s\n' "${results[@]}"
[ "$notrun" -eq 0 ] || echo "WARNING: $notrun run(s) NOT RUN because the stack folder is missing; they are not passes"
exit "$failed"
