#!/usr/bin/env bash
# Usage: require-passed.sh LOG NAME...
# Exits 1 unless the `go test -v` output in LOG has a "--- PASS: NAME (" line
# for every NAME. A line may start with spaces, because subtests are indented.
# Names are plain text, not patterns. A SKIP, a FAIL, a longer name, a missing
# log and an empty log do not count as a pass. Every missing name is listed.
set -u

if [ "$#" -lt 2 ]; then
  echo "usage: require-passed.sh LOG NAME..." >&2
  exit 2
fi
log=$1
shift
if [ ! -s "$log" ]; then
  echo "require-passed: the test log is missing or empty" >&2
  exit 1
fi

status=0
for name in "$@"; do
  # The name goes in through the environment so awk reads it as plain text.
  if ! NAME="$name" awk '
    { sub(/^ +/, "") }
    index($0, "--- PASS: " ENVIRON["NAME"] " (") == 1 { found = 1 }
    END { exit !found }
  ' "$log"; then
    echo "require-passed: no PASS line for $name" >&2
    status=1
  fi
done
exit "$status"
