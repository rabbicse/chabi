#!/usr/bin/env bash
# Runs `go test` with the given arguments. If it fails, the failing test lines
# are also printed as GitHub Actions error annotations, so they appear on the
# run's summary page without opening the log.
set -uo pipefail

log="$(mktemp)"
go test "$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
  grep -E -- '--- FAIL|^panic:|_test\.go:[0-9]+:|WARNING: DATA RACE' "$log" | head -n 20 |
    while IFS= read -r line; do printf '::error title=go test::%s\n' "$line"; done
fi
rm -f "$log"
exit "$status"
