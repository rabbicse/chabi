#!/usr/bin/env bash
# Fails when the copies in examples/fullstack drift (design spec 5.4):
#
#   vite-go/api   vs  angular-go/api        identical except .env.example
#   chabi/ client package (api/chabi, or chabi/ for go-htmx) in every Go stack
#   nextjs-java/web, nextjs-dotnet/web, nextjs-python/web   identical except .env.example
#
# A stack that does not exist yet is skipped with a note; CHECK_COPIES_STRICT=1 makes a
# missing stack a failure (CI sets it once all seven exist). FULLSTACK_DIR points the
# script at another tree (the script's own tests use it).
#
# Intentional differences are listed in ALLOWED_DIFFS below, one pattern per line with
# the reason. Build output and dependencies are never compared.
set -euo pipefail

root="${FULLSTACK_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
strict="${CHECK_COPIES_STRICT:-0}"

# Names diff ignores everywhere: .env.example is the one file allowed to differ (ports,
# cookie names and origins per stack); the rest is build output and installed packages.
ignore=(-x .env.example -x .env -x node_modules -x .next -x dist -x target -x bin -x obj -x __pycache__ -x '*.tsbuildinfo')

# ALLOWED_DIFFS: "<relative file>|<reason>" lines that may differ between copies.
# Empty today: add a line with a reason when a difference is intended.
ALLOWED_DIFFS=()
for entry in ${ALLOWED_DIFFS[@]+"${ALLOWED_DIFFS[@]}"}; do ignore+=(-x "$(basename "${entry%%|*}")"); done

failed=0
compare() { # label dirA dirB
  local label="$1" a="$root/$2" b="$root/$3" out
  if [ ! -d "$a" ] || [ ! -d "$b" ]; then
    if [ "$strict" = 1 ]; then echo "FAIL  $label: $2 or $3 is missing"; failed=1
    else echo "skip  $label: $2 or $3 does not exist yet"; fi
    return
  fi
  if out="$(diff -r "${ignore[@]}" "$a" "$b" 2>&1)"; then
    echo "ok    $label"
  else
    echo "FAIL  $label: $2 and $3 differ"
    printf '%s\n' "$out" | head -n 20 | sed 's/^/        /'
    failed=1
  fi
}

compare "vite-go/api = angular-go/api" vite-go/api angular-go/api
for s in nextjs-java nextjs-dotnet nextjs-python; do
  compare "nextjs-java/web = $s/web" nextjs-java/web "$s/web"
done

# The Chabi client package: the first Go stack that has one is the reference.
ref="" refname=""
for s in nextjs-go vite-go angular-go go-htmx; do
  for sub in api/chabi chabi; do
    if [ -d "$root/$s/$sub" ]; then
      if [ -z "$ref" ]; then ref="$s/$sub" refname="$s"
      else compare "chabi client: $ref = $s/$sub" "$ref" "$s/$sub"; fi
      break
    fi
  done
done
[ -n "$ref" ] || { [ "$strict" = 1 ] && { echo "FAIL  chabi client: no Go stack has one"; failed=1; } || echo "skip  chabi client: no Go stack has one yet"; }

exit "$failed"
