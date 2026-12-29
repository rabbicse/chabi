#!/usr/bin/env bash
# Fails when the copies in examples/fullstack drift (design spec 5.4):
#
#   vite-go/api   vs  angular-go/api        identical except .env.example and the stack name,
#                                           module path and port (normalize() below)
#   chabi/ client package (api/chabi, or chabi/ for go-htmx) in every Go stack
#   nextjs-java/web, nextjs-dotnet/web, nextjs-python/web   identical except .env.example
#                                           and stack.json
#
# A stack that does not exist yet is skipped with a note. CHECK_COPIES_STRICT=1 makes a
# missing stack a failure: CI must set it once all seven stacks exist, or a deleted stack
# would pass. FULLSTACK_DIR points the script at another tree (its test uses it).
#
# Which files are compared: inside a git work tree, the files git knows (tracked, or new and
# not ignored), so a tracked directory called dist or bin is never hidden. Outside git
# (the test's temporary trees, a copy made with rsync) every file except installed packages,
# build output and local settings: node_modules, __pycache__, .env and next-env.d.ts
# anywhere, and .next, dist, target, obj at the top of the compared directory.
#
# Differences that are intended go in ALLOWED_DIFFS, one entry per line:
#   "<first directory as compared>|<path inside it>|<reason>"
# for example "vite-go/api|chabi/transport.go|reason". An entry excuses that one path only.
# CHECK_COPIES_ALLOWED adds entries of the same form (newline separated; for tests).
# Every compared directory excuses a file named .env.example (ports, cookie names and
# origins differ per stack).
set -euo pipefail

root="${FULLSTACK_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
strict="${CHECK_COPIES_STRICT:-0}"

ALLOWED_DIFFS=()
if [ -n "${CHECK_COPIES_ALLOWED:-}" ]; then
  while IFS= read -r line; do [ -n "$line" ] && ALLOWED_DIFFS+=("$line"); done <<< "$CHECK_COPIES_ALLOWED"
fi

failed=0

# Files of one directory, relative to it, sorted, one per line.
list_files() { # dir
  local dir="$1"
  if git -C "$dir" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    (cd "$dir" && git ls-files -co --exclude-standard) | sort
  else
    (cd "$dir" && find . -type f -not -name .env -not -name next-env.d.ts \
        -not -path '*/node_modules/*' -not -path '*/__pycache__/*' \
        -not -path './.next/*' -not -path './dist/*' -not -path './target/*' -not -path './obj/*' \
        | sed 's|^\./||') | sort
  fi
}

allowed() { # first-dir relpath
  local entry
  [ "$(basename "$2")" = .env.example ] && return 0
  # Each Next.js web names its own backend address here; everything else is shared.
  case "$1" in nextjs-*/web) [ "$2" = stack.json ] && return 0 ;; esac
  for entry in ${ALLOWED_DIFFS[@]+"${ALLOWED_DIFFS[@]}"}; do
    [ "${entry%%|*}" = "$1" ] || continue
    entry="${entry#*|}"
    [ "${entry%%|*}" = "$2" ] && return 0
  done
  return 1
}

# Text of a file with what differs between two stacks on purpose (stack name, port, the
# framework named in one comment) replaced by placeholders: a copy may differ in nothing else.
# Each side is normalized only with its own stack's name, port and framework, so a copy that
# kept the other stack's port or cookie name still differs.
normalize() { # file stack
  local name="$2" port app
  case "$name" in
    vite-go) port=3004; app="the React + Vite app it serves" ;;
    angular-go) port=3005; app="the Angular app it serves" ;;
    *) cat "$1"; return ;;
  esac
  sed -e "s/$name/@STACK@/g; s/$port/@PORT@/g; s/$app/the @APP@ it serves/" "$1"
}

# compare label dirA dirB [normalized]: with a fourth argument, the differences normalize()
# hides do not count (the Go backends differ in module path, stack name and port).
compare() { # label dirA dirB [normalized]
  local label="$1" a="$root/$2" b="$root/$3" rel problems=() norm="${4:-}"
  if [ ! -d "$a" ] || [ ! -d "$b" ]; then
    if [ "$strict" = 1 ]; then echo "FAIL  $label: $2 or $3 is missing"; failed=1
    else echo "skip  $label: $2 or $3 does not exist yet"; fi
    return
  fi
  local la lb
  la="$(list_files "$a")"; lb="$(list_files "$b")"
  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    allowed "$2" "$rel" && continue
    local ina=0 inb=0
    grep -qxF -- "$rel" <<< "$la" && ina=1
    grep -qxF -- "$rel" <<< "$lb" && inb=1
    if [ $ina = 1 ] && [ $inb = 1 ]; then
      if ! cmp -s "$a/$rel" "$b/$rel"; then
        if [ -n "$norm" ] && [ "$(normalize "$a/$rel" "${2%%/*}")" = "$(normalize "$b/$rel" "${3%%/*}")" ]; then :
        else problems+=("differs: $rel"); fi
      fi
    elif [ $ina = 1 ]; then problems+=("only in $2: $rel")
    else problems+=("only in $3: $rel"); fi
  done < <(sort -u <<< "$la"$'\n'"$lb")
  if [ ${#problems[@]} -eq 0 ]; then
    echo "ok    $label"
  else
    echo "FAIL  $label: $2 and $3 differ"
    printf '        %s\n' "${problems[@]:0:20}"
    failed=1
  fi
}

compare "vite-go/api = angular-go/api" vite-go/api angular-go/api normalized
for s in nextjs-dotnet nextjs-python; do
  compare "nextjs-java/web = $s/web" nextjs-java/web "$s/web"
done

# The Chabi client package: the first Go stack that has one is the reference.
ref=""
for s in nextjs-go vite-go angular-go go-htmx; do
  for sub in api/chabi chabi; do
    if [ -d "$root/$s/$sub" ]; then
      if [ -z "$ref" ]; then ref="$s/$sub"
      else compare "chabi client: $ref = $s/$sub" "$ref" "$s/$sub"; fi
      break
    fi
  done
done
if [ -z "$ref" ]; then
  if [ "$strict" = 1 ]; then echo "FAIL  chabi client: no Go stack has one"; failed=1
  else echo "skip  chabi client: no Go stack has one yet"; fi
fi

exit "$failed"
