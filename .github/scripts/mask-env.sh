#!/usr/bin/env bash
# Usage: mask-env.sh FILE...
# For every KEY=value line in each FILE whose key names a secret (it contains SECRET,
# KEY, PASSWORD or TOKEN), prints a GitHub Actions "::add-mask::value" line, so the
# value is hidden in every later log line of the job. Missing files and empty values
# are ignored. The .env files of the examples are written unquoted (examples/setup.sh,
# contract/lib.sh write_env), so the masked text is the value itself.
set -u
for f in "$@"; do
  [ -f "$f" ] || continue
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"
    [ "$k" != "$line" ] || continue
    v="${line#*=}"
    case "$k" in *SECRET*|*KEY*|*PASSWORD*|*TOKEN*) [ -z "$v" ] || echo "::add-mask::$v" ;; esac
  done < "$f"
done
