# Shared by every stack's configure.sh (source it; do not run it).
#
#   here="$(cd "$(dirname "$0")" && pwd)"
#   . "$here/../contract/lib.sh"
#   load_examples_env                       # CHABI_URL, CHABI_ADMIN_KEY, ... from examples/.env
#   writer="$(chabi_writer_role)"           # creates the writer role if needed, prints its ID
#   write_env "$here/api/.env" CHABI_URL="$CHABI_URL" SESSION_SECRET="$(keep_or_new_secret "$here/api/.env")"
#
# Needs bash, curl and openssl. Prints no secret. Files that hold secrets are written
# with umask 077 and never overwritten with a new session secret.

_lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Reads examples/.env (written by examples/setup.sh) into the environment; values already
# in the environment win.
load_examples_env() {
  local file="${EXAMPLES_ENV:-$_lib_dir/../../.env}" line key
  [ -f "$file" ] || { echo "error: $file not found; run examples/setup.sh first" >&2; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    key="${line%%=*}"
    [ -n "${!key+x}" ] || export "$key=${line#*=}"
  done < "$file"
  : "${CHABI_URL:?CHABI_URL is missing from $file}" "${CHABI_ADMIN_KEY:?}" "${CHABI_TENANT_ID:?}" "${CHABI_CLIENT_ID:?}"
}

_chabi_json_field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

_chabi_admin() { # method path [body]
  curl -sS -X "$1" "$CHABI_URL/api/v1/tenants/$CHABI_TENANT_ID$2" \
    -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" ${3:+-d "$3"}
}

# Prints the ID of the tenant's "writer" role (notes:read and notes:write), creating it
# when it does not exist. Safe to run again.
chabi_writer_role() {
  local id
  id="$(_chabi_admin GET "/roles?limit=100" | tr '{' '\n' | sed -n 's/.*"id":"\([^"]*\)".*"name":"writer".*/\1/p' | head -n 1)"
  if [ -z "$id" ]; then
    id="$(_chabi_admin POST /roles '{"name":"writer","description":"Write notes, delete own","permissions":["notes:read","notes:write"]}' | _chabi_json_field id)"
  fi
  [ -n "$id" ] || { echo "error: could not find or create the writer role" >&2; return 1; }
  printf '%s\n' "$id"
}

# Prints the ID of the application whose client ID is $1 (default CHABI_CLIENT_ID).
chabi_app_id() {
  local client="${1:-$CHABI_CLIENT_ID}" id
  id="$(_chabi_admin GET "/applications?limit=100" | tr '{' '\n' | sed -n "s/.*\"id\":\"\([^\"]*\)\".*\"client_id\":\"$client\".*/\1/p" | head -n 1)"
  [ -n "$id" ] || { echo "error: no application with client ID $client" >&2; return 1; }
  printf '%s\n' "$id"
}

# write_env FILE KEY=VALUE...: writes the file (mode 600) with one line per argument.
# Values are written as given; a value with a newline is refused.
write_env() {
  local file="$1" tmp arg
  shift
  for arg in "$@"; do
    case "$arg" in *$'\n'*) echo "error: a value for $file contains a newline" >&2; return 1 ;; esac
  done
  tmp="$(umask 077 && mktemp "$file.XXXXXX")" || return 1
  printf '%s\n' "$@" > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$file"
}

# keep_or_new_secret FILE [KEY]: prints the KEY (default SESSION_SECRET) already in FILE
# so signed-in browsers stay signed in, or a new random one (44 characters).
keep_or_new_secret() {
  local file="$1" key="${2:-SESSION_SECRET}" old=""
  [ -f "$file" ] && old="$(sed -n "s/^$key=//p" "$file" | head -n 1)"
  if [ -n "$old" ]; then printf '%s\n' "$old"; else openssl rand -base64 32; fi
}
