#!/usr/bin/env bash
# Sets up the admin console example against a running Chabi:
#   - a tenant (slug admin-console-example) with its built-in chabi-admin role
#   - the console's own confidential application in that tenant
#   - the permissions notes:read and notes:write and the roles reader and editor
#   - a first administrator with the chabi-admin role and authenticator-app
#     (TOTP) sign-in turned on
#   - api/.env for the console backend (mode 600)
#
#   CHABI_ADMIN_KEY=... ./configure.sh
#
# CHABI_ADMIN_KEY is the root key Chabi was started with. It is read from the
# environment, used for the calls below and never written to a file. Chabi must
# have been started with CHABI_MFA_KEY, or TOTP cannot be turned on.
# Optional: CHABI_URL (default http://localhost:8080), CHABI_ISSUER (default
# CHABI_URL), APP_ORIGIN (default http://localhost:3010), LISTEN_ADDR (default
# 127.0.0.1:3010), ADMIN_EMAIL (default admin@example.com), ADMIN_PASSWORD
# (default: a random one, printed once).
# Run it once per Chabi database: a second run stops at the existing tenant,
# because the console's client secret is shown only when the application is
# created. Needs bash (3.2 or newer), curl, openssl, sed, tr and python3 3.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# --check runs only the preflight below (tools, TOTP self-check, the admin
# email and password) and changes nothing; run.sh calls it before it starts Chabi.
check_only=false
[ "${1:-}" = --check ] && check_only=true
$check_only || : "${CHABI_ADMIN_KEY:?set CHABI_ADMIN_KEY to the root key Chabi was started with}"
CHABI_URL="${CHABI_URL:-http://localhost:8080}"
CHABI_URL="${CHABI_URL%/}"
CHABI_ISSUER="${CHABI_ISSUER:-$CHABI_URL}"
APP_ORIGIN="${APP_ORIGIN:-http://localhost:3010}"
LISTEN_ADDR="${LISTEN_ADDR:-127.0.0.1:3010}"
ADMIN_EMAIL="${ADMIN_EMAIL:-admin@example.com}"
slug="admin-console-example"
envfile="$here/api/.env"

# Secrets never go in curl's arguments (other users could read them with ps).
# curl reads its options from stdin ("--config -"): the caller prints the
# secret lines and the plain arguments stay on the command line.
cq() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
# call METHOD URL [BODY] [AUTH]: prints the body, fails on any status of 300 or more.
# AUTH is the bearer credential; it defaults to the root key.
call() {
  local method="$1" url="$2" body="${3:-}" token="${4:-$CHABI_ADMIN_KEY}" response status
  response="$({
    printf 'header = "Authorization: Bearer %s"\n' "$(cq "$token")"
    [ -z "$body" ] || printf 'data = "%s"\n' "$(cq "$body")"
  } | curl -sS --config - -X "$method" -H "Content-Type: application/json" -w $'\n%{http_code}' "$url")"
  status="${response##*$'\n'}"
  if [ "$status" -ge 300 ]; then
    echo "error: $method ${url#"$CHABI_URL"} returned $status: ${response%$'\n'*}" >&2
    return 1
  fi
  printf '%s' "${response%$'\n'*}"
}
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

# TOTP (RFC 6238, SHA-1, 6 digits, 30 s) with python3 (macOS and Linux). The
# secret goes in through the environment, never in a command line. TOTP_AT is
# a Unix time for the self-check; without it the code is for now.
totp() {
  TOTP_SECRET="$1" python3 -c '
import base64, hashlib, hmac, os, struct, time
s = os.environ["TOTP_SECRET"].upper().rstrip("=")
key = base64.b32decode(s + "=" * (-len(s) % 8))
t = int(os.environ.get("TOTP_AT") or time.time())
h = hmac.new(key, struct.pack(">Q", t // 30), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000))
'
}

# Preflight: every tool, and the TOTP code against the RFC 6238 test vector
# (time 59 gives 94287082, so 287082 in six digits), before anything is created
# in Chabi. A failure later would leave a half-configured tenant.
for tool in curl openssl sed tr python3; do
  command -v "$tool" > /dev/null || { echo "error: $tool is needed and was not found" >&2; exit 1; }
done
[ "$(TOTP_AT=59 totp GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ 2> /dev/null)" = 287082 ] ||
  { echo "error: python3 cannot compute the TOTP check value (needs hmac, hashlib, base64)" >&2; exit 1; }
# A quote or backslash would break the JSON bodies below, and a line break the
# curl config lines that carry them.
case "$ADMIN_EMAIL${ADMIN_PASSWORD:-}" in
  *'"'* | *'\'* | *$'\n'* | *$'\r'*) echo "error: ADMIN_EMAIL and ADMIN_PASSWORD must not contain a quote, a backslash or a line break" >&2; exit 1 ;;
esac
$check_only && exit 0
password_generated=false
if [ -z "${ADMIN_PASSWORD:-}" ]; then
  ADMIN_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=')"
  password_generated=true
fi

curl -sSf "$CHABI_URL/readyz" > /dev/null || { echo "error: Chabi is not reachable at $CHABI_URL" >&2; exit 1; }

# A second run would trip over the tenant, so find that out first.
tmp_body="$(umask 077 && mktemp)"
status="$({
  printf 'header = "Authorization: Bearer %s"\n' "$(cq "$CHABI_ADMIN_KEY")"
  printf 'data = "%s"\n' "$(cq "{\"slug\":\"$slug\",\"name\":\"Admin console example\"}")"
} | curl -sS --config - -o "$tmp_body" -w '%{http_code}' -X POST -H "Content-Type: application/json" "$CHABI_URL/api/v1/tenants")"
body="$(cat "$tmp_body")"
rm -f "$tmp_body"
case "$status" in
  201) ;;
  409) echo "error: the tenant $slug already exists. Run configure.sh once per Chabi database. For a fresh database, move the old api/.env aside (run.sh moves it to .data/ itself) and run it again." >&2; exit 1 ;;
  *) echo "error: creating the tenant returned $status" >&2; exit 1 ;;
esac
tenant_id="$(printf '%s' "$body" | field id)"
[ -n "$tenant_id" ] || { echo "error: no tenant id in the answer" >&2; exit 1; }
T="$CHABI_URL/api/v1/tenants/$tenant_id"
echo "created the tenant $slug"

# The console's own application: confidential, so the secret stays on the server.
app="$(call POST "$T/applications" '{"name":"admin-console","type":"confidential"}')"
client_id="$(printf '%s' "$app" | field client_id)"
client_secret="$(printf '%s' "$app" | field client_secret)"
[ -n "$client_id" ] && [ -n "$client_secret" ] || { echo "error: no client id or secret in the answer" >&2; exit 1; }
echo "created the application admin-console"

# Sample permissions and roles for the console to manage.
call POST "$T/permissions" '{"name":"notes:read","description":"Read notes"}' > /dev/null
call POST "$T/permissions" '{"name":"notes:write","description":"Write notes"}' > /dev/null
call POST "$T/roles" '{"name":"reader","description":"Read notes","permissions":["notes:read"]}' > /dev/null
call POST "$T/roles" '{"name":"editor","description":"Read and write notes","permissions":["notes:read","notes:write"]}' > /dev/null
echo "created the roles reader and editor"

# The first administrator.
user_id="$(call POST "$T/users" "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\",\"name\":\"Console administrator\",\"email_verified\":true}" | field id)"
admin_role_id="$(call GET "$T/roles?limit=100" | tr '{' '\n' | sed -n 's/.*"id":"\([^"]*\)".*"name":"chabi-admin".*/\1/p' | head -n 1)"
[ -n "$user_id" ] && [ -n "$admin_role_id" ] || { echo "error: cannot find the new user or the chabi-admin role" >&2; exit 1; }
call PUT "$T/users/$user_id/roles/$admin_role_id" > /dev/null
echo "created $ADMIN_EMAIL and gave it the chabi-admin role"

# Turn on TOTP as that user: log in, ask for a secret, confirm with a code.
login="$({
  printf 'user = "%s"\n' "$(cq "$client_id:$client_secret")"
  printf 'data = "%s"\n' "$(cq "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}")"
} | curl -sSf --config - -X POST -H "Content-Type: application/json" "$CHABI_URL/api/v1/auth/login")"
access="$(printf '%s' "$login" | field access_token)"
refresh="$(printf '%s' "$login" | field refresh_token)"
[ -n "$access" ] || { echo "error: signing in as the administrator gave no access token" >&2; exit 1; }
totp_secret="$(call POST "$CHABI_URL/api/v1/users/me/mfa/totp" "{\"password\":\"$ADMIN_PASSWORD\"}" "$access" | field secret)"
[ -n "$totp_secret" ] || { echo "error: no TOTP secret in the answer (does Chabi have CHABI_MFA_KEY?)" >&2; exit 1; }
call POST "$CHABI_URL/api/v1/users/me/mfa/totp/confirm" "{\"mfa_code\":\"$(totp "$totp_secret")\"}" "$access" > /dev/null
{
  printf 'user = "%s"\n' "$(cq "$client_id:$client_secret")"
  printf 'data = "%s"\n' "$(cq "{\"refresh_token\":\"$refresh\"}")"
} | curl -sS -o /dev/null --config - -X POST -H "Content-Type: application/json" "$CHABI_URL/api/v1/auth/logout" || true
echo "turned on authenticator-app sign-in"

# The backend's settings. The root key is not among them. An existing session
# secret is kept so signed-in browsers stay signed in.
secret="$(openssl rand -base64 32)"
if [ -f "$envfile" ]; then
  old="$(sed -n 's/^SESSION_SECRET=//p' "$envfile")"
  [ -n "$old" ] && secret="$old"
fi
tmp="$(umask 077 && mktemp "$envfile.XXXXXX")"
chmod 600 "$tmp"
cat > "$tmp" <<ENV
CHABI_URL=$CHABI_URL
CHABI_ISSUER=$CHABI_ISSUER
CHABI_ACCESS_TOKEN_ALG=RS512
CHABI_CLIENT_ID=$client_id
CHABI_CLIENT_SECRET=$client_secret
APP_ORIGIN=$APP_ORIGIN
LISTEN_ADDR=$LISTEN_ADDR
SESSION_SECRET=$secret
ENV
mv "$tmp" "$envfile"
echo "wrote $envfile (mode 600)"

echo
echo "Sign in at $APP_ORIGIN with:"
echo "  email:    $ADMIN_EMAIL"
if $password_generated; then
  echo "  password: $ADMIN_PASSWORD   (shown only now)"
else
  echo "  password: the one you set in ADMIN_PASSWORD"
fi
echo
echo "Add this to an authenticator app now; it is shown only once:"
echo "  TOTP secret: $totp_secret"
echo "  otpauth://totp/Chabi%20admin%20console:$ADMIN_EMAIL?secret=$totp_secret&issuer=Chabi%20admin%20console"
