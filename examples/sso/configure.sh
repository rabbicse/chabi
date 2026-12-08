#!/usr/bin/env bash
# Configures the single sign-on example from the settings examples/setup.sh
# wrote to examples/.env, and writes examples/sso/.env for the sign-in app and
# for App A and App B. Run it again at any time: it finds the three
# applications by name and rotates their secrets, so it always gets secrets it
# can see.
#
# Not ready: single sign-on is still being built and has not been
# independently reviewed.
#
# Needs bash, curl and openssl. Setting the tenant's sign-in app is root only,
# so CHABI_ADMIN_KEY in examples/.env must be Chabi's root admin key.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
envfile="$here/../.env"
[ -f "$envfile" ] || { echo "error: $envfile not found; run examples/setup.sh first" >&2; exit 1; }
# shellcheck disable=SC1090
set -a; . "$envfile"; set +a
: "${CHABI_URL:?examples/.env has no CHABI_URL}"
: "${CHABI_TENANT_ID:?examples/.env has no CHABI_TENANT_ID}"
: "${CHABI_ADMIN_KEY:?examples/.env has no CHABI_ADMIN_KEY}"

T="/api/v1/tenants/$CHABI_TENANT_ID"

# api METHOD PATH EXPECTED-STATUS [JSON-BODY]: prints the response body, or
# stops with the status and body when the status is not the expected one.
api() {
  local method="$1" path="$2" want="$3" body="${4:-}" response status
  response="$(curl -sS -X "$method" "$CHABI_URL$path" \
    -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
    ${body:+-d "$body"} -w $'\n%{http_code}')"
  status="${response##*$'\n'}"
  if [ "$status" != "$want" ]; then
    echo "error: $method $path returned $status (wanted $want): ${response%$'\n'*}" >&2
    return 1
  fi
  printf '%s' "${response%$'\n'*}"
}
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

curl -sSf "$CHABI_URL/readyz" >/dev/null || { echo "error: Chabi is not reachable at $CHABI_URL" >&2; exit 1; }

# app_id NAME REDIRECT-URI: the ID of the application with that name, created
# (confidential, one redirect URI) when there is none.
app_id() {
  local name="$1" uri="$2" list id created
  list="$(api GET "$T/applications?limit=100" 200)" || exit 1
  id="$(printf '%s' "$list" | tr '{' '\n' |
    sed -n "s/.*\"id\":\"\([^\"]*\)\".*\"name\":\"$name\".*/\1/p; s/.*\"name\":\"$name\".*\"id\":\"\([^\"]*\)\".*/\1/p" | head -n 1)"
  if [ -z "$id" ]; then
    created="$(api POST "$T/applications" 201 \
      "{\"name\":\"$name\",\"type\":\"confidential\",\"redirect_uris\":[\"$uri\"]}")" || exit 1
    id="$(printf '%s' "$created" | field id)"
    [ -n "$id" ] || { echo "error: no id in the answer creating $name" >&2; exit 1; }
    echo "created $name" >&2
  else
    echo "found $name" >&2
  fi
  printf '%s' "$id"
}

# rotate ID: the application's client ID and new secret, as "client_id secret".
rotate() {
  local out cid secret
  out="$(api POST "$T/applications/$1/rotate-secret" 200)" || exit 1
  cid="$(printf '%s' "$out" | field client_id)"
  secret="$(printf '%s' "$out" | field client_secret)"
  [ -n "$cid" ] && [ -n "$secret" ] || { echo "error: rotating the secret of $1 gave no secret" >&2; exit 1; }
  printf '%s %s' "$cid" "$secret"
}

signin_id="$(app_id "SSO sign-in app" "https://localhost:4000/unused")" || exit 1
a_id="$(app_id "SSO App A" "https://localhost:4001/callback")" || exit 1
b_id="$(app_id "SSO App B" "https://localhost:4002/callback")" || exit 1
for id in "$signin_id" "$a_id" "$b_id"; do
  [ -n "$id" ] || { echo "error: an application has no id" >&2; exit 1; }
done

# The status of each rotate is checked on its own: a failure inside a
# command substitution that feeds read would not stop the script.
signin_out="$(rotate "$signin_id")" || exit 1
a_out="$(rotate "$a_id")" || exit 1
b_out="$(rotate "$b_id")" || exit 1
read -r signin_cid signin_secret <<<"$signin_out"
read -r a_cid a_secret <<<"$a_out"
read -r b_cid b_secret <<<"$b_out"
for v in "$signin_cid" "$signin_secret" "$a_cid" "$a_secret" "$b_cid" "$b_secret"; do
  [ -n "$v" ] || { echo "error: a client ID or secret is empty" >&2; exit 1; }
done
echo "rotated the three client secrets"

# The sign-in app is the one application that may call /sso/authorize. Setting
# it ends every shared sign-in of the tenant, which is fine for an example.
status="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "$CHABI_URL$T/sso-application" \
  -H "Authorization: Bearer $CHABI_ADMIN_KEY" -H "Content-Type: application/json" \
  -d "{\"application_id\":\"$signin_id\"}")"
case "$status" in
  204) echo "set the tenant's sign-in app" ;;
  401|403)
    echo "error: setting the sign-in app returned $status: it is root only, and CHABI_ADMIN_KEY in examples/.env is not Chabi's root admin key" >&2
    exit 1 ;;
  *) echo "error: setting the sign-in app returned $status" >&2; exit 1 ;;
esac

api PUT "$T/applications/$a_id/sso" 204 '{"enabled":true}' >/dev/null
api PUT "$T/applications/$b_id/sso" 204 '{"enabled":true}' >/dev/null
echo "turned single sign-on on for App A and App B"

# Both apps and the sign-in app use the issuer Chabi puts in ID tokens.
issuer="${CHABI_ISSUER:-$CHABI_URL}"
token_key="$(openssl rand -base64 32)" || exit 1
[ -n "$token_key" ] || { echo "error: openssl gave no key" >&2; exit 1; }

# The file holds client secrets: write a new mode 600 file and move it over the
# old one, so an existing file with looser permissions is not kept.
umask 077
tmp="$(mktemp "$here/.env.XXXXXX")" || exit 1
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<ENV
# Written by examples/sso/configure.sh. Contains secrets: do not commit.
CHABI_URL=$CHABI_URL
CHABI_ISSUER=$issuer

# Sign-in app (https://localhost:4000)
SIGNIN_ADDR=:4000
SIGNIN_CLIENT_ID=$signin_cid
SIGNIN_CLIENT_SECRET=$signin_secret
SIGNIN_TOKEN_KEY=$token_key
SIGNIN_COOKIE=__Host-signin
SIGNIN_URL=https://localhost:4000

# App A (https://localhost:4001)
APP_A_CLIENT_ID=$a_cid
APP_A_CLIENT_SECRET=$a_secret
APP_A_COOKIE=__Host-app-a

# App B (https://localhost:4002)
APP_B_CLIENT_ID=$b_cid
APP_B_CLIENT_SECRET=$b_secret
APP_B_COOKIE=__Host-app-b

# Optional: your own certificate for all three (default: a self-signed one).
# TLS_CERT=/path/to/cert.pem
# TLS_KEY=/path/to/key.pem
ENV
chmod 600 "$tmp"
mv "$tmp" "$here/.env"
trap - EXIT
echo "wrote $here/.env"
