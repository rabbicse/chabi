#!/usr/bin/env bash
# Grants a role to a user of the example tenant, by email.
#
#   ./examples/fullstack/grant-role.sh ada@example.com writer   # reader | writer | editor
#
# Uses the admin key from examples/.env. In a real deployment this is an
# administrator's job (a tenant admin's token or your back office), never
# something a user can do for themselves.
set -euo pipefail

email="${1:?usage: grant-role.sh EMAIL ROLE}"
role="${2:?usage: grant-role.sh EMAIL ROLE (reader, writer or editor)}"
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
set -a; . "$here/../.env"; set +a

T="$KEYORA_URL/api/v1/tenants/$KEYORA_TENANT_ID"
auth=(-H "Authorization: Bearer $KEYORA_ADMIN_KEY")

user_id="$(curl -sS -G "${auth[@]}" "$T/users" --data-urlencode "email=$email" |
  sed -n 's/.*"data":\[{"id":"\([^"]*\)".*/\1/p')"
[ -n "$user_id" ] || { echo "error: no user with email $email" >&2; exit 1; }

role_id="$(curl -sS "${auth[@]}" "$T/roles?limit=100" | tr '{' '\n' |
  sed -n "s/.*\"id\":\"\([^\"]*\)\".*\"name\":\"$role\".*/\1/p" | head -n 1)"
[ -n "$role_id" ] || { echo "error: no role named $role (run configure.sh for the writer role)" >&2; exit 1; }

status="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT "${auth[@]}" "$T/users/$user_id/roles/$role_id")"
[ "$status" -lt 300 ] || { echo "error: assigning the role returned $status" >&2; exit 1; }
echo "granted $role to $email; it appears in their next access token (refresh or sign-in)"
