#!/bin/sh
# Starts Chabi on this computer and signs a first user in, to try it out:
#
#   curl -fsSL https://raw.githubusercontent.com/rabbicse/chabi/master/start.sh | sh
#
# It needs Docker and curl. It starts one container that only this computer can
# reach, keeps the data in a Docker volume, creates an application for you, and
# writes its settings to ./chabi.env. Run it again to start Chabi again: it keeps
# your data and your settings.
#
# To change something, set it before "sh", for example: ... | CHABI_PORT=8081 sh
#   CHABI_PORT       REST and GraphQL port (8080)
#   CHABI_GRPC_PORT  gRPC port (9090)
#   CHABI_NAME       container name; the volume is <name>-data (chabi)
#   CHABI_IMAGE      image to run (ghcr.io/rabbicse/chabi:latest)
#   CHABI_ENV_FILE   settings file to write (chabi.env)
#
# This is for development. Before you put Chabi on a network, read
# https://github.com/rabbicse/chabi/blob/master/docs/deployment.md
set -eu

say() { printf '%s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

random_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# setting NAME: the value of NAME in the settings file.
setting() { sed -n "s/^$1=//p" "$env_file" | head -n 1; }

# field NAME: the first "NAME":"value" in the JSON on standard input.
field() { tr ',' '\n' | tr '{' '\n' | sed -n "s/^\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

# request METHOD PATH CURL-AUTH-LINE [BODY]: sends one request and prints the
# answer. The credentials go to curl on standard input, so that they are not in
# the list of running processes.
request() {
  answer=$(printf '%s\n' "$3" | curl -sS -K - -X "$1" "$url$2" \
    -H 'Content-Type: application/json' ${4:+-d "$4"} -w '\n%{http_code}') ||
    fail "Chabi did not answer at $url"
  status=$(printf '%s\n' "$answer" | tail -n 1)
  answer=$(printf '%s\n' "$answer" | sed '$d')
  case $status in
    2??) printf '%s\n' "$answer" ;;
    *) fail "$1 $2 answered HTTP $status: $(printf '%s' "$answer" | field code)" ;;
  esac
}

ready() { curl -fs "$url/readyz" >/dev/null 2>&1; }

main() {
  name=${CHABI_NAME:-chabi}
  port=${CHABI_PORT:-8080}
  grpc_port=${CHABI_GRPC_PORT:-9090}
  image=${CHABI_IMAGE:-ghcr.io/rabbicse/chabi:latest}
  env_file=${CHABI_ENV_FILE:-chabi.env}
  url=http://localhost:$port

  command -v curl >/dev/null 2>&1 || fail "curl is not installed."
  command -v docker >/dev/null 2>&1 ||
    fail "Docker is not installed. Get it from https://docs.docker.com/get-docker/ and run this again."
  docker info >/dev/null 2>&1 || fail "Docker is not running. Start it and run this again."

  if docker container inspect "$name" >/dev/null 2>&1; then
    [ -f "$env_file" ] || fail "The container \"$name\" exists, but $env_file is not in this folder.
Run this in the folder that has it, or remove the old Chabi and its data first:
  docker rm -f $name && docker volume rm $name-data"
    url=$(setting CHABI_URL)
    say "Starting your Chabi again ..."
    docker start "$name" >/dev/null || fail "Docker could not start \"$name\". See the message above."
  else
    if ready; then fail "Something else already answers on port $port. Use another one: CHABI_PORT=8081 CHABI_GRPC_PORT=9091"; fi
    if ! docker image inspect "$image" >/dev/null 2>&1 && ! docker pull -q "$image" >/dev/null 2>&1; then
      say "Building Chabi from its source. This is needed once and takes a few minutes ..."
      docker build -q -t "$image" "https://github.com/rabbicse/chabi.git#master:src" >/dev/null ||
        fail "The build failed. See the message above."
    fi
    if [ -f "$env_file" ]; then
      CHABI_ADMIN_KEY=$(setting CHABI_ADMIN_KEY)
      [ -n "$CHABI_ADMIN_KEY" ] || fail "$env_file has no CHABI_ADMIN_KEY. Move the file away and run this again."
    else
      CHABI_ADMIN_KEY=$(random_hex 32)
      (
        umask 077
        {
          say "# Made by start.sh. It holds secrets: do not commit it or send it to a browser."
          say "CHABI_URL=$url"
          say "CHABI_ISSUER=$url"
          say "CHABI_ADMIN_KEY=$CHABI_ADMIN_KEY"
        } >"$env_file"
      )
    fi
    export CHABI_ADMIN_KEY
    say "Starting Chabi ..."
    docker run -d --name "$name" --restart unless-stopped \
      -p "127.0.0.1:$port:8080" -p "127.0.0.1:$grpc_port:9090" \
      -e CHABI_ADMIN_KEY -e "CHABI_ISSUER=$url" -v "$name-data:/data" "$image" >/dev/null || {
      docker rm -f "$name" >/dev/null 2>&1 || true
      fail "Docker could not start Chabi. See the message above. If a port is in use, set other ones: CHABI_PORT=8081 CHABI_GRPC_PORT=9091"
    }
  fi

  tries=0
  until ready; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || fail "Chabi did not get ready in a minute. See why with: docker logs $name"
    sleep 1
  done

  id=$(random_hex 3)
  if [ -z "$(setting CHABI_CLIENT_SECRET)" ]; then
    admin="header = \"Authorization: Bearer $(setting CHABI_ADMIN_KEY)\""
    tenant=$(request POST /api/v1/tenants "$admin" "{\"slug\":\"my-app-$id\",\"name\":\"My app\"}") || exit 1
    tenant=$(printf '%s' "$tenant" | field id)
    app=$(request POST "/api/v1/tenants/$tenant/applications" "$admin" '{"name":"my-app","type":"confidential"}') || exit 1
    {
      say "CHABI_TENANT_ID=$tenant"
      say "CHABI_CLIENT_ID=$(printf '%s' "$app" | field client_id)"
      say "CHABI_CLIENT_SECRET=$(printf '%s' "$app" | field client_secret)"
    } >>"$env_file"
  fi

  # What your own sign-up and sign-in forms will send.
  client="user = \"$(setting CHABI_CLIENT_ID):$(setting CHABI_CLIENT_SECRET)\""
  email=ada-$id@example.com
  user="{\"email\":\"$email\",\"password\":\"purple otter lamp 42\"}"
  request POST /api/v1/auth/register "$client" "$user" >/dev/null || exit 1
  token=$(request POST /api/v1/auth/login "$client" "$user") || exit 1
  token=$(printf '%s' "$token" | field access_token)
  me=$(request GET /api/v1/users/me "header = \"Authorization: Bearer $token\"") || exit 1

  say "
Chabi is running, and a test user just signed up and signed in:
  $(printf '%s' "$me" | field email) ($(printf '%s' "$me" | field status))

  REST      $url/api/v1
  GraphQL   $url/graphql
  gRPC      localhost:$(docker port "$name" 9090/tcp | head -n 1 | sed 's/.*://')
  Settings  $env_file (your client ID, client secret and admin key: keep it private)

Next, add sign-in to your app:
  https://github.com/rabbicse/chabi#examples

Stop it:    docker stop $name
Remove it:  docker rm -f $name && docker volume rm $name-data && rm $env_file"
}

# Everything runs from here, so that a download that stops halfway does nothing.
main
