"""Chabi quick start in Python 3.11 or newer. Standard library only.

    export CHABI_ADMIN_KEY=...   # the key Chabi was started with
    python3 quickstart.py

It creates a tenant and an application, signs a user up and in, and asks
Chabi who the access token belongs to. Every run uses new names, so you can
run it as often as you like.
"""

import base64
import json
import os
import secrets
import sys
import urllib.error
import urllib.request

CHABI_URL = (os.environ.get("CHABI_URL") or "http://localhost:8080").rstrip("/")
ADMIN_KEY = os.environ.get("CHABI_ADMIN_KEY")


def fail(message):
    print("Error: " + message, file=sys.stderr)
    sys.exit(1)


def call(method, path, auth, body=None):
    """Sends one request. Chabi answers with JSON: {"data": ...} when it
    works, and {"error": {"code": ..., "message": ...}} when it does not."""
    request = urllib.request.Request(
        CHABI_URL + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": auth, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request) as response:
            return json.load(response)["data"]
    except urllib.error.HTTPError as response:
        try:
            error = json.load(response).get("error") or {}
        except ValueError:
            error = {}
        fail(f"{method} {path} failed (HTTP {response.code}): "
             f"{error.get('code', 'unknown_error')}: {error.get('message', '')}")
    except urllib.error.URLError:
        fail(f"Chabi is not reachable at {CHABI_URL}. Is it running?")


if not ADMIN_KEY:
    fail("CHABI_ADMIN_KEY is not set. Set it to the admin key you started Chabi with.")

# A short random suffix keeps names unique, so reruns never clash.
suffix = secrets.token_hex(3)
admin = "Bearer " + ADMIN_KEY

# Step 1. As the administrator, create a tenant (an isolated set of users) and
# an application in it. A "confidential" application runs on a server and has
# a secret; your backend would keep these values in its configuration.
tenant = call("POST", "/api/v1/tenants", admin,
              {"slug": "quickstart-" + suffix, "name": "Quick start " + suffix})
app = call("POST", f"/api/v1/tenants/{tenant['id']}/applications", admin,
           {"name": "quickstart-app", "type": "confidential"})
print(f'1. Created tenant "quickstart-{suffix}" and application {app["client_id"]}')

# The application proves who it is with its client ID and secret (HTTP Basic).
pair = f"{app['client_id']}:{app['client_secret']}".encode()
client = "Basic " + base64.b64encode(pair).decode()

# Step 2. Sign a user up: the request your own sign-up form would send.
email = f"ada-{suffix}@example.com"
creds = {"email": email, "password": "purple otter lamp 42"}
call("POST", "/api/v1/auth/register", client, creds)
print(f"2. Signed up {email}")

# Step 3. Sign in with the same email and password. Chabi returns an access
# token: a short-lived, signed proof of who the user is.
token = call("POST", "/api/v1/auth/login", client, creds)["access_token"]
print(f"3. Signed in and got an access token ({token[:8]}..., {len(token)} characters)")

# Step 4. Use the token like your app would, and ask Chabi whose it is.
me = call("GET", "/api/v1/users/me", "Bearer " + token)
print(f"4. The token belongs to {me['email']} (status: {me['status']})")

# Step 5. Done.
print("""5. Chabi works! Next:
   - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples
   - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api
   - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md""")
