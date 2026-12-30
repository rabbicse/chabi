# Quick start programs

The fastest way to see Chabi work. Each file here is one small program, with no packages
to install, that does the same five steps and prints one line for each:

1. Creates a tenant (an isolated set of users) and an application, with the admin key.
2. Signs a user up, as your own sign-up form would.
3. Signs the user in and gets an access token.
4. Calls `GET /api/v1/users/me` with the token and prints the user's email and status.
5. Prints where to go next.

Every run uses new names, so you can run them as often as you like.

## Run one

Start Chabi first (see the [README quick start](../../README.md#quick-start)), then load its
settings with `set -a; . ./chabi.env; set +a`, so that `CHABI_ADMIN_KEY` is set. Then:

| Language | You need | Run |
|---|---|---|
| Node.js | Node.js 22 or newer | `node quickstart.mjs` |
| Go | Go 1.27 or newer | `go run main.go` |
| Java | Java 17 JDK or newer | `java QuickStart.java` |
| C# | .NET 10 SDK | `dotnet run quickstart.cs` |
| Python | Python 3.11 or newer | `python3 quickstart.py` |
| Ruby | A recent Ruby | `ruby quickstart.rb` |

Without a clone, download just the file you need, for example:

```sh
curl -fsSO https://raw.githubusercontent.com/rabbicse/chabi/master/examples/quickstart/quickstart.mjs
node quickstart.mjs
```

On Windows, type `curl.exe` instead of `curl` in PowerShell.

## Settings

| Variable | Default | |
|---|---|---|
| `CHABI_ADMIN_KEY` | none, required | The admin key Chabi was started with. |
| `CHABI_URL` | `http://localhost:8080` | Where Chabi is running. |

The programs never print the admin key, the client secret or the access token: only the
first characters and the length of the token.

## Output

```
1. Created tenant "quickstart-9b960f" and application app_aa36338d19a242c4befa39114e654a58
2. Signed up ada-9b960f@example.com
3. Signed in and got an access token (eyJhbGci..., 1142 characters)
4. The token belongs to ada-9b960f@example.com (status: active)
5. Chabi works! Next:
   - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples
   - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api
   - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md
```

If something goes wrong, the program prints one line starting with `Error:` and exits
with status 1:

| Message | What to do |
|---|---|
| `CHABI_ADMIN_KEY is not set` | Set it in this terminal to the key you started Chabi with. |
| `Chabi is not reachable at …` | Start Chabi, or set `CHABI_URL` to where it runs. |
| `POST /api/v1/tenants failed (HTTP 401): invalid_token` | `CHABI_ADMIN_KEY` is not the key Chabi was started with. |
| Any other `… failed (HTTP …): code: message` | Chabi's own error code and message; see [docs/api.md](../../docs/api.md). |

These programs show the requests and nothing more. They do not verify the access token
themselves: a real API checks its signature, expiry, issuer and audience, as the
[full examples](../README.md) do. CI runs every program here against a real Chabi.
