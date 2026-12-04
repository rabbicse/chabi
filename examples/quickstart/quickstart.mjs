// Chabi quick start in Node.js 22 or newer. No packages to install.
//
//   export CHABI_ADMIN_KEY=...   # the key Chabi was started with
//   node quickstart.mjs
//
// It creates a tenant and an application, signs a user up and in, and asks
// Chabi who the access token belongs to. Every run uses new names, so you can
// run it as often as you like.

import { randomBytes } from "node:crypto";

const CHABI_URL = (process.env.CHABI_URL || "http://localhost:8080").replace(/\/+$/, "");
const ADMIN_KEY = process.env.CHABI_ADMIN_KEY;

if (!ADMIN_KEY) {
  fail("CHABI_ADMIN_KEY is not set. Set it to the admin key you started Chabi with.");
}

// Every call goes through this helper. Chabi answers with JSON: {"data": ...}
// when it works, and {"error": {"code": ..., "message": ...}} when it does not.
async function call(method, path, { auth, body } = {}) {
  let response;
  try {
    response = await fetch(CHABI_URL + path, {
      method,
      headers: { Authorization: auth, "Content-Type": "application/json" },
      body: body && JSON.stringify(body),
    });
  } catch {
    fail(`Chabi is not reachable at ${CHABI_URL}. Is it running?`);
  }
  const json = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = json.error || {};
    fail(`${method} ${path} failed (HTTP ${response.status}): ${error.code || "unknown_error"}: ${error.message || ""}`);
  }
  return json.data;
}

function fail(message) {
  console.error("Error: " + message);
  process.exit(1);
}

// A short random suffix keeps names unique, so reruns never clash.
const suffix = randomBytes(3).toString("hex");
const admin = "Bearer " + ADMIN_KEY;

// Step 1. As the administrator, create a tenant (an isolated set of users) and
// an application in it. A "confidential" application runs on a server and has
// a secret; your backend would keep these two values in its configuration.
const tenant = await call("POST", "/api/v1/tenants", {
  auth: admin,
  body: { slug: "quickstart-" + suffix, name: "Quick start " + suffix },
});
const app = await call("POST", `/api/v1/tenants/${tenant.id}/applications`, {
  auth: admin,
  body: { name: "quickstart-app", type: "confidential" },
});
console.log(`1. Created tenant "quickstart-${suffix}" and application ${app.client_id}`);

// The application proves who it is with its client ID and secret (HTTP Basic).
const client = "Basic " + Buffer.from(`${app.client_id}:${app.client_secret}`).toString("base64");

// Step 2. Sign a user up: the request your own sign-up form would send.
const email = `ada-${suffix}@example.com`;
const password = "purple otter lamp 42";
await call("POST", "/api/v1/auth/register", { auth: client, body: { email, password } });
console.log(`2. Signed up ${email}`);

// Step 3. Sign in with the same email and password. Chabi returns an access
// token: a short-lived, signed proof of who the user is.
const login = await call("POST", "/api/v1/auth/login", { auth: client, body: { email, password } });
const token = login.access_token;
console.log(`3. Signed in and got an access token (${token.slice(0, 8)}..., ${token.length} characters)`);

// Step 4. Use the token like your app would, and ask Chabi whose it is.
const me = await call("GET", "/api/v1/users/me", { auth: "Bearer " + token });
console.log(`4. The token belongs to ${me.email} (status: ${me.status})`);

// Step 5. Done.
console.log(`5. Chabi works! Next:
   - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples
   - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api
   - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md`);
