// A notes API protected by Chabi, on node:http and the SDK alone. It implements the contract of
// examples/README.md ("The contract every server example implements"), so that
// examples/verify.py checks the SDK as it checks the examples.
//
//   ./examples/setup.sh && set -a && . examples/.env && set +a
//   cd sdk/typescript/sdk && npm ci && npm run build && npm run contract
//
// New, not independently reviewed, not published yet.
import { createServer } from "node:http";
// In an application: "@chabi/sdk", "@chabi/sdk/server" and "@chabi/sdk/verify".
import { ChabiApiError, ChabiUnavailableError, ForbiddenError, KeysUnavailableError, TokenError } from "../dist/index.js";
import { ConfidentialClient } from "../dist/server.js";
import { bearerToken, createVerifier } from "../dist/verify.js";

const { CHABI_CLIENT_ID: clientId, CHABI_CLIENT_SECRET: clientSecret } = process.env;
if (!clientId || !clientSecret) {
  console.error("CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required (run examples/setup.sh and load examples/.env)");
  process.exit(1);
}
const baseUrl = (process.env.CHABI_URL || "http://localhost:8080").replace(/\/+$/, "");
const issuer = process.env.CHABI_ISSUER || baseUrl;
const port = Number(process.env.PORT || 9031);
// The one algorithm to accept, as in every example: Chabi's own setting, and its default. Without it the SDK takes RS256, RS384 and RS512.
const algorithm = process.env.CHABI_ACCESS_TOKEN_ALG || "RS512";

// One of each for the whole process: the verifier caches Chabi's keys.
const chabi = new ConfidentialClient({ baseUrl, issuer, clientId, clientSecret });
const verifier = createVerifier({ issuer, audience: clientId, algorithms: [algorithm], jwksUrl: `${baseUrl}/.well-known/jwks.json` });

const notes = [{ text: "Welcome to Chabi", author: "system" }];

/** What is wrong with a request, before Chabi or the verifier is asked. */
class RequestError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const MAX_BODY_BYTES = 64 * 1024;

async function jsonBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size <= MAX_BODY_BYTES) chunks.push(chunk); // the rest is read and let go, so that the answer can be sent
  }
  if (size > MAX_BODY_BYTES) throw new RequestError(413, "payload_too_large", "request body is too large");
  let body;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    // answered below
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new RequestError(400, "invalid_json", "request body must be a JSON object");
  }
  return body;
}

function text(body, name) {
  if (typeof body[name] !== "string" || body[name] === "") throw new RequestError(400, "validation_failed", `${name} is required`);
  return body[name];
}

/**
 * The user a call to Chabi is made for. Behind a proxy of your own, take the address that proxy
 * reports. Node.js names the zone of a link-local IPv6 address (fe80::1%eth0), which `ip` does not take.
 */
const forwarded = (request) => ({ forwarded: { ip: request.socket.remoteAddress?.split("%")[0], userAgent: request.headers["user-agent"] } });

const authenticate = (request) => verifier.authenticate(request.headers.authorization);

const identity = ({ sub, email, roles, permissions }) => ({ sub, email, roles, permissions });

/** Each handler returns the status and the body of its answer, or throws. */
const routes = {
  "GET /public": () => [200, { message: "anyone can read this" }],

  "POST /register": async (request) => {
    const body = await jsonBody(request);
    const name = typeof body.name === "string" ? body.name : undefined;
    const user = await chabi.register({ email: text(body, "email"), password: text(body, "password"), name }, forwarded(request));
    return [201, user.raw];
  },
  // For a user with MFA this throws an MfaRequiredError, whose mfaToken goes to chabi.loginMfa. The contract has no such step.
  "POST /login": async (request) => {
    const body = await jsonBody(request);
    const tokens = await chabi.login({ email: text(body, "email"), password: text(body, "password") }, forwarded(request));
    return [200, tokens.raw];
  },
  "POST /refresh": async (request) => {
    const tokens = await chabi.refresh(text(await jsonBody(request), "refresh_token"), forwarded(request));
    return [200, tokens.raw];
  },
  "POST /logout": async (request) => {
    await chabi.logout(text(await jsonBody(request), "refresh_token"), forwarded(request));
    return [204];
  },

  // Offline: the answer comes from the token itself.
  "GET /me": async (request) => [200, identity(await authenticate(request))],

  // One call to Chabi per request, which sees a sign-out and a change of roles at once.
  "GET /me/live": async (request) => {
    const token = bearerToken(request.headers.authorization);
    if (token === undefined) throw new TokenError("missing_token", "no bearer token");
    const live = await chabi.introspect(token);
    // Chabi answers for every application of the tenant, so `active` alone is not enough.
    if (!live.active || live.clientId !== clientId) throw new TokenError("invalid_token", "not active for this application");
    return [200, identity(live)];
  },

  "GET /notes": async (request) => {
    (await authenticate(request)).requirePermissions("notes:read");
    return [200, { notes }];
  },
  "POST /notes": async (request) => {
    const claims = (await authenticate(request)).requirePermissions("notes:write");
    const note = { text: text(await jsonBody(request), "text"), author: claims.email ?? "" };
    notes.push(note);
    return [201, note];
  },
  "GET /reports": async (request) => {
    (await authenticate(request)).requireAnyRole("editor");
    return [200, { total_notes: notes.length }];
  },
};

function failure(error) {
  const known = [TokenError, ForbiddenError, KeysUnavailableError, ChabiApiError, RequestError];
  if (known.some((type) => error instanceof type)) return [error.status, error.code, error.message];
  console.error(error); // the SDK's errors hold no token, password or secret
  if (error instanceof ChabiUnavailableError) return [502, "identity_unavailable", "the identity service is unavailable"];
  return [500, "internal_error", "internal server error"];
}

const server = createServer(async (request, response) => {
  let status, body;
  try {
    const name = `${request.method} ${request.url.split("?")[0]}`;
    if (!Object.hasOwn(routes, name)) throw new RequestError(404, "not_found", "no such endpoint");
    [status, body] = await routes[name](request);
  } catch (error) {
    const [failed, code, message] = failure(error);
    [status, body] = [failed, { error: { code, message } }];
  }
  response.writeHead(status, body === undefined ? {} : { "Content-Type": "application/json" });
  response.end(body === undefined ? undefined : JSON.stringify(body));
});

server.listen(port, "127.0.0.1", () => console.log(`notes API on http://127.0.0.1:${server.address().port} (Chabi at ${baseUrl})`));
