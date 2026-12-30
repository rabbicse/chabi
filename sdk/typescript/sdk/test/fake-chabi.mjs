// A fake Chabi for the SDK's tests: the routes the SDK calls, with the answers Chabi
// gives (docs/api.md, src/api/openapi.yaml), in memory, on 127.0.0.1. It is not Chabi:
// the live tests (test/live) are what check the SDK against the real server.
import { createServer } from "node:http";
import { createHash, createPublicKey, randomBytes, randomUUID } from "node:crypto";
import { SignJWT, jwtVerify, decodeProtectedHeader } from "jose";
import { rsaKey, newRsaKey } from "./keys.mjs";

const ALGORITHMS = ["RS256", "RS384", "RS512"];

/** The key ID Chabi publishes a key under for an algorithm (src/internal/security/keys.go, publishedKeyID). */
export function publishedKid(kid, alg) {
  return alg === "RS256" ? kid : `${kid}-${alg.toLowerCase()}`;
}

/**
 * The members each JSON route reads. Chabi refuses a body with any other member
 * (`400 invalid_json`; src/internal/httpapi/respond.go, decode), and so does the fake.
 */
const CLIENT = ["client_id", "client_secret"];
const DEVICE = ["device_token", "remember_device"];
const KNOWN_MEMBERS = {
  "/api/v1/auth/register": [...CLIENT, "email", "password", "name", "fields"],
  "/api/v1/auth/invitations/inspect": [...CLIENT, "token"],
  "/api/v1/auth/invitations/accept": [...CLIENT, "token", "password", "name", "fields"],
  "/api/v1/users/me": ["name", "fields"],
  "/api/v1/auth/login": [...CLIENT, "email", "password", "device_token"],
  "/api/v1/auth/login/mfa/enroll": [...CLIENT, "enrollment_token"],
  "/api/v1/auth/login/mfa": [...CLIENT, "enrollment_token", "mfa_token", "mfa_code", "webauthn_challenge_id", "webauthn_credential", ...DEVICE],
  "/api/v1/auth/refresh": [...CLIENT, "refresh_token"],
  "/api/v1/auth/logout": [...CLIENT, "refresh_token"],
  "/api/v1/auth/introspect": [...CLIENT, "token"],
  "/api/v1/oauth/authorize": [
    "client_id", "redirect_uri", "response_type", "state", "scope", "nonce", "prompt", "max_age", "code_challenge", "code_challenge_method",
    "email", "password", "enrollment_token", "mfa_token", "mfa_code", "opaque_login_id", "ke3", "external_state", "external_code",
    "webauthn_challenge_id", "webauthn_credential", "passkey_challenge_id", "passkey_credential", ...DEVICE,
  ],
};

const DEFAULT_CODES = {
  400: "invalid_input",
  401: "unauthenticated",
  403: "forbidden",
  404: "not_found",
  409: "email_taken",
  423: "account_locked",
  429: "rate_limited",
  500: "internal_error",
  503: "internal_error",
};

/**
 * startFakeChabi(options?) -> { url, issuer, keys, requests, clientId, clientSecret, user, mfaUser, enrollee, enrollmentCode, forgetEnrollment(),
 *   jwks: { fetches, rotate(), fail(on), stall(on) }, failNext(route, status, extra?), alterNext(route, change),
 *   dropNext(route), redirectNext(route, status, location), delay(route, ms), signAccessToken(claims?, options?), signIdToken(claims?, options?), close() }
 *
 * options: { issuer, clientId, clientSecret, accessTtlSeconds, trackDevices }. With `trackDevices`
 * a sign-in and an authorization answer with `device`, as an application that tracks devices gets.
 * A route is a path, e.g. "/api/v1/auth/login". An entry of `requests` is
 * `{ method, path, url, headers, body, answer }`, with the query in `url` only; `answer` is `{ status, code, delivered }` once it
 * was answered, with `delivered: false` when the answer was dropped (dropNext). `overlaps` is
 * true when another request with the same refresh token had not been answered yet.
 */
export async function startFakeChabi(options = {}) {
  const clientId = options.clientId ?? "app_test";
  const clientSecret = options.clientSecret; // undefined: a public application
  const accessTtl = options.accessTtlSeconds ?? 900;

  const first = rsaKey();
  const keys = [{ kid: "key-1", privateKey: first.privateKey, publicJwk: first.publicJwk }];
  const requests = [];
  const failures = new Map(); // route -> [{ status, code, message, headers }]
  const changes = new Map(); // route -> [change(data) -> data]
  const devices = new Map(); // device token -> device id
  const delays = new Map(); // route -> ms
  const drops = new Map(); // route -> how many answers to drop
  const redirects = new Map(); // route -> [{ status, location }]
  const sockets = new Set();

  const user = { id: randomUUID(), email: "ada@example.com", password: "correct horse battery", name: "Ada", roles: ["member"], permissions: ["notes:read"] };
  const mfaUser = { id: randomUUID(), email: "mfa@example.com", password: "correct horse battery", name: "Grace", roles: [], permissions: [], mfaCode: "123456" };
  // A user whose tenant requires MFA and who has not set it up.
  const enrollee = { id: randomUUID(), email: "new-factor@example.com", password: "correct horse battery", name: "Lin", roles: [], permissions: [], mfaRequired: true, secret: "JBSWY3DPEHPK3PXP" };
  const enrollmentCode = "654321";
  const users = new Map([[user.email, user], [mfaUser.email, mfaUser], [enrollee.email, enrollee]]);
  const enrollments = new Map(); // enrollment_token -> { user, begun }
  const mfaTokens = new Map(); // mfa_token -> user
  const sessions = new Map(); // session id -> { user, live }
  const refreshTokens = new Map(); // refresh token -> { sessionId, used }
  const codes = new Map(); // code -> { user, redirectUri, challenge, scope, nonce }

  let keyCount = 1;
  let jwksFetches = 0;
  let jwksFail = false;
  let jwksStall = false;
  let stalled = [];

  let url = "";
  let issuer = "";

  const now = () => Math.floor(Date.now() / 1000);

  async function sign(claims, { alg = "RS256", key = keys[keys.length - 1], kid, header = {} } = {}) {
    return new SignJWT(claims)
      .setProtectedHeader({ alg, typ: "JWT", kid: kid ?? publishedKid(key.kid, alg), ...header })
      .sign(key.privateKey);
  }

  function signAccessToken(claims = {}, signOptions = {}) {
    const t = now();
    return sign(
      {
        iss: issuer, sub: user.id, aud: [clientId], exp: t + accessTtl, iat: t, nbf: t, jti: randomUUID(),
        token_use: "access", tid: "tenant-1", client_id: clientId, email: user.email,
        roles: user.roles, permissions: user.permissions,
        ...claims,
      },
      signOptions,
    );
  }

  function signIdToken(claims = {}, signOptions = {}) {
    const t = now();
    return sign(
      { iss: issuer, sub: user.id, aud: [clientId], exp: t + accessTtl, iat: t, token_use: "id", email: user.email, email_verified: true, name: user.name, ...claims },
      signOptions,
    );
  }

  const publicUser = (u) => ({ id: u.id, email: u.email, name: u.name, email_verified: true, status: "active", fields: u.fields ?? {} });

  /** The `device` of a sign-in: a known `device_token` names its device; otherwise a new device, whose token is shown this once. */
  function deviceGrant(deviceToken) {
    if (!options.trackDevices) return {};
    const known = devices.get(deviceToken);
    if (known !== undefined) return { device: { id: known } };
    const device = { id: randomUUID(), token: `dev_${randomBytes(18).toString("base64url")}` };
    devices.set(device.token, device.id);
    return { device };
  }

  async function issueTokens(u, sessionId) {
    if (sessionId === undefined) {
      sessionId = randomUUID();
      sessions.set(sessionId, { user: u, live: true });
    }
    const refreshToken = `rt_${randomBytes(24).toString("base64url")}`;
    refreshTokens.set(refreshToken, { sessionId, used: false });
    return {
      access_token: await signAccessToken({ sub: u.id, email: u.email, sid: sessionId, roles: u.roles, permissions: u.permissions }),
      token_type: "Bearer",
      expires_in: accessTtl,
      refresh_token: refreshToken,
      refresh_expires_in: 2592000,
      session_id: sessionId,
    };
  }

  class Fail extends Error {
    constructor(status, code, message, details) {
      super(message);
      Object.assign(this, { status, code, details });
    }
  }

  /** Spends a refresh token: a second use, and an unknown token, are refused as Chabi refuses them. So is a user with `disabled` set. */
  function spendRefreshToken(token) {
    const entry = refreshTokens.get(token);
    const invalid = () => new Fail(401, "invalid_refresh_token", "invalid refresh token");
    if (entry === undefined) throw invalid();
    const session = sessions.get(entry.sessionId);
    if (entry.used) {
      session.live = false;
      throw new Fail(401, "refresh_token_reused", "refresh token was already used; the session is revoked");
    }
    // From here on the token is spent, whatever the answer is (src/internal/service/auth.go, Refresh).
    entry.used = true;
    if (!session.live) throw invalid();
    if (session.user.disabled) {
      session.live = false;
      throw new Fail(403, "account_disabled", "account is disabled");
    }
    return entry.sessionId;
  }

  const enrollmentOf = (token) => {
    const entry = enrollments.get(token);
    if (entry === undefined || entry.user.mfaCode !== undefined) throw new Fail(401, "invalid_enrollment_token", "the enrollment token is invalid or expired");
    return entry;
  };

  /** The sign-in of login, login/mfa and authorize: a password, or an mfa_token or enrollment_token with a code. */
  function signIn(body) {
    if (body.enrollment_token !== undefined) {
      if (body.mfa_token !== undefined) throw new Fail(400, "invalid_request", "send one token");
      const entry = enrollmentOf(body.enrollment_token);
      if (!entry.begun || body.mfa_code !== enrollmentCode) throw new Fail(401, "invalid_mfa_code", "invalid MFA code");
      entry.user.mfaCode = enrollmentCode;
      mfaTokens.clear();
      return { ...entry.user, recoveryCodes: Array.from({ length: 10 }, (_, i) => `rec-${i}`) };
    }
    if (body.mfa_token !== undefined || body.mfa_code !== undefined) {
      const u = mfaTokens.get(body.mfa_token);
      if (u === undefined) throw new Fail(401, "invalid_mfa_token", "the MFA token is invalid or expired");
      if (body.mfa_code !== u.mfaCode) throw new Fail(401, "invalid_mfa_code", "invalid MFA code");
      mfaTokens.delete(body.mfa_token);
      return u;
    }
    const u = users.get(body.email);
    if (u === undefined || u.password !== body.password) throw new Fail(401, "invalid_credentials", "invalid email or password");
    if (u.mfaRequired && u.mfaCode === undefined) {
      const enrollmentToken = `enr_${randomBytes(18).toString("base64url")}`;
      enrollments.set(enrollmentToken, { user: u, begun: false });
      throw new Fail(401, "mfa_enrollment_required", "set up multi-factor authentication", { enrollment_token: enrollmentToken, expires_in: "600" });
    }
    if (u.mfaCode !== undefined) {
      const mfaToken = `mfa_${randomBytes(18).toString("base64url")}`;
      mfaTokens.set(mfaToken, u);
      throw new Fail(401, "mfa_required", "multi-factor authentication is required", { mfa_token: mfaToken, expires_in: "300" });
    }
    return u;
  }

  /** Identifies the application as Chabi does: the secret in HTTP Basic or the body; `need` refuses a public caller. */
  function client(req, body, need = false) {
    let id = body.client_id;
    let secret = body.client_secret;
    const basic = /^Basic (.+)$/.exec(req.headers.authorization ?? "");
    if (basic) {
      // Split at the first colon and used as it is, with no percent-decoding (net/http, Request.BasicAuth).
      const text = Buffer.from(basic[1], "base64").toString("utf8");
      const colon = text.indexOf(":");
      id = text.slice(0, colon);
      secret = text.slice(colon + 1);
    }
    const bad = () => new Fail(401, "invalid_client", "client authentication failed");
    if (id !== clientId) throw bad();
    if (clientSecret !== undefined ? secret !== clientSecret : need || secret !== undefined) throw bad();
  }

  async function claimsOf(token) {
    try {
      const { kid, alg } = decodeProtectedHeader(token);
      const key = keys.find((k) => publishedKid(k.kid, alg) === kid);
      const { payload } = await jwtVerify(token, createPublicKey(key.privateKey), { issuer, algorithms: ALGORITHMS });
      if (payload.token_use !== "access") return undefined;
      if (payload.sid !== undefined && !sessions.get(payload.sid)?.live) return undefined;
      return payload;
    } catch {
      return undefined;
    }
  }

  /** The user of a bearer token, as the routes under /users/me find them. */
  async function caller(req) {
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "");
    if (!bearer) throw new Fail(401, "unauthenticated", "authentication is required");
    const c = await claimsOf(bearer[1]);
    const u = c && [...users.values()].find((x) => x.id === c.sub);
    if (!u) throw new Fail(401, "invalid_token", "invalid or expired token");
    return u;
  }

  /** The fake has one invitation, and its token is never used up. */
  function invited(token) {
    if (token !== INVITATION_TOKEN) throw new Fail(400, "invalid_verification_token", "the token is invalid or expired");
  }

  /** route -> handler(req, body) -> { status, data } (an envelope), { status, plain } (sent as it is) or { status } (no body). */
  const routes = {
    "POST /api/v1/auth/register": (req, body) => {
      client(req, body);
      if (typeof body.password !== "string" || body.password.length < 8) {
        throw new Fail(422, "validation_failed", "request validation failed", { password: "must be at least 8 characters" });
      }
      if (users.has(body.email)) throw new Fail(409, "email_taken", "email is already registered");
      const u = { id: randomUUID(), email: body.email, password: body.password, name: body.name ?? "", roles: [], permissions: [], fields: withValues({}, body.fields) };
      users.set(u.email, u);
      return { status: 201, data: { ...publicUser(u), email_verified: false } };
    },
    "POST /api/v1/auth/invitations/inspect": (req, body) => {
      client(req, body);
      invited(body.token);
      return { status: 200, data: { tenant_name: "Example", email: INVITATION.email, name: INVITATION.name, expires_at: INVITATION.expires_at } };
    },
    "POST /api/v1/auth/invitations/accept": (req, body) => {
      client(req, body);
      invited(body.token);
      const u = { id: randomUUID(), email: INVITATION.email, name: body.name ?? INVITATION.name, fields: withValues(INVITATION.fields, body.fields) };
      return { status: 201, data: publicUser(u) };
    },
    "POST /api/v1/auth/login": async (req, body) => {
      client(req, body);
      const u = signIn({ email: body.email, password: body.password });
      return { status: 200, data: { ...(await issueTokens(u)), ...deviceGrant(body.device_token), user: publicUser(u) } };
    },
    "POST /api/v1/auth/login/mfa": async (req, body) => {
      client(req, body);
      const u = signIn(body.enrollment_token !== undefined ? body : { mfa_token: body.mfa_token ?? "", mfa_code: body.mfa_code ?? "" });
      return { status: 200, data: { ...(await issueTokens(u)), ...deviceGrant(body.device_token), recovery_codes: u.recoveryCodes, user: publicUser(u) } };
    },
    "POST /api/v1/auth/login/mfa/enroll": (req, body) => {
      client(req, body);
      enrollmentOf(body.enrollment_token).begun = true;
      return { status: 200, data: { secret: enrollee.secret, otpauth_uri: `otpauth://totp/Chabi:${enrollee.email}?secret=${enrollee.secret}`, expires_in: 600 } };
    },
    "POST /api/v1/auth/refresh": async (req, body) => {
      client(req, body);
      const sessionId = spendRefreshToken(body.refresh_token);
      return { status: 200, data: await issueTokens(sessions.get(sessionId).user, sessionId) };
    },
    "POST /api/v1/auth/logout": (req, body) => {
      client(req, body);
      const entry = refreshTokens.get(body.refresh_token);
      if (entry !== undefined) sessions.get(entry.sessionId).live = false;
      return { status: 204 };
    },
    "POST /api/v1/auth/introspect": async (req, body) => {
      client(req, body, true);
      const c = await claimsOf(body.token ?? "");
      // Every application of the token's tenant gets an answer (src/internal/service/auth.go, Introspect).
      if (c === undefined || c.tid !== "tenant-1") return { status: 200, data: { active: false } };
      return {
        status: 200,
        data: { active: true, sub: c.sub, tid: c.tid, client_id: c.client_id, sid: c.sid, email: c.email, roles: c.roles, permissions: c.permissions, iss: c.iss, exp: c.exp, iat: c.iat },
      };
    },
    "GET /api/v1/users/me": async (req) => {
      const u = await caller(req);
      return { status: 200, data: { ...publicUser(u), roles: u.roles, permissions: u.permissions } };
    },
    "PATCH /api/v1/users/me": async (req, body) => {
      const u = await caller(req);
      if (body.name === undefined && Object.keys(body.fields ?? {}).length === 0) throw new Fail(400, "validation_failed", "request validation failed", { name: "send a name or fields" });
      if (body.name !== undefined) u.name = body.name;
      u.fields = withValues(u.fields, body.fields);
      return { status: 200, data: { ...publicUser(u), roles: u.roles, permissions: u.permissions } };
    },
    "GET /api/v1/auth/sign-up-fields": (req) => {
      const query = new URL(req.url, "http://fake").searchParams;
      // A secret in the query is not read, so an application that has one is refused without Basic.
      client(req, { client_id: query.get("client_id") ?? undefined });
      return { status: 200, data: SIGN_UP_FIELDS };
    },
    "POST /api/v1/oauth/authorize": (req, body) => {
      // The client ID in the body is all this route reads about the application (handlers_oauth.go, authorize).
      // An unknown one is a bad request and not a failed authentication (src/internal/service/mfa.go, checkAuthorizeRequest).
      if (body.client_id !== clientId) throw new Fail(400, "invalid_client", "client_id does not name an active application");
      if (body.response_type !== "code" || body.code_challenge_method !== "S256" || !body.code_challenge) {
        throw new Fail(400, "invalid_request", "response_type must be code and code_challenge_method S256");
      }
      if (typeof body.redirect_uri !== "string" || body.redirect_uri === "") {
        throw new Fail(400, "invalid_redirect_uri", "redirect_uri is not registered for this application");
      }
      // The second step takes the place of the first: a request with both is refused (src/internal/service/mfa.go, errMixedSteps).
      const secondStep = Boolean(body.mfa_token) || Boolean(body.enrollment_token) || Boolean(body.mfa_code);
      if (secondStep && (Boolean(body.mfa_token) === Boolean(body.enrollment_token) || Boolean(body.email) || Boolean(body.password))) {
        throw new Fail(400, "invalid_request", "send mfa_token and mfa_code in place of email and password");
      }
      const u = signIn(body);
      const code = `code_${randomBytes(18).toString("base64url")}`;
      codes.set(code, { user: u, redirectUri: body.redirect_uri, challenge: body.code_challenge, scope: body.scope ?? "", nonce: body.nonce });
      const to = new URL(body.redirect_uri);
      to.searchParams.set("code", code);
      if (body.state) to.searchParams.set("state", body.state);
      to.searchParams.set("iss", issuer);
      return {
        status: 200,
        // The device is named here and not in the token answer (src/internal/service/mfa.go, authorization).
        data: { code, state: body.state, redirect_uri: body.redirect_uri, redirect_to: to.toString(), expires_in: 60, iss: issuer, recovery_codes: u.recoveryCodes, ...deviceGrant(body.device_token) },
      };
    },
    "POST /api/v1/oauth/token": async (req, body) => {
      const oauth = (status, error, description) => ({ status, plain: { error, error_description: description } });
      if (!(req.headers["content-type"] ?? "").startsWith("application/x-www-form-urlencoded")) {
        return oauth(400, "invalid_request", "body must be application/x-www-form-urlencoded");
      }
      const grant = body.grant_type;
      if (!["authorization_code", "refresh_token", "client_credentials"].includes(grant)) {
        return oauth(400, "unsupported_grant_type", "supported grants: authorization_code, refresh_token, client_credentials");
      }
      try {
        client(req, body, grant === "client_credentials");
      } catch {
        return oauth(401, "invalid_client", "client authentication failed");
      }
      const invalidGrant = () => oauth(400, "invalid_grant", "the authorization code or refresh token is invalid, expired or already used");
      if (grant === "client_credentials") {
        const access = await signAccessToken({ sub: clientId, email: undefined, roles: [], permissions: [] });
        return { status: 200, plain: { access_token: access, token_type: "Bearer", expires_in: accessTtl } };
      }
      if (grant === "refresh_token") {
        try {
          const sessionId = spendRefreshToken(body.refresh_token);
          return { status: 200, plain: await issueTokens(sessions.get(sessionId).user, sessionId) };
        } catch {
          return invalidGrant();
        }
      }
      const grantOf = codes.get(body.code);
      codes.delete(body.code); // single use, whatever comes of it
      const challenge = createHash("sha256").update(body.code_verifier ?? "").digest("base64url");
      if (grantOf === undefined || grantOf.redirectUri !== body.redirect_uri || grantOf.challenge !== challenge) return invalidGrant();
      const tokens = await issueTokens(grantOf.user);
      const plain = { ...tokens, scope: grantOf.scope || undefined };
      if (grantOf.scope.split(" ").includes("openid")) {
        plain.id_token = await signIdToken({ sub: grantOf.user.id, email: grantOf.user.email, name: grantOf.user.name, nonce: grantOf.nonce, sid: tokens.session_id });
      }
      return { status: 200, plain };
    },
  };

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });
  }

  function parseBody(req, text) {
    if (text === "") return {};
    if ((req.headers["content-type"] ?? "").startsWith("application/x-www-form-urlencoded")) {
      return Object.fromEntries(new URLSearchParams(text));
    }
    try {
      const value = JSON.parse(text);
      return value !== null && typeof value === "object" ? value : {};
    } catch {
      return {};
    }
  }

  const server = createServer(async (req, res) => {
    const requestId = randomUUID();
    const path = new URL(req.url, "http://fake").pathname;
    let entry;
    const send = (status, body, headers = {}) => {
      const dropped = (drops.get(path) ?? 0) > 0;
      if (entry !== undefined) entry.answer = { status, code: body?.error?.code ?? body?.error, delivered: !dropped };
      if (dropped) {
        drops.set(path, drops.get(path) - 1);
        res.destroy();
        return;
      }
      if (res.destroyed) return;
      const text = body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body);
      res.writeHead(status, {
        "X-Request-ID": requestId,
        ...(text === "" ? {} : { "Content-Type": typeof body === "string" ? "text/plain" : "application/json" }),
        ...headers,
      });
      res.end(text);
    };
    const envelopeError = (status, code, message, details, headers) =>
      send(status, { error: { code, message, ...(details ? { details } : {}) }, meta: { request_id: requestId } }, headers);

    try {
      const text = await readBody(req);
      const body = parseBody(req, text);
      entry = { method: req.method, path, url: req.url, headers: { ...req.headers }, body };
      const token = body.refresh_token;
      if (token !== undefined) entry.overlaps = requests.some((r) => r.path === path && r.answer === undefined && r.body.refresh_token === token);
      requests.push(entry);

      if (path === "/.well-known/jwks.json") {
        jwksFetches++;
        const moved = redirects.get(path)?.shift();
        if (moved) return send(moved.status, undefined, { Location: moved.location });
        if (jwksStall) {
          stalled.push(res);
          return;
        }
        if (jwksFail) return send(503, "upstream is down");
        return send(200, {
          keys: keys.flatMap((k) =>
            ALGORITHMS.map((alg) => ({ kty: "RSA", use: "sig", alg, kid: publishedKid(k.kid, alg), n: k.publicJwk.n, e: k.publicJwk.e })),
          ),
        }, { "Cache-Control": "public, max-age=300" });
      }

      const wait = delays.get(path);
      if (wait) await new Promise((r) => setTimeout(r, wait));

      const failure = failures.get(path)?.shift();
      if (failure) return envelopeError(failure.status, failure.code, failure.message, failure.details, failure.headers);

      const redirect = redirects.get(path)?.shift();
      if (redirect) return send(redirect.status, undefined, { Location: redirect.location });

      if (path === "/redirect") return send(307, undefined, { Location: "/api/v1/auth/login" });
      if (path === "/garbage") return send(200, "not json");

      const group = groupAnswer(req.method, path, req.headers, text, body);
      if (group !== undefined) {
        if (group.code !== undefined) return envelopeError(group.status, group.code, "refused by the fake");
        return group.data === undefined ? send(204) : send(group.status, { data: group.data, meta: { request_id: requestId } });
      }

      const handler = routes[`${req.method} ${path}`];
      if (handler === undefined) return envelopeError(404, "not_found", "no such route");
      const unknown = Object.keys(body).find((member) => KNOWN_MEMBERS[path] !== undefined && !KNOWN_MEMBERS[path].includes(member));
      if (unknown !== undefined) return envelopeError(400, "invalid_json", `request body must be a valid JSON object: unknown field "${unknown}"`);
      const answer = await handler(req, body);
      const change = answer.status < 300 ? changes.get(path)?.shift() : undefined;
      if (answer.plain !== undefined) return send(answer.status, change ? change(answer.plain) : answer.plain, { "Cache-Control": "no-store" });
      if (answer.data === undefined) return send(answer.status);
      return send(answer.status, { data: change ? change(answer.data) : answer.data, meta: { request_id: requestId } });
    } catch (e) {
      if (e instanceof Fail) return envelopeError(e.status, e.code, e.message, e.details);
      return envelopeError(500, "internal_error", "the fake failed");
    }
  });
  server.on("connection", (s) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  url = `http://127.0.0.1:${server.address().port}`;
  issuer = options.issuer ?? url;

  return {
    url,
    issuer,
    clientId,
    clientSecret,
    user,
    mfaUser,
    enrollee,
    enrollmentCode,
    /** The enrollee has no MFA again, so an enrollment token is good again. */
    forgetEnrollment() {
      delete enrollee.mfaCode;
    },
    keys,
    requests,
    jwks: {
      get fetches() {
        return jwksFetches;
      },
      /** Adds a key and signs with it from now on; `{ retire: true }` stops publishing the older ones. */
      rotate({ retire = false } = {}) {
        const key = { kid: `key-${++keyCount}`, ...newRsaKey() };
        if (retire) keys.length = 0;
        keys.push(key);
        return key;
      },
      /** While on, the key set answers 503. */
      fail(on = true) {
        jwksFail = on;
      },
      /** While on, the key set does not answer; turning it off drops the requests that were held. */
      stall(on = true) {
        jwksStall = on;
        if (!on) {
          for (const res of stalled) res.destroy();
          stalled = [];
        }
      },
    },
    /** The next call to the route fails once: `extra` is `{ code, message, details, headers }`. */
    failNext(route, status, extra = {}) {
      const list = failures.get(route) ?? [];
      list.push({ status, code: extra.code ?? DEFAULT_CODES[status] ?? "internal_error", message: extra.message ?? "the fake was told to fail", details: extra.details, headers: extra.headers });
      failures.set(route, list);
    },
    /**
     * The next call to the route that succeeds is answered with `change(data)` in place of
     * its data (for the token endpoint, of its whole answer). The call still happens: a code
     * is still issued, a refresh token still spent.
     */
    alterNext(route, change) {
      const list = changes.get(route) ?? [];
      list.push(change);
      changes.set(route, list);
    },
    /** The next call to the route is carried out (a refresh token is spent) and its answer is lost: the connection closes. */
    dropNext(route) {
      drops.set(route, (drops.get(route) ?? 0) + 1);
    },
    /** The next call to the route is answered with a redirect. */
    redirectNext(route, status, location) {
      const list = redirects.get(route) ?? [];
      list.push({ status, location });
      redirects.set(route, list);
    },
    /** Every call to the route waits `ms` before it is answered; 0 stops that. */
    delay(route, ms) {
      if (ms > 0) delays.set(route, ms);
      else delays.delete(route);
    },
    signAccessToken,
    signIdToken,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

/** The only bearer token that the routes of groups and of an administrator's invitations take. */
export const ADMIN_TOKEN = "ADMIN-TOKEN-MARKER";

// "color" is a member that the SDK does not know.
export const GROUP = Object.freeze({
  id: "group-1", tenant_id: "tenant-1", name: "support", description: "", color: "blue",
  created_at: "2026-12-30T10:00:00.5Z", updated_at: "2026-12-30T11:00:00Z",
});
export const ROLE = Object.freeze({
  id: "role-1", tenant_id: "tenant-1", name: "editor", description: "Edits", permissions: ["notes:write"], color: "red",
  created_at: "2026-12-30T10:00:00Z", updated_at: "2026-12-30T11:00:00Z",
});
export const MEMBER = Object.freeze({ id: "user-1", tenant_id: "tenant-1", email: "ada@example.com", name: "Ada", email_verified: true, status: "active" });

export const INVITATION_TOKEN = "chi_INVITE-TOKEN-MARKER-0123456789";
export const INVITATION = Object.freeze({
  id: "inv-1", tenant_id: "tenant-1", email: "grace@example.com", name: "Grace", status: "pending", role_ids: ["role-1"], group_ids: ["group-1"],
  fields: { team: "Research", badge: 7 }, invited_by_type: "user", invited_by: "user-1", mailed: true, color: "green",
  expires_at: "2027-01-06T10:00:00Z", created_at: "2026-12-30T10:00:00.5Z", updated_at: "2026-12-30T10:00:00.5Z",
});

/** What each route of groups answers. The fake keeps no groups; undefined is an answer without a body. */
const GROUP_ROUTES = new Map([
  ["POST tenants/*/groups", GROUP],
  ["GET tenants/*/groups", [GROUP]],
  ["GET tenants/*/groups/*", GROUP],
  ["PATCH tenants/*/groups/*", GROUP],
  ["DELETE tenants/*/groups/*", undefined],
  ["GET tenants/*/groups/*/roles", [ROLE]],
  ["PUT tenants/*/groups/*/roles/*", undefined],
  ["DELETE tenants/*/groups/*/roles/*", undefined],
  ["GET tenants/*/groups/*/members", [MEMBER]],
  ["PUT tenants/*/groups/*/members/*", undefined],
  ["DELETE tenants/*/groups/*/members/*", undefined],
  ["GET tenants/*/users/*/groups", [GROUP]],
]);

/** The members that the two routes of invitations with a body read. */
const SENDING = ["expires_in_seconds", "send_email"];
const INVITATION_BODIES = new Map([
  ["POST tenants/*/invitations", ["email", "name", "role_ids", "group_ids", "fields", ...SENDING]],
  ["POST tenants/*/invitations/*/resend", SENDING],
]);
/** What the others answer. */
const INVITATION_ROUTES = new Map([
  ["GET tenants/*/invitations", [INVITATION]],
  ["GET tenants/*/invitations/*", INVITATION],
  ["DELETE tenants/*/invitations/*", undefined],
]);

/** As groupAnswer, for the administrator's routes of invitations. The token is in an answer only if nothing was mailed. */
function invitationAnswer(route, headers, text, body) {
  const members = INVITATION_BODIES.get(route);
  if (members === undefined && !INVITATION_ROUTES.has(route)) return undefined;
  if (headers.authorization !== `Bearer ${ADMIN_TOKEN}`) return { status: 401, code: "unauthenticated" };
  if ("idempotency-key" in headers) return { status: 400, code: "validation_failed" };
  if (members === undefined) return text === "" ? { status: 200, data: INVITATION_ROUTES.get(route) } : { status: 400, code: "invalid_json" };
  if (Object.keys(body).some((name) => !members.includes(name))) return { status: 400, code: "invalid_json" };
  const mailed = body.send_email !== false;
  const data = { invitation: { ...INVITATION, mailed }, ...(mailed ? {} : { token: INVITATION_TOKEN }) };
  return { status: route.endsWith("/resend") ? 200 : 201, data };
}

/** The answer of a route of groups, `{ status, data }` or `{ status, code }`, and undefined for any other route. An encoded slash is a part of an ID. */
function groupAnswer(method, path, headers, text, body) {
  if (!path.startsWith("/api/v1/tenants/")) return undefined;
  const segments = path.slice("/api/v1/".length).split("/");
  const route = `${method} ${segments.map((segment, i) => (i % 2 === 1 ? "*" : segment)).join("/")}`;
  if (!GROUP_ROUTES.has(route)) return invitationAnswer(route, headers, text, body);
  if (headers.authorization !== `Bearer ${ADMIN_TOKEN}`) return { status: 401, code: "unauthenticated" };
  const takesBody = method === "POST" || method === "PATCH";
  if (takesBody !== (text !== "") || Object.keys(body).some((name) => name !== "name" && name !== "description")) return { status: 400, code: "invalid_json" };
  const data = GROUP_ROUTES.get(route);
  return { status: method === "POST" ? 201 : 200, data: takesBody ? { ...data, ...body } : data };
}

/** The values of a user after a request: null takes one away, and what is left out stays. The names are what the test chose, so there is no prototype. */
function withValues(have, given) {
  const values = Object.assign(Object.create(null), have);
  for (const [name, value] of Object.entries(given ?? {})) {
    if (value === null) delete values[name];
    else values[name] = value;
  }
  return values;
}

// "color" is a member that the SDK does not know.
export const SIGN_UP_FIELDS = Object.freeze([
  { name: "team", label: "Team", type: "string", options: ["Research", "Sales"], max_length: 40, required_at_sign_up: true, color: "blue" },
  { name: "badge", label: "Badge", type: "integer", options: [], max_length: 0, required_at_sign_up: false },
]);
