// The SDK against a real Chabi. `npm test` does not include this file; run.mjs runs it.
//
// Chabi has to be started with CHABI_MFA_KEY (for the MFA step), with
// CHABI_ID_TOKEN_ALG=RS512 (the algorithm of access tokens, so that only `token_use` tells
// an ID token apart) and with a rate limit that leaves room for the run. examples/setup.sh
// then makes the applications.
//
// No assertion here compares tokens or secrets as values: its message would print them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { ChabiApiError, MfaEnrollmentRequiredError, MfaRequiredError, SignedOutError, TokenError } from "../../dist/index.js";
import { PublicClient, createPkce, memoryStore } from "../../dist/client.js";
import { ConfidentialClient, RefreshGate } from "../../dist/server.js";
import { createVerifier } from "../../dist/verify.js";
import { readEnv } from "./env.mjs";
import { totp } from "./totp.mjs";

const { values: env, missing } = readEnv();
if (missing.length > 0) throw new Error(`not set: ${missing.join(", ")}`);

const LOOPBACK = /^(?:localhost|127\.0\.0\.1|\[::1\]|.*\.localhost)$/.test(new URL(env.CHABI_URL).hostname);
const connection = { baseUrl: env.CHABI_URL, issuer: env.CHABI_ISSUER, ...(LOOPBACK ? {} : { allowInsecureHttp: true }) };

/** `fetch`, and the paths it was called for. */
function counted() {
  const paths = [];
  const counting = (url, init) => {
    paths.push(new URL(url).pathname);
    return fetch(url, init);
  };
  return { fetch: counting, count: (path) => paths.filter((p) => p === path).length };
}

const JWKS = "/.well-known/jwks.json";
const REFRESH = "/api/v1/auth/refresh";

const app = new ConfidentialClient({ ...connection, clientId: env.CHABI_CLIENT_ID, clientSecret: env.CHABI_CLIENT_SECRET });
const otherApp = new ConfidentialClient({ ...connection, clientId: env.CHABI_OTHER_CLIENT_ID, clientSecret: env.CHABI_OTHER_CLIENT_SECRET });

const verifierFor = (audience, options = {}) =>
  createVerifier({
    issuer: env.CHABI_ISSUER,
    audience,
    jwksUrl: env.CHABI_URL.replace(/\/+$/, "") + JWKS,
    allowInsecureHttp: !LOOPBACK,
    ...options,
  });

const newUser = () => ({ email: `sdk-ts-${randomBytes(8).toString("hex")}@example.com`, password: "correct horse battery staple" });

/** Registers a user of its own for one test and signs in, both through `client`. */
async function signedUp(client = app) {
  const given = newUser();
  const user = await client.register(given);
  return { given, user, tokens: await client.login(given) };
}

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** The call was refused by Chabi with this status and this code. */
async function refused(promise, status, code) {
  const error = await rejection(promise);
  assert.ok(error instanceof ChabiApiError, String(error));
  assert.deepEqual([error.status, error.code], [status, code]);
  return error;
}

/** The verifier did not accept the token, for this reason. */
async function notAccepted(promise, reason) {
  const error = await rejection(promise);
  assert.ok(error instanceof TokenError, String(error));
  assert.deepEqual([error.code, error.reason], ["invalid_token", reason]);
}

test("live: register and sign in", async () => {
  const given = { ...newUser(), name: "Ada" };
  const user = await app.register(given);
  assert.ok(user.id);
  assert.deepEqual([user.email, user.name, user.emailVerified], [given.email, "Ada", false]);
  await refused(app.register(given), 409, "email_taken");
  await refused(app.login({ email: given.email, password: "not the password" }), 401, "invalid_credentials");

  const tokens = await app.login(given);
  assert.ok(tokens.accessToken && tokens.refreshToken && tokens.sessionId);
  assert.ok(tokens.expiresIn > 0 && tokens.expiresAt > Date.now());
  assert.deepEqual([tokens.user?.id, tokens.user?.email], [user.id, given.email]);
});

test("live: a real access token verifies and carries the claims", async () => {
  const { given, user, tokens } = await signedUp();
  const keys = counted();
  const verifier = verifierFor(env.CHABI_CLIENT_ID, { fetch: keys.fetch });
  const claims = await verifier.verify(tokens.accessToken);
  assert.equal(claims.iss, env.CHABI_ISSUER);
  assert.equal(claims.sub, user.id);
  assert.equal(claims.email, given.email);
  assert.deepEqual(claims.aud, [env.CHABI_CLIENT_ID]);
  assert.equal(claims.clientId, env.CHABI_CLIENT_ID);
  assert.equal(claims.sid, tokens.sessionId);
  assert.equal(keys.count(JWKS), 1);
  assert.equal((await verifier.authenticate(`Bearer ${tokens.accessToken}`)).sub, user.id);
  assert.equal(keys.count(JWKS), 1, "the second verification needs no request");
});

test("live: a token of another application is refused", async () => {
  // Both applications are of one tenant, so its users can sign in to either.
  const { given, user } = await signedUp();
  await refused(otherApp.register(given), 409, "email_taken");
  const { accessToken } = await otherApp.login(given);
  assert.equal((await verifierFor(env.CHABI_OTHER_CLIENT_ID).verify(accessToken)).sub, user.id, "it is a good token, for the other one");
  await notAccepted(verifierFor(env.CHABI_CLIENT_ID).verify(accessToken), "aud");
});

test("live: a real ID token is refused", async () => {
  const { given, user } = await signedUp();
  const redirectUri = env.CHABI_VERIFY_REDIRECT_URI;
  const pkce = await createPkce();
  const { code } = await app.authorize({ ...given, redirectUri, pkce, scope: "openid email" });
  const tokens = await app.exchangeCode({ code, redirectUri, verifier: pkce.verifier });
  assert.ok(tokens.idToken);
  const verifier = verifierFor(env.CHABI_CLIENT_ID);
  assert.equal((await verifier.verify(tokens.accessToken)).sub, user.id);
  await notAccepted(verifier.verify(tokens.idToken), "token_use");
  // Were it another algorithm, a verifier for access tokens alone would refuse it for that.
  const algorithmOf = (token) => JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString("utf8")).alg;
  assert.equal(algorithmOf(tokens.idToken), algorithmOf(tokens.accessToken), "start Chabi with CHABI_ID_TOKEN_ALG=RS512");
});

test("live: tampered and garbage tokens are refused", async () => {
  const { user, tokens } = await signedUp();
  const verifier = verifierFor(env.CHABI_CLIENT_ID);
  assert.equal((await verifier.verify(tokens.accessToken)).sub, user.id);
  const [header, payload, signature] = tokens.accessToken.split(".");
  const flipped = signature.slice(0, 10) + (signature[10] === "A" ? "B" : "A") + signature.slice(11);
  await notAccepted(verifier.verify([header, payload, flipped].join(".")), "signature");
  await notAccepted(verifier.verify("not-a-token"), "malformed");
});

test("live: refresh rotates and reuse ends the session", async () => {
  const { tokens } = await signedUp();
  const next = await app.refresh(tokens.refreshToken);
  assert.ok(next.refreshToken && next.refreshToken !== tokens.refreshToken, "a new refresh token");
  assert.ok(next.accessToken !== tokens.accessToken, "a new access token");
  assert.equal(next.sessionId, tokens.sessionId);
  await refused(app.refresh(tokens.refreshToken), 401, "refresh_token_reused");
  // The new one was never used. It is refused because the session is gone.
  await refused(app.refresh(next.refreshToken), 401, "invalid_refresh_token");
});

test("live: introspection sees a sign-out that offline verification cannot", async () => {
  const { given, user, tokens } = await signedUp();
  const live = await app.introspect(tokens.accessToken);
  assert.deepEqual([live.active, live.sub, live.email, live.clientId], [true, user.id, given.email, env.CHABI_CLIENT_ID]);
  await app.logout(tokens.refreshToken);
  assert.equal((await app.introspect(tokens.accessToken)).active, false);
  assert.equal((await verifierFor(env.CHABI_CLIENT_ID).verify(tokens.accessToken)).sub, user.id);
});

test("live: client credentials", async () => {
  const tokens = await app.clientCredentials();
  assert.ok(tokens.refreshToken === undefined, "no refresh token");
  const claims = await verifierFor(env.CHABI_CLIENT_ID).verify(tokens.accessToken);
  assert.equal(claims.sub, env.CHABI_CLIENT_ID);
  assert.equal(claims.sid, undefined);
});

/**
 * Starts contract/server.mjs on a free port and returns `get(path, token)`, which gives the
 * status and the error code of the answer. It is stopped when the test ends.
 */
async function contractApp(t, settings = {}) {
  const { CHABI_URL, CHABI_ISSUER, CHABI_CLIENT_ID, CHABI_CLIENT_SECRET } = env;
  const child = spawn(process.execPath, [fileURLToPath(new URL("../../contract/server.mjs", import.meta.url))], {
    env: { ...process.env, CHABI_URL, CHABI_ISSUER, CHABI_CLIENT_ID, CHABI_CLIENT_SECRET, ...settings, PORT: "0" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  const closed = new Promise((resolve) => child.once("close", resolve));
  t.after(() => {
    child.kill();
    return closed;
  });
  const url = await new Promise((resolve, reject) => {
    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk;
      const started = /on (http:\/\/127\.0\.0\.1:\d+) /.exec(output);
      if (started) resolve(started[1]);
    });
    child.once("error", reject);
    child.once("close", (code) => reject(new Error(`the contract application ended with code ${code} before it listened`)));
  });
  return async (path, token) => {
    const response = await fetch(url + path, { headers: { Authorization: `Bearer ${token}` } });
    return [response.status, (await response.json()).error?.code];
  };
}

test("live: the contract application refuses a token of another application", async (t) => {
  const get = await contractApp(t);
  const own = (await signedUp()).tokens.accessToken;
  const foreign = (await signedUp(otherApp)).tokens.accessToken;
  // Chabi itself says that the token is active, so only the check of the client can refuse it.
  assert.equal((await app.introspect(foreign)).active, true);
  for (const path of ["/me", "/me/live"]) {
    assert.deepEqual(await get(path, own), [200, undefined], path);
    assert.deepEqual(await get(path, foreign), [401, "invalid_token"], path);
  }
});

test("live: the contract application accepts the configured algorithm only", async (t) => {
  const { accessToken } = (await signedUp()).tokens;
  const { alg } = JSON.parse(Buffer.from(accessToken.split(".")[0], "base64url").toString());
  const right = await contractApp(t, { CHABI_ACCESS_TOKEN_ALG: alg });
  assert.deepEqual(await right("/me", accessToken), [200, undefined]);
  const wrong = await contractApp(t, { CHABI_ACCESS_TOKEN_ALG: alg === "RS256" ? "RS384" : "RS256" });
  assert.deepEqual(await wrong("/me", accessToken), [401, "invalid_token"]);
});

/** A public client and the tokens of a user of its own, who signed in with PKCE. */
async function pkceSignIn(fetch) {
  const client = new PublicClient({ ...connection, clientId: env.CHABI_PKCE_CLIENT_ID, fetch });
  const given = newUser();
  const user = await client.register(given);
  return { client, given, user, tokens: await client.signInWithPkce({ ...given, redirectUri: env.CHABI_PKCE_REDIRECT_URI }) };
}

test("live: PKCE sign-in as a public application", async () => {
  const { client, given, user, tokens } = await pkceSignIn();
  assert.ok(tokens.refreshToken);
  const claims = await verifierFor(env.CHABI_PKCE_CLIENT_ID).verify(tokens.accessToken);
  assert.deepEqual([claims.sub, claims.sid], [user.id, tokens.sessionId]);
  assert.equal((await client.profile(tokens.accessToken)).email, given.email);
});

test("live: twenty concurrent callers cause one refresh and the session survives", async () => {
  const calls = counted();
  const { client, tokens } = await pkceSignIn(calls.fetch);
  const store = memoryStore();
  const session = client.session({ store });
  await session.adopt(tokens);

  const all = await Promise.all(Array.from({ length: 20 }, () => session.accessToken({ rejected: tokens.accessToken })));
  assert.equal(new Set(all).size, 1, "all get the same token");
  assert.ok(all[0] !== tokens.accessToken, "and it is a new one");
  assert.equal(calls.count(REFRESH), 1);
  // Had one refresh token been used twice, Chabi would have ended the session.
  const next = await session.accessToken({ rejected: all[0] });
  assert.ok(next !== all[0], "the session goes on");
  assert.equal(calls.count(REFRESH), 2);

  // At the sign-out Chabi ends it too, not only this device.
  const last = await store.load();
  await session.signOut();
  assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
  assert.equal((await app.introspect(next)).active, false);
  await refused(client.refresh(last), 401, "invalid_refresh_token");

  // The same on a server, where the requests of one user meet in the gate.
  const { tokens: held } = await signedUp();
  const sent = []; // what each request says of the user it is made for
  const server = new ConfidentialClient({
    ...connection,
    clientId: env.CHABI_CLIENT_ID,
    clientSecret: env.CHABI_CLIENT_SECRET,
    fetch: (url, init) => {
      const headers = new Headers(init.headers);
      sent.push([headers.get("x-forwarded-for"), headers.get("user-agent")]);
      return fetch(url, init);
    },
  });
  const gate = new RefreshGate({ refresh: (token, call) => server.refresh(token, call) });
  const call = { forwarded: { ip: "203.0.113.7", userAgent: "live test" } };
  const told = ["203.0.113.7", "live test"];
  const answers = await Promise.all(Array.from({ length: 20 }, () => gate.refresh(held.refreshToken, held.sessionId, call)));
  assert.deepEqual(sent, [told], "one refresh, made for the user");
  assert.equal(new Set(answers.map((answer) => answer?.accessToken)).size, 1);
  assert.equal((await gate.refresh(answers[0].refreshToken, held.sessionId, call))?.sessionId, held.sessionId);
  assert.deepEqual(sent, [told, told]);
});

test("live: the MFA step with a recovery code", async () => {
  const { given, user, tokens } = await signedUp();
  const bearer = tokens.accessToken;
  const setup = await app.request("POST", "/api/v1/users/me/mfa/totp", { bearer, body: { password: given.password } }).catch((error) => {
    if (error.status === 403 && error.code === "mfa_unavailable") assert.fail("start Chabi with CHABI_MFA_KEY");
    throw error;
  });
  const { recovery_codes: recoveryCodes } = await app.request("POST", "/api/v1/users/me/mfa/totp/confirm", {
    bearer,
    body: { mfa_code: totp(setup.secret, Date.now()) },
  });
  assert.ok(Array.isArray(recoveryCodes) && recoveryCodes.length > 0);

  const step = await rejection(app.login(given));
  assert.ok(step instanceof MfaRequiredError, String(step));
  const { mfaToken } = step;
  assert.ok(mfaToken !== "" && step.expiresIn > 0);
  await refused(app.loginMfa({ mfaToken, mfaCode: "000000" }), 401, "invalid_mfa_code");
  // After a wrong code the same mfaToken still works, once.
  const signedIn = await app.loginMfa({ mfaToken, mfaCode: recoveryCodes[0] });
  assert.ok(signedIn.refreshToken);
  assert.equal(signedIn.user?.id, user.id);
  await refused(app.loginMfa({ mfaToken, mfaCode: recoveryCodes[1] }), 401, "invalid_mfa_token");

  // The same user in the public application: signInWithPkce takes both steps, as the README shows.
  const client = new PublicClient({ ...connection, clientId: env.CHABI_PKCE_CLIENT_ID });
  const redirectUri = env.CHABI_PKCE_REDIRECT_URI;
  const second = await rejection(client.signInWithPkce({ ...given, redirectUri }));
  assert.ok(second instanceof MfaRequiredError, String(second));
  assert.ok(second.mfaToken !== "" && second.expiresIn > 0);
  await refused(client.signInWithPkce({ mfaToken: second.mfaToken, mfaCode: "000000", redirectUri }), 401, "invalid_mfa_code");
  const throughPkce = await client.signInWithPkce({ mfaToken: second.mfaToken, mfaCode: recoveryCodes[2], redirectUri });
  assert.ok(throughPkce.refreshToken);
  const claims = await verifierFor(env.CHABI_PKCE_CLIENT_ID).verify(throughPkce.accessToken);
  assert.deepEqual([claims.sub, claims.sid], [user.id, throughPkce.sessionId]);
});

test("live: the set-up of MFA that a tenant requires", async () => {
  // A tenant of its own: the rule would end the sessions of the others.
  const admin = (method, path, body) => app.request(method, `/api/v1/tenants${path}`, { bearer: env.CHABI_ADMIN_KEY, body });
  const tenant = await admin("POST", "", { slug: `sdk-ts-mfa-${randomBytes(8).toString("hex")}`, name: "MFA required" });
  const policy = await admin("PATCH", `/${tenant.id}/policy`, { mfa_required: "all" });
  assert.equal(policy.mfa_required, "all");
  const redirectUri = env.CHABI_PKCE_REDIRECT_URI;
  const web = await admin("POST", `/${tenant.id}/applications`, { name: "web", type: "confidential", redirect_uris: [redirectUri] });
  const native = await admin("POST", `/${tenant.id}/applications`, { name: "native", type: "public", redirect_uris: [redirectUri] });
  const server = new ConfidentialClient({ ...connection, clientId: web.client_id, clientSecret: web.client_secret });
  const program = new PublicClient({ ...connection, clientId: native.client_id });

  const required = async (promise) => {
    const error = await rejection(promise);
    assert.ok(error instanceof MfaEnrollmentRequiredError, String(error));
    assert.deepEqual([error.status, error.code], [401, "mfa_enrollment_required"]);
    assert.ok(error.enrollmentToken !== "" && error.expiresIn > 0);
    return error.enrollmentToken;
  };
  const signedIn = async (tokens, clientId, user) => {
    assert.ok(tokens.refreshToken);
    assert.equal(tokens.recoveryCodes?.length, 10);
    assert.equal((await verifierFor(clientId).verify(tokens.accessToken)).sub, user.id);
  };

  // On a server, with the password route.
  const given = newUser();
  const user = await server.register(given);
  const enrollmentToken = await required(server.login(given));
  const setup = await server.beginMfaEnrollment({ enrollmentToken });
  assert.ok(setup.otpauthUri.startsWith("otpauth://") && setup.expiresIn > 0);
  await refused(server.loginMfa({ enrollmentToken, mfaCode: "000000" }), 401, "invalid_mfa_code");
  const tokens = await server.loginMfa({ enrollmentToken, mfaCode: totp(setup.secret, Date.now()) });
  await signedIn(tokens, web.client_id, user);
  assert.equal((await server.refresh(tokens.refreshToken)).sessionId, tokens.sessionId);
  await refused(server.beginMfaEnrollment({ enrollmentToken }), 401, "invalid_enrollment_token");
  // From now on it is the usual second step.
  const step = await rejection(server.login(given));
  assert.ok(step instanceof MfaRequiredError, String(step));
  await server.loginMfa({ mfaToken: step.mfaToken, mfaCode: tokens.recoveryCodes[0] });

  // Through authorize, whose answer is checked for its state and issuer.
  const other = newUser();
  const second = await server.register(other);
  const pkce = await createPkce();
  const forCode = await required(server.authorize({ ...other, redirectUri, pkce }));
  const app2 = await server.beginMfaEnrollment({ enrollmentToken: forCode });
  const authorization = await server.authorize({ enrollmentToken: forCode, mfaCode: totp(app2.secret, Date.now()), redirectUri, pkce });
  assert.equal(authorization.recoveryCodes?.length, 10);
  const exchanged = await server.exchangeCode({ code: authorization.code, redirectUri, verifier: pkce.verifier });
  assert.equal((await verifierFor(web.client_id).verify(exchanged.accessToken)).sub, second.id);

  // In a program on the user's computer, with a session.
  const own = newUser();
  const third = await program.register(own);
  const forProgram = await required(program.signInWithPkce({ ...own, redirectUri }));
  const app3 = await program.beginMfaEnrollment({ enrollmentToken: forProgram });
  const held = await program.signInWithPkce({ enrollmentToken: forProgram, mfaCode: totp(app3.secret, Date.now()), redirectUri });
  await signedIn(held, native.client_id, third);
  const session = program.session();
  await session.adopt(held);
  const replaced = await session.accessToken({ rejected: held.accessToken });
  assert.equal((await verifierFor(native.client_id).verify(replaced)).sub, third.id);
});

test("live: user fields", async () => {
  // A tenant of its own, so that no other test has to fill in what this one requires.
  const admin = (method, path, body) => app.request(method, `/api/v1/tenants${path}`, { bearer: env.CHABI_ADMIN_KEY, body });
  const tenant = await admin("POST", "", { slug: `sdk-ts-fields-${randomBytes(8).toString("hex")}`, name: "User fields" });
  const declare = (field) => admin("POST", `/${tenant.id}/user-fields`, field);
  await declare({ name: "team", label: "Team", type: "string", options: ["Research", "Sales"], edit: "user", required_at_sign_up: true });
  await declare({ name: "badge", label: "Badge", type: "integer", edit: "user" });
  await declare({ name: "constructor", label: "Constructor", type: "boolean", edit: "user" });
  await declare({ name: "note", label: "Note", type: "string" });
  const token_fields = ["team", "badge", "constructor"];
  const web = await admin("POST", `/${tenant.id}/applications`, { name: "web", type: "confidential", token_fields });
  const native = await admin("POST", `/${tenant.id}/applications`, { name: "native", type: "public" });

  const most = Number.MAX_SAFE_INTEGER;
  const values = (members) => Object.assign(Object.create(null), members);
  for (const [client, clientId, listed] of [
    [new ConfidentialClient({ ...connection, clientId: web.client_id, clientSecret: web.client_secret }), web.client_id, true],
    [new PublicClient({ ...connection, clientId: native.client_id }), native.client_id, false],
  ]) {
    const form = await client.signUpFields();
    // By name: fields made in the same millisecond come in any order.
    const byName = form.map(({ raw, ...field }) => field).sort((a, b) => (a.name < b.name ? -1 : 1));
    assert.deepEqual(byName, [
      { name: "badge", label: "Badge", type: "integer", options: [], maxLength: 0, requiredAtSignUp: false },
      { name: "constructor", label: "Constructor", type: "boolean", options: [], maxLength: 0, requiredAtSignUp: false },
      { name: "team", label: "Team", type: "string", options: ["Research", "Sales"], maxLength: 200, requiredAtSignUp: true },
    ]);

    const given = newUser();
    for (const [fields, key] of [[undefined, "team"], [{ team: "Legal" }, "team"], [{ team: "Sales", badge: 1.5 }, "badge"], [{ team: "Sales", note: "x" }, "note"], [{ team: "\ud800" }, "team"]]) {
      const error = await refused(client.register({ ...given, fields }), 400, "validation_failed");
      assert.deepEqual(Object.keys(error.details), [`fields.${key}`]);
    }
    const user = await client.register({ ...given, fields: { team: "Research", badge: most, constructor: false } });
    assert.deepEqual(user.fields, values({ team: "Research", badge: most, constructor: false }));

    const tokens = await client.login(given);
    assert.deepEqual(tokens.user.fields, user.fields);
    const claims = await verifierFor(clientId).verify(tokens.accessToken);
    assert.deepEqual(claims.fields, listed ? user.fields : values({}));

    const profile = await client.updateProfile(tokens.accessToken, { fields: { badge: -most, constructor: null } });
    assert.deepEqual(profile.fields, values({ team: "Research", badge: -most }));
    assert.deepEqual((await client.updateProfile(tokens.accessToken, { name: "Ada" })).fields, profile.fields);
    assert.deepEqual((await client.profile(tokens.accessToken)).fields, profile.fields);
    await refused(client.updateProfile(tokens.accessToken, {}), 400, "validation_failed");
  }
});

test("live: an invitation while sign-up is closed", async () => {
  const bearer = env.CHABI_ADMIN_KEY;
  const admin = (method, path, body) => app.request(method, `/api/v1/tenants${path}`, { bearer, body });
  const { id: tenant } = await admin("POST", "", { slug: `sdk-ts-invite-${randomBytes(8).toString("hex")}`, name: "Invitations" });
  const { id: writer } = await admin("POST", `/${tenant}/roles`, { name: "writer" });
  await admin("POST", `/${tenant}/user-fields`, { name: "team", label: "Team", type: "string", edit: "user" });
  const web = await admin("POST", `/${tenant}/applications`, { name: "web", type: "confidential" });
  const native = await admin("POST", `/${tenant}/applications`, { name: "native", type: "public" });
  await admin("PATCH", `/${tenant}/policy`, { sign_up: "invited" });
  const server = new ConfidentialClient({ ...connection, clientId: web.client_id, clientSecret: web.client_secret });
  const program = new PublicClient({ ...connection, clientId: native.client_id });
  const crew = await server.createGroup(bearer, tenant, { name: "crew" });

  // The person goes through each of the two clients once.
  for (const [client, clientId, accepted, name, team] of [
    [server, web.client_id, {}, "Grace", "Sales"],
    [program, native.client_id, { name: "", fields: { team: null } }, "", undefined],
  ]) {
    const given = newUser();
    await refused(client.register(given), 403, "sign_up_closed");
    const sent = await server.createInvitation(bearer, tenant, {
      email: given.email, name: "Grace", roleIds: [writer], groupIds: [crew.id], fields: { team: "Sales" }, expiresInSeconds: 3600, sendEmail: false,
    });
    const { id, status, roleIds, groupIds, fields, mailed, invitedByType, expiresAt, createdAt } = sent.invitation;
    assert.deepEqual([status, roleIds, groupIds, fields.team, mailed, invitedByType], ["pending", [writer], [crew.id], "Sales", false, "root"]);
    assert.equal(Math.round((Date.parse(expiresAt) - Date.parse(createdAt)) / 1000), 3600);
    assert.ok(sent.token);

    // With nothing given Chabi mails it, and keeps the token to itself.
    const again = await server.resendInvitation(bearer, tenant, id);
    assert.deepEqual([again.invitation.id, again.invitation.mailed, again.token === undefined], [id, true, true]);
    await refused(client.inspectInvitation(sent.token), 400, "invalid_verification_token");
    const { token } = await server.resendInvitation(bearer, tenant, id, { sendEmail: false });
    const info = await client.inspectInvitation(token);
    assert.deepEqual([info.tenantName, info.email, info.name], ["Invitations", given.email, "Grace"]);

    await refused(client.acceptInvitation({ token, password: "short" }), 400, "validation_failed");
    const user = await client.acceptInvitation({ token, password: given.password, ...accepted });
    assert.deepEqual([user.email, user.name, user.fields.team, user.emailVerified], [given.email, name, team, false]);
    await refused(client.acceptInvitation({ token, password: given.password }), 400, "invalid_verification_token");
    const tokens = await client.login(given);
    const claims = await verifierFor(clientId).verify(tokens.accessToken);
    assert.deepEqual([claims.sub, claims.roles], [user.id, ["writer"]]);

    const closed = await server.getInvitation(bearer, tenant, id);
    assert.deepEqual([closed.status, closed.userId, { ...closed.fields }], ["accepted", user.id, {}]);
    assert.ok(closed.closedAt);
    await refused(server.revokeInvitation(bearer, tenant, id), 409, "invitation_closed");
    await refused(server.createInvitation(bearer, tenant, { email: given.email }), 409, "email_taken");
  }

  const { invitation } = await server.createInvitation(bearer, tenant, { email: newUser().email });
  await server.revokeInvitation(bearer, tenant, invitation.id);
  assert.deepEqual((await server.listInvitations(bearer, tenant, { status: "revoked" })).map(({ id }) => id), [invitation.id]);
  assert.equal((await server.listInvitations(bearer, tenant)).length, 3);
  assert.equal((await server.listInvitations(bearer, tenant, { limit: 1, offset: 1, status: "accepted" })).length, 1);
});
