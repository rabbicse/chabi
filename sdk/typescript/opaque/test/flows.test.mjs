import { test } from "node:test";
import assert from "node:assert/strict";
import { signUp, signIn, resetPassword, changePassword, ChabiOpaqueError } from "../dist/index.js";
import { fakeChabi } from "./fake-chabi.mjs";

const B64 = /^[A-Za-z0-9_-]+$/;
const PW = "correct-horse-1234";
const EMAIL = "ada@example.com";
const FORBIDDEN = ["password", "exportKey", "export_key", "sessionKey", "clientLoginState", "clientRegistrationState"];

const rejects = (p, status, code) =>
  assert.rejects(p, (e) => e instanceof ChabiOpaqueError && e.status === status && e.code === code);

test("sign up then sign in", async () => {
  const { transport, requests } = await fakeChabi();
  await signUp(transport, { email: EMAIL, password: PW });
  await signIn(transport, { email: EMAIL, password: PW });
  assert.deepEqual(requests.map((r) => r.op), ["register/start", "register/finish", "login/start", "login/finish"]);
  const keys = requests.map((r) => Object.keys(r.body).sort());
  assert.deepEqual(keys, [
    ["email", "registration_request"],
    ["record", "registration_id"],
    ["email", "ke1"],
    ["ke3", "login_id"],
  ].map((k) => k.sort()));
  for (const [i, r] of requests.entries()) {
    for (const [k, v] of Object.entries(r.body)) {
      if (["registration_request", "record", "ke1", "ke3"].includes(k)) assert.match(v, B64, `${i} ${k}`);
    }
  }
});

test("the password never leaves", async () => {
  const { transport, requests } = await fakeChabi();
  const pw = "n0-leak-pw-" + "xyzzy";
  const up = await signUp(transport, { email: EMAIL, password: pw });
  const out = await signIn(transport, { email: EMAIL, password: pw });
  await resetPassword(transport, { token: "chp_x", password: pw });
  await changePassword(transport, { accessToken: "t", password: pw });
  assert.ok(requests.length >= 8);
  for (const r of requests) {
    assert.ok(!JSON.stringify(r.body).includes(pw));
    for (const k of FORBIDDEN) assert.ok(!(k in r.body), `${r.op} has ${k}`);
  }
  for (const k of FORBIDDEN) assert.ok(!(k in out));
  for (const k of FORBIDDEN) assert.ok(!(k in up), `signUp result has ${k}`);
});

test("wrong password fails locally", async () => {
  const { transport, requests } = await fakeChabi();
  await signUp(transport, { email: EMAIL, password: PW });
  requests.length = 0;
  await rejects(signIn(transport, { email: EMAIL, password: "another-pw-9999" }), 401, "invalid_credentials");
  assert.deepEqual(requests.map((r) => r.op), ["login/start"]);
});

test("unknown email looks like a wrong password", async () => {
  const { transport, requests } = await fakeChabi();
  await rejects(signIn(transport, { email: "nobody@example.com", password: PW }), 401, "invalid_credentials");
  assert.deepEqual(requests.map((r) => r.op), ["login/start"]);
});

test("server errors pass through", async () => {
  const err = new ChabiOpaqueError(423, "account_locked", "locked", { retry_after_seconds: "60" });
  const calls = [];
  const t = async (op) => {
    calls.push(op);
    throw err;
  };
  await assert.rejects(signIn(t, { email: EMAIL, password: PW }), (e) => e === err);
  assert.deepEqual(calls, ["login/start"]);
});

test("malformed server messages", async () => {
  const { transport } = await fakeChabi();
  await signUp(transport, { email: EMAIL, password: PW });
  const cases = [
    { ke2: "!!" },
    { ke2: "AAAA" },
    { login_id: undefined },
  ];
  for (const c of cases) {
    const ops = [];
    const t = async (op, body, tok) => {
      ops.push(op);
      const a = await transport(op, body, tok);
      return { ...a, ...c };
    };
    await rejects(signIn(t, { email: EMAIL, password: PW }), 502, "invalid_response");
    assert.ok(!ops.includes("login/finish"));
  }
  const ops = [];
  const t = async (op, body, tok) => {
    ops.push(op);
    const a = await transport(op, body, tok);
    return { ...a, registration_response: "AAAA" };
  };
  await rejects(signUp(t, { email: "b@example.com", password: PW }), 502, "invalid_response");
  assert.ok(!ops.includes("register/finish"));
});

test("NFC: decomposed sign-up, composed sign-in", async () => {
  const { transport } = await fakeChabi();
  await signUp(transport, { email: EMAIL, password: "café-pw-1234" });
  await signIn(transport, { email: EMAIL, password: "café-pw-1234" });
});

test("reset and change", async () => {
  const { transport, requests } = await fakeChabi();
  await resetPassword(transport, { token: "chp_x", password: PW });
  assert.deepEqual(requests.map((r) => r.op), ["reset/start", "reset/finish"]);
  assert.deepEqual(Object.keys(requests[0].body).sort(), ["registration_request", "token"]);
  assert.deepEqual(Object.keys(requests[1].body).sort(), ["record", "registration_id", "token"]);
  assert.equal(requests[0].body.token, "chp_x");
  requests.length = 0;
  await changePassword(transport, { accessToken: "t", password: "new-pw-5678" });
  assert.deepEqual(requests.map((r) => r.op), ["me/start", "me/finish"]);
  assert.ok(requests.every((r) => r.accessToken === "t"));
  // the fake keys "me" and "reset" records by fixed emails; sign in as the one just set
  await signIn(transport, { email: "me@example.com", password: "new-pw-5678" });
});

test("mfa_required passes through", async () => {
  const { transport } = await fakeChabi();
  await signUp(transport, { email: EMAIL, password: PW });
  const t = async (op, body, tok) => {
    if (op === "login/finish") throw new ChabiOpaqueError(401, "mfa_required", "mfa", { mfa_token: "m" });
    return transport(op, body, tok);
  };
  await assert.rejects(signIn(t, { email: EMAIL, password: PW }), (e) => e.code === "mfa_required" && e.details.mfa_token === "m");
});

test("name goes in register/start and deviceToken in login/finish", async () => {
  const { transport, requests } = await fakeChabi();
  await signUp(transport, { email: EMAIL, password: PW, name: "Ada" });
  await signIn(transport, { email: EMAIL, password: PW, deviceToken: "dev-token-1" });
  const find = (op) => requests.find((r) => r.op === op).body;
  assert.equal(find("register/start").name, "Ada");
  assert.equal(find("login/finish").device_token, "dev-token-1");
  // and neither key appears when the caller gives none
  requests.length = 0;
  await signIn(transport, { email: EMAIL, password: PW });
  assert.ok(!("device_token" in find("login/finish")));
});
