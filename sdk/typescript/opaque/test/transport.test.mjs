import { test } from "node:test";
import assert from "node:assert/strict";
import {
  SUITE,
  KEY_STRETCHING,
  normalizePassword,
  ChabiOpaqueError,
  CHABI_PATHS,
  fetchTransport,
} from "../dist/index.js";

const OPS = ["login/start", "login/finish", "register/start", "register/finish", "reset/start", "reset/finish", "invitation/start", "invitation/finish", "me/start", "me/finish"];
const WITH_CLIENT = new Set(["login/start", "login/finish", "register/start", "register/finish", "reset/start", "invitation/start", "invitation/finish"]);
const PATHS = {
  "login/start": "/api/v1/auth/opaque/login/start",
  "login/finish": "/api/v1/auth/opaque/login/finish",
  "register/start": "/api/v1/auth/opaque/register/start",
  "register/finish": "/api/v1/auth/opaque/register/finish",
  "reset/start": "/api/v1/auth/opaque/reset/start",
  "reset/finish": "/api/v1/auth/opaque/reset/finish",
  "invitation/start": "/api/v1/auth/opaque/invitation/start",
  "invitation/finish": "/api/v1/auth/opaque/invitation/finish",
  "me/start": "/api/v1/users/me/opaque/start",
  "me/finish": "/api/v1/users/me/opaque/finish",
};

function recorder(respond) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    return respond ? respond() : new Response('{"data":{}}', { status: 200 });
  };
  return { calls, fetch };
}

test("KEY_STRETCHING is pinned", () => {
  assert.deepStrictEqual(KEY_STRETCHING, { "argon2id-custom": { iterations: 3, memory: 65536, parallelism: 4 } });
  assert.ok(Object.isFrozen(KEY_STRETCHING));
  assert.ok(Object.isFrozen(KEY_STRETCHING["argon2id-custom"]));
  assert.equal(SUITE, 1);
});

test("normalizePassword", () => {
  assert.equal(normalizePassword("éx"), "éx");
  assert.equal(normalizePassword("éx"), "éx");
  assert.throws(() => normalizePassword(""), (e) => e instanceof ChabiOpaqueError && e.code === "invalid_input");
});

test("paths and client fields", async () => {
  assert.deepStrictEqual({ ...CHABI_PATHS }, PATHS);
  for (const base of ["https://chabi.test", "https://chabi.test/"]) {
    const r = recorder();
    const t = fetchTransport({ baseUrl: base, clientId: "cid", fetch: r.fetch });
    for (const op of OPS) {
      await t(op, { x: "y" }, op.startsWith("me/") ? "t0k" : undefined);
    }
    assert.equal(r.calls.length, OPS.length);
    OPS.forEach((op, i) => {
      const { url, init } = r.calls[i];
      assert.equal(url, "https://chabi.test" + PATHS[op]);
      assert.equal(init.method, "POST");
      const body = JSON.parse(init.body);
      assert.equal("client_id" in body, WITH_CLIENT.has(op), op);
      if (WITH_CLIENT.has(op)) assert.equal(body.client_id, "cid");
      assert.equal(body.x, "y");
      assert.equal(init.headers["Content-Type"], "application/json");
      assert.equal(init.headers.Accept, "application/json");
      if (op.startsWith("me/")) assert.equal(init.headers.Authorization, "Bearer t0k");
      else assert.equal(init.headers.Authorization, undefined);
    });
  }
});

test("refuses client secrets", async () => {
  assert.throws(() => fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", clientSecret: "s" }), TypeError);
  assert.throws(() => fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", client_secret: "s" }), TypeError);
  const r = recorder();
  const t = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: r.fetch });
  for (const op of OPS) await t(op, {}, "tok");
  for (const { init } of r.calls) {
    assert.ok(!("client_secret" in JSON.parse(init.body)));
    assert.ok(!String(init.headers.Authorization ?? "").startsWith("Basic"));
  }
});

test("refuses an Authorization header in options", async () => {
  for (const name of ["Authorization", "authorization", "AUTHORIZATION"]) {
    for (const value of ["Basic czpzZWNyZXQ=", "Bearer x"]) {
      assert.throws(
        () => fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", headers: { [name]: value } }),
        TypeError,
      );
    }
  }
  // Other headers still pass through, and the access token still becomes a Bearer header.
  const r = recorder();
  const t = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: r.fetch, headers: { "X-Trace": "1" } });
  await t("me/start", {}, "tok");
  assert.equal(r.calls[0].init.headers["X-Trace"], "1");
  assert.equal(r.calls[0].init.headers.Authorization, "Bearer tok");
});

test("a 2xx answer whose data is not an object is invalid_response", async () => {
  const mk = (body) => fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: recorder(() => new Response(body, { status: 200 })).fetch });
  for (const body of ['{"data":null}', '{"data":"x"}', '{"data":7}', '{"data":[1]}']) {
    await assert.rejects(
      mk(body)("login/start", {}),
      (e) => e instanceof ChabiOpaqueError && e.code === "invalid_response" && e.status === 502,
      body,
    );
  }
});

test("answers", async () => {
  const mk = (resp) => fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: recorder(() => resp()).fetch });
  assert.deepStrictEqual(await mk(() => new Response('{"data":{"a":"b"}}', { status: 200 }))("login/start", {}), { a: "b" });
  assert.deepStrictEqual(await mk(() => new Response(null, { status: 204 }))("reset/finish", {}), {});

  await assert.rejects(
    mk(() => new Response('{"error":{"code":"account_locked","message":"m","details":{"retry_after_seconds":"60"}}}', { status: 423 }))("login/start", {}),
    (e) => e instanceof ChabiOpaqueError && e.status === 423 && e.code === "account_locked" && e.message === "m" && e.details.retry_after_seconds === "60",
  );
  await assert.rejects(
    mk(() => new Response("<html>bad gateway</html>", { status: 502 }))("login/start", {}),
    (e) => e instanceof ChabiOpaqueError && e.code === "unexpected" && e.status === 502,
  );
  const down = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: async () => { throw new TypeError("network"); } });
  await assert.rejects(down("login/start", {}), (e) => e instanceof ChabiOpaqueError && e.status === 0 && e.code === "unavailable");
});
