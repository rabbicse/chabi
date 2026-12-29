import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { inspect } from "node:util";
import { getHeapSnapshot } from "node:v8";
import { ChabiApiError, ChabiUnavailableError } from "../dist/index.js";
import { ConfidentialClient, RefreshGate } from "../dist/server.js";
import { startFakeChabi } from "./fake-chabi.mjs";

const REFRESH = "/api/v1/auth/refresh";

/** Runs `run` with a fake Chabi, a gate over a client on it and the gate's clock, and closes the fake afterwards. */
async function withGate(run) {
  const chabi = await startFakeChabi({ clientSecret: "a client secret" });
  try {
    const client = new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: chabi.clientSecret });
    const clock = { ms: 1_700_000_000_000 };
    const gate = new RefreshGate({ refresh: (token) => client.refresh(token), now: () => clock.ms });
    const signIn = () => client.login({ email: chabi.user.email, password: chabi.user.password });
    return await run({ chabi, gate, clock, signIn, sent: () => chabi.requests.filter((r) => r.path === REFRESH).length });
  } finally {
    await chabi.close();
  }
}

/** A gate whose refreshes the test settles by hand: an entry of `calls` is `{ args, resolve, reject }`. */
function byHand(options = {}) {
  const calls = [];
  const clock = { ms: 1_700_000_000_000 };
  const refresh = (...args) => new Promise((resolve, reject) => calls.push({ args, resolve, reject }));
  return { gate: new RefreshGate({ refresh, now: () => clock.ms, ...options }), calls, clock };
}

const tokensOf = (name, sessionId) => ({ accessToken: `at-${name}`, refreshToken: `rt-${name}`, ...(sessionId === undefined ? {} : { sessionId }) });

const apiError = (status, code = "a_code") => new ChabiApiError({ status, code, message: "refused" });

/** The rejection of a promise, or a failed assertion when it resolves. */
async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** Through a Buffer: V8 may keep a joined text as its two parts, and `held` would not find it. */
const secret = (prefix) => Buffer.from(prefix + randomBytes(16).toString("hex")).toString("latin1");

/**
 * How many secrets made by `secret(prefix)` this process still holds, wherever: in a map, a
 * closure or a promise. The gate's fields are private, and util.inspect does not show them.
 */
async function held(prefix) {
  const chunks = [];
  for await (const chunk of getHeapSnapshot()) chunks.push(chunk);
  const { strings } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  return strings.filter((s) => s.startsWith(prefix) && s.length === prefix.length + 32).length;
}

test("the refresh gate shares one refresh per token", () =>
  withGate(async ({ gate, clock, signIn, sent }) => {
    const first = await signIn();
    const results = await Promise.all(Array.from({ length: 20 }, () => gate.refresh(first.refreshToken, first.sessionId)));
    assert.equal(sent(), 1);
    assert.equal(results.length, 20);
    for (const result of results) assert.deepEqual(result, results[0]);
    assert.equal(results[0].sessionId, first.sessionId);
    assert.notEqual(results[0].refreshToken, first.refreshToken);

    // Requests that still had the old token, after it was exchanged.
    clock.ms += 10_000;
    assert.deepEqual(await gate.refresh(first.refreshToken), results[0]);
    clock.ms += 19_999;
    assert.deepEqual(await gate.refresh(first.refreshToken), results[0]);
    assert.equal(sent(), 1);

    // Another token is another refresh, with a result of its own.
    const other = await signIn();
    const theirs = await gate.refresh(other.refreshToken);
    assert.equal(theirs.sessionId, other.sessionId);
    assert.notEqual(theirs.sessionId, first.sessionId);
    assert.equal(sent(), 2);

    clock.ms += 1_001;
    assert.equal(await gate.refresh(first.refreshToken), null, "31 seconds later it is sent again, and refused as reused");
    assert.equal(sent(), 3);
  }));

test("a refused token is null and a failed refresh is thrown and not remembered", () =>
  withGate(async ({ chabi, gate, signIn, sent }) => {
    assert.equal(await gate.refresh("not a token of Chabi"), null);
    assert.equal(await gate.refresh("not a token of Chabi"), null);
    assert.equal(sent(), 1, "a refusal is remembered");

    const { refreshToken } = await signIn();
    for (const status of [503, 429, 500]) {
      const count = sent();
      chabi.failNext(REFRESH, status);
      // All that waited for the one request get its failure.
      for (const error of await Promise.all([1, 2, 3].map(() => rejection(gate.refresh(refreshToken))))) {
        assert.ok(error instanceof ChabiApiError, String(error));
        assert.equal(error.status, status);
      }
      assert.equal(sent(), count + 1);
    }
    const count = sent();
    assert.equal(typeof (await gate.refresh(refreshToken)).accessToken, "string");
    assert.equal(sent(), count + 1);
  }));

test("only the four refresh codes are a refusal", async () => {
  for (const code of ["invalid_refresh_token", "refresh_token_reused", "invalid_grant", "account_disabled"]) {
    const { gate, calls } = byHand();
    const result = gate.refresh("a token");
    calls[0].reject(apiError(401, code));
    assert.equal(await result, null, code);
  }
  const notChabi = Object.assign(new Error("another library's error"), { status: 401, code: "invalid_grant" });
  const others = [apiError(401, "invalid_client"), apiError(400), apiError(401), apiError(403, "forbidden"), apiError(429, "rate_limited")];
  for (const failure of [...others, apiError(500), new ChabiUnavailableError("unavailable", "no answer"), notChabi]) {
    const { gate, calls } = byHand();
    const result = gate.refresh("a token");
    calls[0].reject(failure);
    assert.equal(await rejection(result), failure);
    void gate.refresh("a token");
    assert.equal(calls.length, 2, String(failure));
  }
});

test("a disabled account is a refusal, and its used token is not sent again", () =>
  withGate(async ({ chabi, gate, signIn, sent }) => {
    // Chabi uses the token up before it looks at the account. Sent again, it would be taken for a stolen one.
    const { refreshToken, sessionId } = await signIn();
    chabi.user.disabled = true;
    assert.deepEqual(await Promise.all([1, 2, 3].map(() => gate.refresh(refreshToken, sessionId))), [null, null, null]);
    assert.equal(await gate.refresh(refreshToken, sessionId), null);
    assert.equal(sent(), 1);
    assert.equal(chabi.requests.at(-1).answer.code, "account_disabled");
  }));

test("a wrong client secret throws and signs nobody out", () =>
  withGate(async ({ chabi, signIn, sent }) => {
    const { refreshToken, sessionId } = await signIn();
    const clientWith = (clientSecret) => new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret });
    let client = clientWith("not the client secret");
    const gate = new RefreshGate({ refresh: (token) => client.refresh(token) });
    const error = await rejection(gate.refresh(refreshToken, sessionId));
    assert.ok(error instanceof ChabiApiError, String(error));
    assert.deepEqual([error.status, error.code], [401, "invalid_client"]);
    // Once the secret is put right, the same token goes on: the session was not ended or remembered as refused.
    client = clientWith(chabi.clientSecret);
    assert.equal((await gate.refresh(refreshToken, sessionId)).sessionId, sessionId);
    assert.equal(sent(), 2);
  }));

test("what is known of the user reaches Chabi with the refresh", async () => {
  await withGate(async ({ chabi, signIn }) => {
    const client = new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: chabi.clientSecret });
    const gate = new RefreshGate({ refresh: (token, call) => client.refresh(token, call) });
    // Two users of one server: each refresh is made for its own.
    for (const [ip, userAgent] of [["203.0.113.7", "Browser/1"], ["2001:db8::9", "Browser/2"]]) {
      const { refreshToken, sessionId } = await signIn();
      await gate.refresh(refreshToken, sessionId, { forwarded: { ip, userAgent } });
      const { path, headers } = chabi.requests.at(-1);
      assert.deepEqual([path, headers["x-forwarded-for"], headers["user-agent"]], [REFRESH, ip, userAgent]);
    }
  });

  // The callers of one refresh share the first one's; after a failure the next call brings its own.
  const { gate, calls } = byHand();
  const [first, second] = [{ forwarded: { ip: "203.0.113.7" } }, { forwarded: { ip: "203.0.113.8" } }];
  const waiting = [gate.refresh("a token", "session", first), gate.refresh("a token", "session", second)].map(rejection);
  assert.deepEqual(calls.map((call) => call.args), [["a token", first]]);
  calls[0].reject(new Error("failed"));
  await Promise.all(waiting);
  void gate.refresh("a token", undefined, second);
  assert.deepEqual(calls[1].args, ["a token", second]);
});

test("a refresh function that throws is a failed refresh", async () => {
  const failure = new Error("thrown, not rejected");
  const outcomes = [() => { throw failure; }, () => { throw apiError(401, "invalid_grant"); }, () => Promise.resolve(tokensOf("new"))];
  const gate = new RefreshGate({ refresh: () => outcomes.shift()() });
  const result = gate.refresh("a token");
  assert.ok(result instanceof Promise);
  assert.equal(await rejection(result), failure);
  assert.equal(await gate.refresh("a token"), null, "the failure is not remembered, and a refusal can be thrown too");
  assert.equal((await gate.refresh("another token")).accessToken, "at-new");
});

test("forget drops a session's entries", async () => {
  await withGate(async ({ gate, signIn, sent }) => {
    // The calls do not name the session; the answers do.
    const first = await signIn();
    await gate.refresh(first.refreshToken);
    const other = await signIn();
    const theirs = await gate.refresh(other.refreshToken);
    assert.equal(sent(), 2);
    gate.forget(first.sessionId);
    assert.equal(await gate.refresh(first.refreshToken), null, "sent again, and refused as reused");
    assert.equal(sent(), 3);
    assert.deepEqual(await gate.refresh(other.refreshToken), theirs, "another session's entry stays");
    assert.equal(sent(), 3);
  });

  // Named by the call only: a refusal, and an answer that does not name the session.
  const { gate, calls } = byHand();
  const all = [gate.refresh("token 1", "session"), gate.refresh("token 2", "session"), gate.refresh("token 3")];
  calls[0].reject(apiError(401, "invalid_grant"));
  calls[1].resolve(tokensOf("2"));
  calls[2].resolve(tokensOf("3"));
  await Promise.all(all);
  const again = () => ["token 1", "token 2", "token 3"].forEach((token) => void gate.refresh(token));
  for (const nothing of ["", undefined, "another session"]) gate.forget(nothing);
  again();
  assert.equal(calls.length, 3, "nothing was dropped");
  gate.forget("session");
  again();
  assert.equal(calls.length, 5, "every entry of the session was dropped, and no other");
});

test("a refresh that was forgotten while it ran does not come back", async () => {
  // The session is named by the call, by the answer, which comes after forget, or by both.
  for (const [given, named] of [["session", "session"], ["session", undefined], [undefined, "session"], ["another name", "session"]]) {
    const { gate, calls } = byHand();
    const waiting = [gate.refresh("a token", given), gate.refresh("a token", given)];
    gate.forget("session");
    calls[0].resolve(tokensOf("new", named));
    for (const result of await Promise.all(waiting)) assert.equal(result.accessToken, "at-new", "who waited gets the result");
    void gate.refresh("a token", given);
    assert.equal(calls.length, 2, `${given}, ${named}`);
  }

  // It goes at once, before it settles, and another session's running refresh stays.
  const { gate, calls } = byHand();
  void gate.refresh("a token", "session");
  const other = gate.refresh("another token");
  gate.forget("session");
  void gate.refresh("a token", "session");
  assert.equal(calls.length, 3);
  calls[1].resolve(tokensOf("other", "another session"));
  await other;
  void gate.refresh("another token");
  assert.equal(calls.length, 3);
});

test("an old refresh does not remove a newer one", async () => {
  for (const settle of [(call) => call.reject(new Error("failed")), (call) => call.resolve(tokensOf("old", "session"))]) {
    const { gate, calls } = byHand();
    const old = gate.refresh("a token", "session").catch(() => undefined);
    gate.forget("session");
    const newer = gate.refresh("a token", "session");
    settle(calls[0]);
    await old;
    const shared = gate.refresh("a token", "session");
    assert.equal(calls.length, 2, "the newer refresh is still shared");
    calls[1].resolve(tokensOf("newer", "session"));
    assert.equal((await newer).accessToken, "at-newer");
    assert.equal((await shared).accessToken, "at-newer");
  }
});

test("a running refresh is shared however long it takes", async () => {
  const { gate, calls, clock } = byHand({ rememberSeconds: 5 });
  const first = gate.refresh("a token");
  clock.ms += 60_000;
  const second = gate.refresh("a token");
  assert.equal(calls.length, 1);
  calls[0].resolve(tokensOf("new"));
  assert.equal((await first).accessToken, "at-new");
  assert.equal((await second).accessToken, "at-new");
  // The time counts from the answer, so the outcome is remembered from here on.
  assert.equal((await gate.refresh("a token")).accessToken, "at-new");
  assert.equal(calls.length, 1);
  clock.ms += 5_000;
  void gate.refresh("a token");
  assert.equal(calls.length, 2);

  // With 0 seconds a refresh is shared while it runs, and not remembered.
  const none = byHand({ rememberSeconds: 0 });
  const both = [none.gate.refresh("a token"), none.gate.refresh("a token")];
  assert.equal(none.calls.length, 1);
  none.calls[0].resolve(tokensOf("new"));
  await Promise.all(both);
  void none.gate.refresh("a token");
  assert.equal(none.calls.length, 2);
});

test("the raw token is not kept", async () => {
  await withGate(async ({ gate, signIn }) => {
    const { refreshToken } = await signIn();
    await gate.refresh(refreshToken);
    assert.equal(inspect(gate, { depth: 6, showHidden: true }).includes(refreshToken), false);
  });

  const outcomes = {
    accepted: async () => tokensOf("new", "session"),
    refused: async () => Promise.reject(apiError(401, "invalid_grant")),
    failed: async () => Promise.reject(new Error("failed")),
  };
  for (const [name, refresh] of Object.entries(outcomes)) {
    const prefix = `old-${name}-`;
    const gate = new RefreshGate({ refresh });
    const kept = [secret(prefix)];
    await gate.refresh(kept[0], "session").catch(() => undefined);
    assert.equal(await held(prefix), 1, "the search finds a token that is held");
    kept.length = 0;
    assert.equal(await held(prefix), 0, name);
    gate.forget("session"); // the gate was alive until here
  }
});

test("tokens past their time are let go at the next call", async () => {
  const nextCalls = {
    "refresh of another token": (gate) => gate.refresh("another token"),
    "forget of another session": (gate) => gate.forget("another session"),
    "forget of nothing": (gate) => gate.forget(""),
  };
  for (const [index, [name, call]] of Object.entries(nextCalls).entries()) {
    const prefix = `new-${index}-`;
    const clock = { ms: 0 };
    const gate = new RefreshGate({
      refresh: async (token) => (token === "a token" ? { ...tokensOf("new"), accessToken: secret(prefix) } : tokensOf("other")),
      now: () => clock.ms,
    });
    await gate.refresh("a token");
    clock.ms = 29_999;
    await call(gate);
    assert.equal(await held(prefix), 1, `${name}: remembered for 30 seconds`);
    clock.ms = 30_000;
    await call(gate);
    assert.equal(await held(prefix), 0, name);
    gate.forget("session"); // the gate was alive until here
  }
});

test("tokens past their time are let go behind a refresh that is still running", async () => {
  const prefix = "behind-";
  const clock = { ms: 0 };
  let finish;
  const answers = {
    slow: () => new Promise((resolve) => (finish = resolve)),
    old: async () => ({ ...tokensOf("old"), accessToken: secret(prefix) }),
    young: async () => ({ ...tokensOf("young"), accessToken: secret(prefix) }),
  };
  const gate = new RefreshGate({ refresh: (token) => answers[token](), now: () => clock.ms });
  const slow = gate.refresh("slow");
  await gate.refresh("old");
  clock.ms = 10_000;
  await gate.refresh("young");
  assert.equal(await held(prefix), 2);
  clock.ms = 30_000;
  gate.forget("");
  assert.equal(await held(prefix), 1, "the old one is gone, the young one is not");
  clock.ms = 40_000;
  gate.forget("");
  assert.equal(await held(prefix), 0);
  finish(tokensOf("slow"));
  assert.equal((await slow).accessToken, "at-slow");
});

test("the refresh gate checks what it is given", async () => {
  const refresh = async () => tokensOf("new");
  for (const options of [undefined, null, {}, { refresh: "refresh" }, { refresh: null }]) assert.throws(() => new RefreshGate(options), /^TypeError: refresh must/);
  for (const rememberSeconds of [-1, NaN, Infinity, "30", {}]) assert.throws(() => new RefreshGate({ refresh, rememberSeconds }), /^TypeError: rememberSeconds must/);
  for (const now of [0, "now", null]) assert.throws(() => new RefreshGate({ refresh, now }), /^TypeError: now must/);
  assert.ok(new RefreshGate({ refresh, rememberSeconds: 0.5, now: undefined }));

  const { gate, calls } = byHand();
  for (const token of ["", undefined, null, 7, ["TOKEN-MARKER"]]) {
    const error = await rejection(gate.refresh(token));
    assert.ok(error instanceof TypeError);
    assert.match(error.message, /^refreshToken must/);
    assert.equal(inspect(error).includes("TOKEN-MARKER"), false);
  }
  assert.equal(calls.length, 0);
  void gate.refresh("a token", "session");
  assert.deepEqual(calls[0].args, ["a token", undefined], "refresh gets the token and the options, and not the session");
});

test("an answer of Chabi without usable tokens is remembered as a refusal", () =>
  withGate(async ({ chabi, gate, signIn, sent }) => {
    const broken = [
      (d) => ({ ...d, access_token: undefined }),
      (d) => ({ ...d, refresh_token: undefined }),
      () => ({}),
      (d) => ({ ...d, expires_in: "soon" }),
    ];
    for (const change of broken) {
      const { refreshToken } = await signIn();
      const count = sent();
      chabi.alterNext(REFRESH, change);
      assert.equal(await gate.refresh(refreshToken), null);
      assert.equal(await gate.refresh(refreshToken), null);
      assert.equal(sent(), count + 1, "the used token is not sent again");
    }
    // Not an answer of Chabi: thrown and not remembered, so the token is sent again.
    // (This fake had spent it, so it says so.)
    const { refreshToken } = await signIn();
    const count = sent();
    chabi.alterNext(REFRESH, () => null);
    assert.equal((await rejection(gate.refresh(refreshToken))).code, "invalid_response");
    assert.equal(await gate.refresh(refreshToken), null);
    assert.equal(sent(), count + 2);
  }));

test("a refresh function that answers without usable tokens has ended the session", async () => {
  for (const answer of [{ refreshToken: "rt" }, { accessToken: "at" }, { accessToken: "at", refreshToken: "" }, undefined]) {
    const { gate, calls } = byHand();
    const asked = gate.refresh("old");
    calls[0].resolve(answer);
    assert.equal(await asked, null);
    assert.equal(await gate.refresh("old"), null);
    assert.equal(calls.length, 1);
  }
});

test("the time an outcome is remembered counts from the answer", async () => {
  const { gate, calls, clock } = byHand();
  const slow = gate.refresh("old");
  const quick = gate.refresh("other");
  calls[1].resolve(tokensOf("other"));
  await quick;
  clock.ms += 40_000;
  calls[0].resolve(tokensOf("new"));
  await slow;
  clock.ms += 29_000;
  assert.equal((await gate.refresh("old")).refreshToken, "rt-new");
  assert.equal(calls.length, 2);
  clock.ms += 2_000;
  gate.refresh("old");
  assert.equal(calls.length, 3, "past its time it is asked again");
});

test("an outcome that arrived later is kept when an earlier one is dropped", async () => {
  const { gate, calls, clock } = byHand();
  const first = gate.refresh("a");
  const second = gate.refresh("b");
  calls[1].resolve(tokensOf("b2"));
  await second;
  clock.ms += 20_000;
  calls[0].resolve(tokensOf("a2"));
  await first;
  clock.ms += 15_000; // "b" is past its time, "a" is not
  gate.refresh("b");
  assert.equal(calls.length, 3);
  assert.equal((await gate.refresh("a")).refreshToken, "rt-a2");
  assert.equal(calls.length, 3);
});

test("a change of the computer's clock does not change how long an outcome is remembered", async () => {
  const calls = [];
  const real = Date.now;
  let shift = 0;
  // Replaced before the gate is made, which may keep the function it finds.
  Date.now = () => real() + shift;
  try {
    const gate = new RefreshGate({ refresh: async (token) => (calls.push(token), tokensOf("new")) });
    await gate.refresh("old");
    for (const change of [3_600_000, -3_600_000]) {
      shift = change;
      await gate.refresh("old");
      assert.equal(calls.length, 1, `shifted by ${change}`);
    }
  } finally {
    Date.now = real;
  }
});

test("tokens past their time are let go behind a refresh that started before and answered after", async () => {
  const prefix = "overtaken-";
  const clock = { ms: 0 };
  let finish;
  const gate = new RefreshGate({
    refresh: (token) =>
      token === "slow" ? new Promise((resolve) => (finish = resolve)) : Promise.resolve({ ...tokensOf("quick"), accessToken: secret(prefix) }),
    now: () => clock.ms,
  });
  const slow = gate.refresh("slow");
  await gate.refresh("quick");
  clock.ms = 20_000;
  finish(tokensOf("slow"));
  await slow;
  clock.ms = 35_000; // "quick" is past its time, "slow" is not
  gate.forget("");
  assert.equal(await held(prefix), 0);
  assert.equal((await gate.refresh("slow")).accessToken, "at-slow");
});

test("an outcome past its time is not given out from behind one that a clock set back left ahead", async () => {
  const { gate, calls, clock } = byHand();
  const first = gate.refresh("a");
  calls[0].resolve(tokensOf("a2"));
  await first;
  clock.ms -= 100_000;
  const second = gate.refresh("b");
  calls[1].resolve(tokensOf("b2"));
  await second;
  clock.ms += 40_000; // "b" is past its time; "a", which the drop comes to first, is not
  gate.refresh("b");
  assert.equal(calls.length, 3);
});
