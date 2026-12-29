import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError, SignedOutError } from "../dist/index.js";
import { PublicClient, Session, memoryStore } from "../dist/client.js";
import { startFakeChabi } from "./fake-chabi.mjs";

const REFRESH = "/api/v1/auth/refresh";
const LOGOUT = "/api/v1/auth/logout";
const ME = "/api/v1/users/me";
/** The codes of a refresh that end the session: the token was refused, or used up for nothing. */
const REFUSALS = ["invalid_refresh_token", "refresh_token_reused", "invalid_grant", "account_disabled"];

const sent = (chabi, path) => chabi.requests.filter((r) => r.path === path);
const refreshes = (chabi) => sent(chabi, REFRESH).length;

/** The rejection of a promise, or a failed assertion when it resolves. */
async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** Waits until the condition holds; the test fails when it does not within 5 seconds. */
async function until(condition, what) {
  const limit = performance.now() + 5000;
  while (!condition()) {
    assert.ok(performance.now() < limit, `waited too long: ${what}`);
    await new Promise((resolve) => setImmediate(resolve));
  }
}

/** A port on 127.0.0.1 that nothing listens on. */
async function closedPort() {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** Fails when any form of the error that a logger could print holds one of the markers. */
function assertClean(error, ...markers) {
  const forms = [String(error), error.message, JSON.stringify(error), JSON.stringify({ ...error }), inspect(error, { depth: Infinity, showHidden: true }), String(error.stack), String(error.reason)];
  for (const marker of markers) {
    assert.ok(typeof marker === "string" && marker.length >= 6, "a marker is a string long enough to mean something");
    for (const form of forms) assert.equal(form.includes(marker), false, `a secret is in ${form}`);
  }
}

/**
 * The rule for a refresh token, over the requests the fake received: it is sent again only
 * when the attempt before it ended in a failure that was not a refusal (429, 5xx, or an
 * answer that never arrived). After an answer with new tokens, after a refusal, and while
 * an attempt is still running, it is never sent again. `byTest` holds the requests a test
 * made itself, behind the session's back.
 */
function repeatedRefresh(requests, byTest = new Set()) {
  const before = new Map(); // refresh token -> the last attempt with it
  for (const request of requests) {
    if (request.path !== REFRESH || byTest.has(request)) continue;
    const previous = before.get(request.body.refresh_token);
    if (previous !== undefined) {
      const answer = previous.answer;
      if (answer === undefined || request.overlaps) return "sent again while the first attempt was still running";
      const succeeded = answer.status >= 200 && answer.status < 300;
      if (answer.delivered && succeeded) return "sent again after it was exchanged";
      if (answer.delivered && REFUSALS.includes(answer.code)) return `sent again after ${answer.code}`;
    }
    before.set(request.body.refresh_token, request);
  }
  return undefined;
}

/**
 * Runs `run` with a fake Chabi, a client on it and a clock that moves only when told to.
 * Every test ends with the rule above checked over everything the fake received.
 */
async function withSession(run, fakeOptions = {}) {
  const chabi = await startFakeChabi(fakeOptions);
  const closed = `http://127.0.0.1:${await closedPort()}`;
  const byTest = new Set();
  const clock = { ms: 1_800_000_000_000 };
  const net = { down: false };
  const client = new PublicClient({
    baseUrl: chabi.url,
    clientId: chabi.clientId,
    // While "down", the same call goes to a port that nothing listens on: a real ECONNREFUSED.
    fetch: (url, init) => fetch(net.down ? String(url).replace(chabi.url, closed) : url, init),
  });
  // The client stamps expiresAt with the real clock; the tests' clock takes its place.
  const stamp = (tokens) => ({ ...tokens, expiresAt: clock.ms + tokens.expiresIn * 1000 });
  const api = {
    refresh: async (refreshToken) => stamp(await client.refresh(refreshToken)),
    logout: (refreshToken) => client.logout(refreshToken),
  };
  const t = {
    chabi,
    clock,
    net,
    client,
    api,
    signIn: async (who = chabi.user) => stamp(await client.login({ email: who.email, password: who.password })),
    session: (options = {}) => new Session({ api, now: () => clock.ms, allowedOrigins: [chabi.url], ...options }),
    expire: () => {
      clock.ms += 3_600_000;
    },
    /** Exchanges a refresh token behind the session's back. */
    spend: async (refreshToken) => {
      const at = chabi.requests.length;
      const tokens = await client.refresh(refreshToken);
      byTest.add(chabi.requests[at]);
      return stamp(tokens);
    },
  };
  try {
    await run(t);
    assert.equal(repeatedRefresh(chabi.requests, byTest), undefined);
  } finally {
    await chabi.close();
  }
}

test("the access token is reused until it is about to expire", () =>
  withSession(async ({ chabi, clock, signIn, session: make }) => {
    const store = memoryStore();
    const session = make({ store });
    const tokens = await signIn();
    await session.adopt(tokens);
    assert.equal(await store.load(), tokens.refreshToken);
    for (let i = 0; i < 10; i++) assert.equal(await session.accessToken(), tokens.accessToken);
    clock.ms = tokens.expiresAt - 31_000;
    assert.equal(await session.accessToken(), tokens.accessToken);
    assert.equal(refreshes(chabi), 0);

    clock.ms = tokens.expiresAt - 29_000;
    const next = await session.accessToken();
    assert.notEqual(next, tokens.accessToken);
    assert.equal(refreshes(chabi), 1);
    assert.equal(await session.accessToken(), next);
    assert.equal(refreshes(chabi), 1);
    assert.notEqual(await store.load(), tokens.refreshToken);

    const wide = make({ refreshSkewSeconds: 120 });
    const more = await signIn();
    await wide.adopt(more);
    clock.ms = more.expiresAt - 119_000;
    assert.notEqual(await wide.accessToken(), more.accessToken);
    assert.equal(refreshes(chabi), 2);
  }));

test("the options and the adopted tokens are checked", () =>
  withSession(async ({ chabi, api, signIn, session: make }) => {
    assert.throws(() => new Session(), TypeError);
    assert.throws(() => new Session({}), TypeError);
    assert.throws(() => new Session({ api: { refresh() {} } }), TypeError);
    for (const refreshSkewSeconds of [-1, NaN, Infinity, "30"]) assert.throws(() => new Session({ api, refreshSkewSeconds }), TypeError);
    for (const allowedOrigins of [
      "https://a.example", ["a.example"], ["https://a.example/path"], ["https://a.example/?q"], ["https://u:p@a.example"], ["ftp://a.example"], ["null"], ["*"], [7],
    ]) {
      assert.throws(() => new Session({ api, allowedOrigins }), TypeError, `allowedOrigins ${allowedOrigins}`);
    }

    const session = make();
    const tokens = await signIn();
    for (const wrong of [undefined, null, { ...tokens, refreshToken: undefined }, { ...tokens, refreshToken: "" }, { ...tokens, accessToken: undefined }, { ...tokens, expiresAt: NaN }]) {
      const error = await rejection(session.adopt(wrong));
      assert.ok(error instanceof TypeError);
      assertClean(error, tokens.accessToken, tokens.refreshToken);
    }
    assert.equal(await session.hasSession(), false);
    assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
    assert.equal(refreshes(chabi), 0);
    await session.adopt(tokens);
    assert.equal(inspect(session, { depth: Infinity, showHidden: true }).includes(tokens.refreshToken), false, "a logged session shows no token");
    assert.equal(JSON.stringify(session), "{}");
  }));

test("concurrent callers share one refresh", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    const session = make();
    const first = await signIn();
    await session.adopt(first);
    chabi.delay(REFRESH, 50);
    expire();
    const got = await Promise.all(Array.from({ length: 20 }, () => session.accessToken()));
    assert.equal(new Set(got).size, 1);
    assert.notEqual(got[0], first.accessToken);
    assert.equal(refreshes(chabi), 1);

    const again = await Promise.all(Array.from({ length: 20 }, () => session.accessToken({ rejected: got[0] })));
    assert.equal(new Set(again).size, 1);
    assert.notEqual(again[0], got[0]);
    assert.equal(refreshes(chabi), 2);
    assert.equal(await session.accessToken({ rejected: first.accessToken }), again[0], "a token that is no longer held needs no refresh");
    assert.equal(refreshes(chabi), 2);
  }));

test("callers that waited for a refresh that failed share the failure", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    const session = make();
    await session.adopt(await signIn());
    expire();
    // Were each of them to try, the second would send the token again right after an answer that may have been lost.
    chabi.dropNext(REFRESH);
    const results = await Promise.allSettled(Array.from({ length: 20 }, () => session.accessToken()));
    assert.equal(refreshes(chabi), 1);
    for (const { reason } of results) assert.ok(reason instanceof ChabiUnavailableError, `${reason}`);
    assert.equal(await session.hasSession(), true);

    await session.adopt(await signIn());
    expire();
    chabi.failNext(REFRESH, 503);
    const failed = session.accessToken();
    const adopted = signIn().then((tokens) => session.adopt(tokens));
    assert.equal((await rejection(failed)).status, 503);
    await adopted;
    await session.accessToken();

    // The failure belongs to those who waited, not to a session that was adopted since.
    expire();
    const fresh = await signIn();
    chabi.failNext(REFRESH, 503);
    const [one, , three] = await Promise.allSettled([session.accessToken(), session.adopt(fresh), session.accessToken()]);
    assert.equal(one.reason.status, 503);
    assert.equal(three.value, fresh.accessToken);

    // A refusal is shared as well: everyone learns why.
    await session.accessToken({ rejected: fresh.accessToken });
    expire();
    chabi.failNext(REFRESH, 401, { code: "invalid_refresh_token" });
    const count = refreshes(chabi);
    const refused = await Promise.allSettled(Array.from({ length: 5 }, () => session.accessToken()));
    assert.equal(refreshes(chabi), count + 1);
    for (const { reason } of refused) {
      assert.ok(reason instanceof SignedOutError);
      assert.equal(reason.cause.code, "invalid_refresh_token");
    }
  }));

test("a refused refresh signs out and a failed one does not", () =>
  withSession(async ({ chabi, net, signIn, session: make, expire, spend }) => {
    const store = memoryStore();
    const session = make({ store });
    await session.adopt(await signIn());

    const failures = [
      ["503", () => chabi.failNext(REFRESH, 503), 1, (e) => e instanceof ChabiApiError && e.status === 503],
      ["500", () => chabi.failNext(REFRESH, 500), 1, (e) => e instanceof ChabiApiError && e.status === 500],
      ["429", () => chabi.failNext(REFRESH, 429, { headers: { "Retry-After": "7" } }), 1, (e) => e instanceof ChabiApiError && e.code === "rate_limited" && e.retryAfter === 7],
      ["another 401", () => chabi.failNext(REFRESH, 401, { code: "invalid_client" }), 1, (e) => e instanceof ChabiApiError && e.code === "invalid_client"],
      ["no connection", () => (net.down = true), 0, (e) => e instanceof ChabiUnavailableError && e.code === "unavailable"],
    ];
    for (const [what, fail, arrived, expected] of failures) {
      expire();
      const held = await store.load();
      const count = refreshes(chabi);
      fail();
      const error = await rejection(session.accessToken());
      assert.ok(expected(error), `${what}: ${error}`);
      assert.equal(refreshes(chabi), count + arrived, `${what}: the session does not try again by itself`);
      assert.equal(await session.hasSession(), true, what);
      assert.equal(await store.load(), held, what);
      net.down = false;
      assert.equal((await session.accessToken()).split(".").length, 3, what);
      assert.equal(refreshes(chabi), count + arrived + 1, what);
      assert.equal(sent(chabi, REFRESH).at(-1).body.refresh_token, held, `${what}: the next call sent the kept token`);
    }

    for (const code of REFUSALS) {
      await session.adopt(await signIn());
      expire();
      const held = await store.load();
      if (code === "refresh_token_reused") await spend(held);
      else chabi.failNext(REFRESH, { invalid_grant: 400, account_disabled: 403 }[code] ?? 401, { code });
      const over = await rejection(session.accessToken());
      assert.ok(over instanceof SignedOutError, `${code}: ${over}`);
      assert.equal(over.code, "signed_out");
      assert.ok(over.cause instanceof ChabiApiError);
      assert.equal(over.cause.code, code);
      assertClean(over, held);
      assert.equal(await session.hasSession(), false);
      assert.equal(await store.load(), null);
      const count = refreshes(chabi);
      assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
      assert.equal(refreshes(chabi), count, "nothing is left to send");
    }
  }));

test("a disabled account ends the session, and its used token is not sent again", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    // Chabi uses the token up before it looks at the account. Sent again, it would be taken for a stolen one.
    const store = memoryStore();
    const session = make({ store });
    const tokens = await signIn();
    await session.adopt(tokens);
    expire();
    chabi.user.disabled = true;
    const all = await Promise.allSettled(Array.from({ length: 5 }, () => session.accessToken()));
    all.push(...(await Promise.allSettled([session.accessToken()])));
    for (const { reason } of all) assert.ok(reason instanceof SignedOutError, `${reason}`);
    assert.equal(all[0].reason.cause.code, "account_disabled");
    assert.equal(await store.load(), null);
    assert.equal(await session.hasSession(), false);
    assert.deepEqual(sent(chabi, REFRESH).map((r) => [r.body.refresh_token, r.answer.code]), [[tokens.refreshToken, "account_disabled"]]);
  }));

test("a lost answer to a refresh ends the session at the next one", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    // The limit of keeping the token after a failure: Chabi spent it and the new one never arrived.
    const store = memoryStore();
    const session = make({ store });
    const tokens = await signIn();
    await session.adopt(tokens);
    expire();
    chabi.dropNext(REFRESH);
    const lost = await rejection(session.accessToken());
    assert.ok(lost instanceof ChabiUnavailableError);
    assertClean(lost, tokens.refreshToken, tokens.accessToken);
    assert.equal(refreshes(chabi), 1, "not tried again by itself");
    assert.equal(await store.load(), tokens.refreshToken);
    const over = await rejection(session.accessToken());
    assert.ok(over instanceof SignedOutError);
    assert.equal(over.cause.code, "refresh_token_reused");
    assert.equal(await store.load(), null);
  }));

test("a refresh token is never sent twice", () =>
  withSession(async ({ chabi, net, signIn, session: make, expire, spend }) => {
    // The check itself: which repeats it lets through and which it reports.
    const attempt = (answer, token = "rt_1") => ({ path: REFRESH, body: { refresh_token: token }, answer });
    const ok = { status: 200, delivered: true };
    for (const answer of [{ status: 503, code: "internal_error", delivered: true }, { status: 429, code: "rate_limited", delivered: true }, { ...ok, delivered: false }]) {
      assert.equal(repeatedRefresh([attempt(answer), attempt(ok)]), undefined);
      assert.match(repeatedRefresh([attempt(answer), attempt(ok), attempt(ok)]), /exchanged/);
    }
    assert.match(repeatedRefresh([attempt(ok), attempt(ok, "rt_2"), attempt(ok)]), /exchanged/);
    assert.match(repeatedRefresh([attempt(undefined), attempt(ok)]), /still running/);
    assert.match(repeatedRefresh([attempt({ status: 503, delivered: true }), { ...attempt(ok), overlaps: true }]), /still running/);
    for (const code of REFUSALS) assert.match(repeatedRefresh([attempt({ status: 401, code, delivered: true }), attempt(ok)]), new RegExp(code));

    // 200 steps in an order that is mixed and always the same. Each says how many refreshes it costs.
    const store = memoryStore();
    const session = make({ store });
    await session.adopt(await signIn());
    let seed = 20261228;
    const random = (n) => {
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
      return (seed >>> 8) % n;
    };
    const signedOut = async () => {
      assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
      await session.adopt(await signIn());
    };
    const steps = {
      reuse: async () => (await session.accessToken(), 0),
      expired: async () => (expire(), await session.accessToken(), 1),
      rejected: async () => (await session.accessToken({ rejected: await session.accessToken() }), 1),
      fetch: async () => (assert.equal((await session.fetch(chabi.url + ME)).status, 200), 0),
      "fetch after a 401": async () => (chabi.failNext(ME, 401), assert.equal((await session.fetch(chabi.url + ME)).status, 200), 1),
      burst: async () => {
        expire();
        await Promise.all([1, 2, 3, 4, 5, 6].map((i) => (i % 2 ? session.accessToken() : session.fetch(chabi.url + ME))));
        return 1;
      },
      "failed burst": async () => {
        expire();
        chabi.failNext(REFRESH, [429, 500, 503][random(3)]);
        const all = await Promise.allSettled([1, 2, 3, 4].map((i) => (i % 2 ? session.accessToken() : session.fetch(chabi.url + ME))));
        for (const { reason } of all) assert.ok(reason instanceof ChabiApiError, `${reason}`);
        return 1;
      },
      "no connection": async () => {
        expire();
        net.down = true;
        assert.ok((await rejection(session.accessToken())) instanceof ChabiUnavailableError);
        net.down = false;
        return 0;
      },
      "lost answer": async () => {
        expire();
        chabi.dropNext(REFRESH);
        assert.ok((await rejection(session.accessToken())) instanceof ChabiUnavailableError);
        await signedOut();
        return 2;
      },
      "spent elsewhere": async () => {
        await spend(await store.load());
        expire();
        await signedOut();
        return 2; // the test's own and the session's
      },
    };
    const names = Object.keys(steps);
    const done = new Set();
    for (let i = 0; i < 200; i++) {
      const name = names[random(names.length)];
      const count = refreshes(chabi);
      // A step that expects the token to be good first gets it so, after one that left it expired.
      const cost = await (async () => {
        if (["reuse", "rejected", "fetch", "fetch after a 401"].includes(name)) {
          const before = refreshes(chabi);
          await session.accessToken();
          const settled = refreshes(chabi) - before;
          return settled + (await steps[name]());
        }
        return steps[name]();
      })();
      assert.equal(refreshes(chabi) - count, cost, `step ${i}, ${name}`);
      done.add(name);
    }
    assert.deepEqual([...done].sort(), names.sort(), "every kind of step was taken");
  }));

test("the rotated token is saved before it is used", () =>
  withSession(async ({ api, chabi, signIn, session: make, expire }) => {
    const events = [];
    const kept = memoryStore();
    const store = {
      load: () => kept.load(),
      save: async (token) => {
        events.push(["save starts", token]);
        await new Promise((resolve) => setImmediate(resolve));
        await kept.save(token);
        events.push(["save ends", token]);
      },
      clear: () => kept.clear(),
    };
    let fresh;
    const recording = {
      ...api,
      refresh: async (token) => {
        fresh = await api.refresh(token);
        events.push(["refresh resolved"]);
        return fresh;
      },
    };
    const session = make({ api: recording, store });
    await session.adopt(await signIn());
    events.length = 0;
    expire();
    const token = await session.accessToken().then((value) => (events.push(["accessToken resolved"]), value));
    assert.equal(token, fresh.accessToken);
    assert.deepEqual(events, [["refresh resolved"], ["save starts", fresh.refreshToken], ["save ends", fresh.refreshToken], ["accessToken resolved"]]);

    // A store that cannot save: the spent token must not stay in it, and this run goes on from memory.
    const broken = new Error("the disk is full");
    for (const clearFails of [false, true]) {
      let failing = false;
      let clears = 0;
      const holder = memoryStore();
      const bad = {
        load: () => holder.load(),
        save: async (t) => {
          if (failing) throw broken;
          await holder.save(t);
        },
        clear: async () => {
          clears++;
          if (clearFails) throw new Error("the disk is gone");
          await holder.clear();
        },
      };
      const other = make({ store: bad });
      await other.adopt(await signIn());
      expire();
      failing = true;
      const count = refreshes(chabi);
      assert.equal(await rejection(other.accessToken()), broken);
      assert.equal(clears, 1);
      if (!clearFails) assert.equal(await holder.load(), null);
      const held = await other.accessToken();
      assert.equal(held.split(".").length, 3);
      assert.equal(await other.accessToken(), held);
      assert.equal(refreshes(chabi), count + 1);
      assert.equal(await other.hasSession(), true);
      failing = false;
      expire();
      await other.accessToken();
      assert.equal(refreshes(chabi), count + 2, "the next refresh uses the token in memory");
      assert.equal(typeof (await holder.load()), "string", "and it is saved once the store works again");
    }
  }));

test("a store that does not forget cannot bring a used token back", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    let kept = null;
    const stuck = {
      load: async () => kept,
      save: async (token) => {
        kept = token;
      },
      clear: async () => {
        throw new Error("the disk is read-only");
      },
    };
    const session = make({ store: stuck });
    await session.adopt(await signIn());
    expire();
    chabi.failNext(REFRESH, 401, { code: "invalid_refresh_token" });
    assert.ok((await rejection(session.accessToken())) instanceof SignedOutError, "the end of the session is what is reported");
    const count = refreshes(chabi);
    assert.equal(await session.hasSession(), false);
    assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
    assert.equal(refreshes(chabi), count);

    const tokens = await signIn();
    await session.adopt(tokens);
    assert.match((await rejection(session.signOut())).message, /read-only/);
    assert.equal(sent(chabi, LOGOUT).at(-1).body.refresh_token, tokens.refreshToken, "Chabi is told all the same: the token that stayed behind is worth nothing");
    assert.equal(await session.hasSession(), false);
  }));

test("a refresh answer without a refresh token ends the session", () =>
  withSession(async ({ api, chabi, signIn, session: make, expire }) => {
    const store = memoryStore();
    const session = make({ store, api: { ...api, refresh: async (token) => ({ ...(await api.refresh(token)), refreshToken: undefined }) } });
    await session.adopt(await signIn());
    expire();
    assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
    assert.equal(await store.load(), null, "the token was used: it must not be sent again");
    assert.equal(await session.hasSession(), false);
    assert.equal(refreshes(chabi), 1);
  }));

test("sign-out revokes the newest refresh token", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    const store = memoryStore();
    const session = make({ store });
    const old = await signIn();
    await session.adopt(old);
    expire();
    chabi.delay(REFRESH, 50);
    const running = session.accessToken();
    const over = session.signOut();
    await over;
    await running;
    const revoked = sent(chabi, LOGOUT);
    assert.equal(revoked.length, 1);
    assert.match(revoked[0].body.refresh_token, /^rt_/);
    assert.notEqual(revoked[0].body.refresh_token, old.refreshToken);
    assert.equal(await session.hasSession(), false);
    assert.equal(await store.load(), null);
    assert.ok((await rejection(session.accessToken())) instanceof SignedOutError);
    chabi.delay(REFRESH, 0);

    await session.signOut();
    assert.equal(sent(chabi, LOGOUT).length, 1, "no session: nothing to revoke");

    // Out of the store alone, as after a restart.
    const kept = await signIn();
    await store.save(kept.refreshToken);
    await make({ store }).signOut();
    assert.equal(sent(chabi, LOGOUT).at(-1).body.refresh_token, kept.refreshToken);
    assert.equal(await store.load(), null);

    const last = await signIn();
    await session.adopt(last);
    await chabi.close();
    const error = await rejection(session.signOut());
    assert.ok(error instanceof ChabiUnavailableError);
    assertClean(error, last.refreshToken);
    assert.equal(await store.load(), null);
    assert.equal(await session.hasSession(), false);
  }));

test("nothing is written to web storage", () =>
  withSession(async ({ chabi, client }) => {
    const touched = [];
    const names = ["localStorage", "sessionStorage", "indexedDB", "document"];
    const before = names.map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
    const note = (name, trap) => (target, key) => {
      touched.push(`${name}: ${trap} ${String(key)}`);
      return undefined;
    };
    try {
      for (const name of names) {
        const value = new Proxy({}, Object.fromEntries(["get", "set", "has", "deleteProperty", "defineProperty", "ownKeys"].map((trap) => [trap, note(name, trap)])));
        Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
      }
      void globalThis.localStorage.probe;
      assert.equal(touched.length, 1, "the proxies record");
      touched.length = 0;

      const given = [];
      const holder = memoryStore();
      const recording = { load: () => holder.load(), save: (token) => (given.push(token), holder.save(token)), clear: () => holder.clear() };
      for (const session of [client.session(), client.session({ store: recording })]) {
        await session.adopt(await client.signInWithPkce({ email: chabi.user.email, password: chabi.user.password, redirectUri: "https://app.example.com/callback" }));
        for (let i = 0; i < 3; i++) await session.accessToken({ rejected: await session.accessToken() });
        assert.equal((await session.fetch(chabi.url + ME)).status, 200);
        await session.signOut();
      }
      assert.deepEqual(touched, []);
      assert.equal(given.length, 4);
      const refreshed = sent(chabi, REFRESH).map((r) => r.body.refresh_token).slice(-3);
      assert.deepEqual(given, [...refreshed, sent(chabi, LOGOUT).at(-1).body.refresh_token], "the store is given refresh tokens and nothing else");
    } finally {
      for (const [name, descriptor] of before) {
        if (descriptor) Object.defineProperty(globalThis, name, descriptor);
        else delete globalThis[name];
      }
    }
  }));

test("the access token goes only to allowed origins", () =>
  withSession(async ({ chabi, client, api, signIn, session: make }) => {
    const own = client.session();
    await own.adopt(await signIn());
    const me = await own.fetch(chabi.url + ME);
    assert.equal((await me.json()).data.email, chabi.user.email);
    assert.equal((await own.fetch(new URL(ME, chabi.url))).status, 200);

    const calls = [];
    const watched = async (url, init) => (calls.push([url, init]), new Response("{}"));
    const session = make({ fetch: watched, allowedOrigins: ["https://API.example.com:443/", "http://127.0.0.1:8080"] });
    const tokens = await signIn();
    await session.adopt(tokens);
    const refused = [
      "https://evil.example/x",
      "https://api.example.com@evil.example/x", // a user name that looks like the host
      "https://user:pw@api.example.com/x", // the right origin, with credentials in the URL
      "https://user@api.example.com/x",
      "http://api.example.com/x", // another scheme
      "https://api.example.com:8443/x", // another port
      "http://127.0.0.1:8081/x",
      "https://api.example.com.evil.example/x",
      "https://api.example.com./x",
      "https://evil.example\\@api.example.com/x", // the backslash ends the host
      "https://evil.example#@api.example.com/x",
      "blob:https://api.example.com/x", // its origin is that of the URL inside it
      "data:text/plain,x",
      "wss://api.example.com/x",
      "//api.example.com/x", // relative: there is no page to resolve it against
      "/x",
      "x",
      "",
      new URL("https://evil.example/x"),
      new Request("https://api.example.com/x"), // has its own headers, body and redirect mode
      { href: "https://api.example.com/x", toString: () => "https://api.example.com/x" },
      undefined,
    ];
    for (const input of refused) {
      const error = await rejection(session.fetch(input));
      assert.ok(error instanceof TypeError, `${input}: ${error}`);
      assertClean(error, tokens.accessToken, "user:pw");
    }
    assert.equal(calls.length, 0, "nothing was sent");
    await session.fetch("HTTPS://api.EXAMPLE.com/x?y=1");
    assert.equal(String(calls[0][0]), "https://api.example.com/x?y=1");
    assert.equal(new Headers(calls[0][1].headers).get("authorization"), `Bearer ${tokens.accessToken}`);
    await session.fetch("http://127.0.0.1:8080/");
    calls.length = 0;

    for (const none of [new Session({ api, fetch: watched }), make({ fetch: watched, allowedOrigins: [] })]) {
      await none.adopt(await signIn());
      assert.ok((await rejection(none.fetch(chabi.url + ME))) instanceof TypeError, "no allowed origins: no URL is allowed");
    }
    // The list is read once: changing it later does not open the session.
    const list = ["https://api.example.com"];
    const fixed = make({ fetch: watched, allowedOrigins: list });
    await fixed.adopt(await signIn());
    list.push("https://evil.example");
    assert.ok((await rejection(fixed.fetch("https://evil.example/x"))) instanceof TypeError);

    for (const headers of [{ Authorization: "x" }, { authorization: "x" }, [["AUTHORIZATION", "x"]], new Headers({ Authorization: "x" })]) {
      assert.ok((await rejection(session.fetch("https://api.example.com/x", { headers }))) instanceof TypeError);
    }
    assert.equal(calls.length, 0);
  }));

test("fetch does not follow a redirect", () =>
  withSession(async ({ chabi, signIn, session: make }) => {
    const other = await startFakeChabi(); // the same host, another port: another origin
    try {
      const session = make();
      const tokens = await signIn();
      await session.adopt(tokens);
      const targets = [`${other.url}/stolen?code=LOCATION-MARKER`, `${chabi.url}/elsewhere`, "/elsewhere"];
      for (const status of [301, 302, 303, 307, 308]) {
        for (const target of targets) {
          for (const init of [undefined, { method: "POST", body: "x=1" }, { redirect: "error" }]) {
            chabi.redirectNext(ME, status, target);
            const error = await rejection(session.fetch(chabi.url + ME, init));
            assert.ok(error instanceof ChabiUnavailableError, `${status} ${target}: ${error}`);
            assert.equal(error.code, "unavailable");
            assert.match(error.message, /redirect/);
            assertClean(error, tokens.accessToken, "LOCATION-MARKER");
          }
        }
      }
      // The second attempt, after a 401, is held to the same rule.
      chabi.failNext(ME, 401); // answered first; the redirect waits for the next request
      chabi.redirectNext(ME, 307, targets[0]);
      assert.match((await rejection(session.fetch(chabi.url + ME))).message, /redirect/);
      assert.equal(refreshes(chabi), 1);
      assert.equal(other.requests.length, 0, "the other origin was not called at all, with the token or without");
      assert.equal(sent(chabi, "/elsewhere").length, 0);

      // The application may handle redirects itself, and gets the answer as it came. Nothing is sent to its target.
      chabi.redirectNext(ME, 302, targets[0]);
      const answer = await session.fetch(chabi.url + ME, { redirect: "manual" });
      assert.equal(answer.status, 302);
      assert.equal(answer.headers.get("location"), targets[0]);
      const count = chabi.requests.length;
      assert.ok((await rejection(session.fetch(chabi.url + ME, { redirect: "follow" }))) instanceof TypeError);
      assert.equal(chabi.requests.length, count);
      assert.equal(other.requests.length, 0);
    } finally {
      await other.close();
    }

    // What a browser's fetch answers for a redirect, and a fetch that followed one against its orders.
    const opaque = { type: "opaqueredirect", status: 0, redirected: false, body: null };
    const followed = { type: "basic", status: 200, redirected: true, body: null };
    for (const [canned, init] of [[opaque, undefined], [followed, undefined], [followed, { redirect: "manual" }]]) {
      const session = make({ fetch: async () => canned });
      await session.adopt(await signIn());
      assert.match((await rejection(session.fetch(chabi.url + ME, init))).message, /redirect/);
    }
  }));

test("fetch retries once after a 401", () =>
  withSession(async ({ chabi, signIn, session: make }) => {
    const session = make();
    const tokens = await signIn();
    await session.adopt(tokens);
    chabi.failNext(ME, 401);
    const response = await session.fetch(chabi.url + ME, { headers: { "X-Mine": "1" } });
    assert.equal(response.status, 200);
    const [one, two] = sent(chabi, ME);
    assert.equal(one.headers.authorization, `Bearer ${tokens.accessToken}`);
    assert.equal(two.headers.authorization, `Bearer ${await session.accessToken()}`);
    assert.notEqual(one.headers.authorization, two.headers.authorization);
    assert.equal(two.headers["x-mine"], "1");
    assert.equal(refreshes(chabi), 1);

    for (let i = 0; i < 5; i++) chabi.failNext(ME, 401, { message: `refusal ${i}` });
    const refused = await session.fetch(chabi.url + ME);
    assert.equal(refused.status, 401);
    assert.equal((await refused.json()).error.message, "refusal 1", "the answer can be read");
    assert.equal(sent(chabi, ME).length, 4);
    assert.equal(refreshes(chabi), 2);

    const forbidden = make();
    await forbidden.adopt(await signIn());
    for (const status of [403, 503]) {
      const count = sent(chabi, "/api/v1/auth/introspect").length;
      chabi.failNext("/api/v1/auth/introspect", status);
      assert.equal((await forbidden.fetch(`${chabi.url}/api/v1/auth/introspect`, { method: "POST" })).status, status);
      assert.equal(sent(chabi, "/api/v1/auth/introspect").length, count + 1, `${status} is not tried again`);
    }
    assert.equal(refreshes(chabi), 2);
  }));

test("fetch sends a body it can send again", () =>
  withSession(async ({ chabi, signIn, session: make }) => {
    const route = `${chabi.url}/api/v1/auth/introspect`;
    const session = make();
    await session.adopt(await signIn());
    const text = "a=1&b=2";
    const form = new FormData();
    form.set("a", "1");
    const bodies = [text, new URLSearchParams(text), new TextEncoder().encode(text), new TextEncoder().encode(text).buffer, new DataView(new TextEncoder().encode(text).buffer), new Blob([text]), form];
    const lengths = [];
    const measuring = make({ fetch: async (url, init) => (lengths.push((await new Response(init.body).arrayBuffer()).byteLength), new Response(null, { status: 401 })) });
    await measuring.adopt(await signIn());
    for (const body of bodies) {
      chabi.failNext("/api/v1/auth/introspect", 401);
      await session.fetch(route, { method: "POST", body, headers: { "Content-Type": "application/x-www-form-urlencoded" } });
      const [one, two] = sent(chabi, "/api/v1/auth/introspect").slice(-2);
      // The parts of a form are separated by a new boundary each time, so of that one only the sizes are compared.
      if (body !== form) for (const request of [one, two]) assert.deepEqual(request.body, { a: "1", b: "2" }, `${body?.constructor?.name}`);
      await measuring.fetch(route, { method: "POST", body });
      const [a, b] = lengths.slice(-2);
      assert.ok(a > 0 && a === b, `${body?.constructor?.name}: ${a} and ${b}`);
    }
    const count = chabi.requests.length;
    const stream = new Blob([text]).stream();
    async function* generated() {
      yield new Uint8Array(1);
    }
    for (const body of [stream, generated(), { a: 1 }, 7]) {
      assert.ok((await rejection(session.fetch(route, { method: "POST", body, duplex: "half" }))) instanceof TypeError);
    }
    assert.equal(stream.locked, false);
    assert.equal(chabi.requests.length, count);
  }));

test("a request is not repeated as another user", () =>
  withSession(async ({ chabi, client, signIn, session: make }) => {
    // Ada's answer is held back until Eve has signed in.
    let release;
    const gate = new Promise((resolve) => (release = resolve));
    const session = make({ fetch: async (url, init) => {
      const response = await fetch(url, init);
      await gate;
      return response;
    } });
    await session.adopt(await signIn());
    await client.register({ email: "eve@example.com", password: "a long enough password" });
    const eve = await signIn({ email: "eve@example.com", password: "a long enough password" });
    chabi.failNext(ME, 401, { message: "for Ada" });
    const pending = session.fetch(chabi.url + ME);
    await until(() => sent(chabi, ME).length === 1, "Ada's request");
    await session.adopt(eve);
    release();
    const response = await pending;
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error.message, "for Ada");
    assert.equal(sent(chabi, ME).length, 1);
    assert.equal(await session.accessToken(), eve.accessToken);
    assert.equal(refreshes(chabi), 0);
  }));

test("the session's errors do not carry a token", () =>
  withSession(async ({ chabi, api, signIn, session: make }) => {
    // The worst a fetch can do: an error that quotes and carries the request.
    const loud = async (url, init) => {
      const error = new TypeError(`fetch failed for ${url} with ${new Headers(init.headers).get("authorization")}`);
      error.cause = Object.assign(new Error("connect"), { code: "ECONNRESET", request: init });
      throw error;
    };
    const tokens = await signIn();
    const session = make({ fetch: loud });
    await session.adopt(tokens);
    const error = await rejection(session.fetch(`${chabi.url}/reset/PATH-MARKER?t=QUERY-MARKER`));
    assert.ok(error instanceof ChabiUnavailableError);
    assert.equal(error.code, "unavailable");
    assert.equal(error.cause.code, "ECONNRESET");
    assertClean(error, tokens.accessToken, tokens.refreshToken, "PATH-MARKER", "QUERY-MARKER");

    // An access token and a header that cannot be sent: the platform's error would quote them.
    const odd = make({ api });
    await odd.adopt({ ...tokens, accessToken: "AT-MARKER\nX: y" });
    const unsendable = await rejection(odd.fetch(chabi.url + ME));
    assert.ok(unsendable instanceof TypeError);
    assertClean(unsendable, "AT-MARKER");
    const header = await rejection(session.fetch(chabi.url + ME, { headers: { "X-Key": "HEADER-MARKER\nx" } }));
    assert.ok(header instanceof TypeError);
    assertClean(header, "HEADER-MARKER");

    // An abort is the caller's own, and comes back as it was given. An aborted call costs no refresh.
    const reason = new Error("changed my mind");
    assert.equal(await rejection(odd.fetch(chabi.url + ME, { signal: AbortSignal.abort(reason) })), reason);
    const controller = new AbortController();
    const waiting = make();
    await waiting.adopt(tokens);
    chabi.jwks.stall(true); // a route that does not answer
    const pending = waiting.fetch(`${chabi.url}/.well-known/jwks.json`, { signal: controller.signal });
    await until(() => chabi.jwks.fetches === 1, "the request");
    controller.abort(reason);
    assert.equal(await rejection(pending), reason);
    assert.equal(refreshes(chabi), 0);
  }));

test("a failed action does not hold up the ones after it", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    const unhandled = [];
    const note = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", note);
    try {
      const kept = memoryStore();
      const broken = new Set();
      const store = Object.fromEntries(
        ["load", "save", "clear"].map((name) => [
          name,
          (...args) => {
            if (broken.has(name)) throw new Error(`${name} is broken`); // thrown, not rejected: worse than a promise
            return kept[name](...args);
          },
        ]),
      );
      let held = 0;
      const lock = async (run) => {
        if (broken.has("lock")) throw new Error("lock is broken");
        assert.equal(held++, 0, "one holder at a time");
        try {
          return await run();
        } finally {
          held--;
        }
      };
      const session = make({ store, lock });
      const tokens = await signIn();
      for (const name of ["load", "save", "lock"]) {
        broken.add(name);
        const calls = await Promise.allSettled([session.adopt(tokens), session.hasSession(), session.accessToken({ rejected: tokens.accessToken }), session.signOut()]);
        assert.ok(calls.some((c) => c.status === "rejected" && c.reason.message === `${name} is broken`), name);
        broken.delete(name);
        assert.equal(held, 0, `${name}: the lock was given back`);
        const next = await signIn();
        await session.adopt(next);
        assert.equal(await session.accessToken(), next.accessToken, `after a broken ${name}`);
      }
      expire();
      chabi.failNext(REFRESH, 503);
      const failed = session.accessToken();
      const has = session.hasSession();
      assert.equal(await has, true, "answered though the action before it failed");
      assert.equal((await rejection(failed)).status, 503);
      assert.equal(held, 0);
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(unhandled, []);
    } finally {
      process.off("unhandledRejection", note);
    }
  }));

test("a call that never ends does not hold up the session", { timeout: 20_000 }, () =>
  withSession(async ({ chabi }) => {
    let hang = false;
    const client = new PublicClient({
      baseUrl: chabi.url,
      clientId: chabi.clientId,
      timeoutMs: 150,
      // It takes the signal and never looks at it, and never settles.
      fetch: (...args) => (hang ? new Promise(() => {}) : fetch(...args)),
    });
    const unavailable = (error) => {
      assert.ok(error instanceof ChabiUnavailableError, `expected a ChabiUnavailableError, got ${error?.name}: ${error?.message}`);
      assert.equal(error.code, "unavailable");
    };
    const session = client.session();
    const tokens = await client.login({ email: chabi.user.email, password: chabi.user.password });
    await session.adopt(tokens);

    hang = true;
    const stuck = rejection(session.accessToken({ rejected: tokens.accessToken }));
    const behind = session.hasSession();
    unavailable(await stuck);
    assert.equal(await behind, true, "the action behind it had its turn");

    hang = false;
    const next = await session.accessToken({ rejected: tokens.accessToken });
    assert.ok(next !== tokens.accessToken, "the session goes on");

    hang = true;
    unavailable(await rejection(session.signOut()));
    assert.equal(await session.hasSession(), false, "the sign-out ended too");
  }));

test("a session resumes from the store", () =>
  withSession(async ({ chabi, signIn, session: make }) => {
    const store = memoryStore();
    const tokens = await signIn();
    await store.save(tokens.refreshToken);
    const session = make({ store });
    assert.equal(await session.hasSession(), true);
    assert.equal(refreshes(chabi), 0);
    const token = await session.accessToken();
    assert.equal(token.split(".").length, 3);
    assert.equal(await session.accessToken(), token);
    assert.equal(refreshes(chabi), 1);
    assert.equal(sent(chabi, REFRESH)[0].body.refresh_token, tokens.refreshToken);
    assert.notEqual(await store.load(), tokens.refreshToken);

    for (const nothing of [null, undefined, "", 7]) {
      const empty = make({ store: { load: async () => nothing, save: async () => {}, clear: async () => {} } });
      assert.equal(await empty.hasSession(), false);
      assert.ok((await rejection(empty.accessToken())) instanceof SignedOutError);
    }
    assert.equal(refreshes(chabi), 1);
  }));

test("with a lock the refresh token is read from the store", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    const shared = () => {
      let last = Promise.resolve();
      return (run) => {
        const result = last.then(run);
        last = result.catch(() => undefined);
        return result;
      };
    };
    const lock = shared();
    const store = memoryStore();
    const a = make({ store, lock });
    const b = make({ store, lock });
    await a.adopt(await signIn());
    await b.accessToken();
    assert.equal(refreshes(chabi), 1, "b had the refresh token only");
    expire();
    const [one, two] = await Promise.all([a.accessToken(), b.accessToken()]);
    assert.notEqual(one, two);
    assert.equal(refreshes(chabi), 3);
    assert.equal(new Set(sent(chabi, REFRESH).map((r) => r.body.refresh_token)).size, 3);
    assert.equal(await a.hasSession(), true);
    assert.equal(await b.hasSession(), true);

    // One signs out: the other finds the store empty and does not fall back to the spent token it remembers.
    await b.signOut();
    expire();
    const count = refreshes(chabi);
    assert.equal(await a.hasSession(), false);
    assert.ok((await rejection(a.accessToken())) instanceof SignedOutError);
    assert.equal(refreshes(chabi), count);

    // A store that could not save leaves memory with the only copy, also under a lock, and also when it kept the spent one.
    for (const clearFails of [false, true]) {
      let failing = false;
      const holder = memoryStore();
      const bad = {
        load: () => holder.load(),
        save: async (token) => {
          if (failing) throw new Error("the disk is full");
          await holder.save(token);
        },
        clear: async () => {
          if (clearFails) throw new Error("the disk is gone");
          await holder.clear();
        },
      };
      const c = make({ store: bad, lock });
      await c.adopt(await signIn());
      expire();
      failing = true;
      assert.match((await rejection(c.accessToken())).message, /full/);
      expire();
      assert.match((await rejection(c.accessToken())).message, /full/, "twice: the store is two tokens behind");
      failing = false;
      expire();
      assert.equal(await c.hasSession(), true);
      assert.equal((await c.accessToken()).split(".").length, 3);
    }
  }));

/** A lock that several sessions share: one holder at a time, in order. */
function sharedLock() {
  let last = Promise.resolve();
  return (run) => {
    const result = last.then(run);
    last = result.catch(() => undefined);
    return result;
  };
}

/** Signs a second user in, registering her the first time. */
async function signInEve({ client, signIn }) {
  const eve = { email: "eve@example.com", password: "a long enough password" };
  await client.register(eve).catch(() => undefined);
  return signIn(eve);
}

test("a session that could not be saved does not turn into the one before", () =>
  withSession(async (t) => {
    const { chabi, client, signIn, session: make, expire } = t;
    // How Ada's token came to be in the store: this session put it there, another tab has
    // rotated it since, or this session is new and has never seen it.
    const before = {
      "saved by this session": async (options) => {
        const session = make(options);
        await session.adopt(await signIn());
        return session;
      },
      "rotated by another tab": async (options) => {
        const session = make(options);
        const ada = await signIn();
        await session.adopt(ada);
        await make(options).accessToken();
        assert.notEqual(await options.store.load(), ada.refreshToken);
        return session;
      },
      "from before this session": async (options) => {
        await make(options).adopt(await signIn());
        return make(options);
      },
    };
    for (const [how, start] of Object.entries(before)) {
      for (const broken of [["save", "clear"], ["save", "clear", "load"]]) {
        for (const end of ["accessToken", "signOut", "signOut while the store is broken"]) {
          const what = `${how}, broken: ${broken}, ${end}`;
          const holder = memoryStore();
          let failing = [];
          const store = Object.fromEntries(
            ["load", "save", "clear"].map((name) => [
              name,
              async (...args) => {
                if (failing.includes(name)) throw new Error(`${name} failed`);
                return holder[name](...args);
              },
            ]),
          );
          const session = await start({ store, lock: sharedLock() });
          const adas = await holder.load();
          assert.match(adas, /^rt_/);

          const eve = await signInEve(t);
          failing = broken;
          assert.equal((await rejection(session.adopt(eve))).message, "save failed", what);
          assert.equal(await holder.load(), adas, "the store still has Ada's");
          if (end === "signOut while the store is broken") {
            assert.match((await rejection(session.signOut())).message, /failed$/, what);
            failing = [];
          } else {
            failing = [];
            assert.equal(await session.hasSession(), true);
            expire();
          }

          if (end === "accessToken") {
            const token = await session.accessToken();
            assert.equal(sent(chabi, REFRESH).at(-1).body.refresh_token, eve.refreshToken, what);
            assert.equal((await client.profile(token)).email, "eve@example.com", what);
            assert.notEqual(await holder.load(), adas, "saved, now that the store works");
            expire();
            assert.equal((await client.profile(await session.accessToken())).email, "eve@example.com", what);
          } else {
            if (end === "signOut") await session.signOut();
            assert.equal(sent(chabi, LOGOUT).at(-1).body.refresh_token, eve.refreshToken, what);
            const count = refreshes(chabi);
            assert.equal(await session.hasSession(), false, what);
            assert.ok((await rejection(session.accessToken())) instanceof SignedOutError, what);
            assert.equal(refreshes(chabi), count, "Ada's token was not used");
          }
        }
      }
    }
  }));

test("sign-out takes every step when the lock fails", () =>
  withSession(async ({ chabi, signIn, session: make }) => {
    const broken = new Error("the lock is broken");
    let late;
    // The lock never ran what it was given.
    const failures = {
      rejects: async () => {
        throw broken;
      },
      throws: () => {
        throw broken;
      },
      "settles without running it": async () => undefined,
      "rejects, and runs it later": async (run) => {
        late = run;
        throw broken;
      },
    };
    for (const [how, fail] of Object.entries(failures)) {
      const store = memoryStore();
      let lock = (run) => run();
      const session = make({ store, lock: (run) => lock(run) });
      const tokens = await signIn();
      await session.adopt(tokens);
      const count = sent(chabi, LOGOUT).length;
      lock = fail;
      const error = await rejection(session.signOut());
      if (how === "settles without running it") assert.match(error.message, /lock/);
      else assert.equal(error, broken, how);
      assert.equal(await store.load(), null, how);
      assert.deepEqual(sent(chabi, LOGOUT).slice(count).map((r) => r.body.refresh_token), [tokens.refreshToken], how);
      lock = (run) => run();
      assert.equal(await session.hasSession(), false, how);
      assert.ok((await rejection(session.accessToken())) instanceof SignedOutError, how);

      if (how === "rejects, and runs it later") {
        const next = await signIn();
        await session.adopt(next);
        await late();
        assert.equal(await session.accessToken(), next.accessToken, "the sign-out that comes late is not the next user's");
        assert.equal(sent(chabi, LOGOUT).length, count + 1);
      }
    }

    // The lock did run it, and rejects all the same: once is enough.
    const ran = {
      afterwards: async (run) => {
        await run();
        throw broken;
      },
      "while it was running": async (run) => {
        run();
        throw broken;
      },
      "after running it twice": async (run) => {
        await Promise.all([run(), run()]);
        throw broken;
      },
    };
    for (const [how, fail] of Object.entries(ran)) {
      const kept = memoryStore();
      let clears = 0;
      const store = { ...kept, clear: () => (clears++, kept.clear()) };
      let lock = (run) => run();
      const session = make({ store, lock: (run) => lock(run) });
      await session.adopt(await signIn());
      const count = sent(chabi, LOGOUT).length;
      lock = fail;
      chabi.delay(LOGOUT, 20);
      assert.equal(await rejection(session.signOut()), broken, how);
      chabi.delay(LOGOUT, 0);
      assert.equal(sent(chabi, LOGOUT).length, count + 1, how);
      assert.equal(sent(chabi, LOGOUT).at(-1).answer.status, 204, `${how}: it was waited for`);
      assert.equal(clears, 1, how);
      lock = (run) => run();
      assert.equal(await session.hasSession(), false, how);
    }

    // Only sign-out goes on without the lock: what uses a refresh token does not.
    const session = make({ lock: failures.rejects });
    const count = refreshes(chabi);
    assert.equal(await rejection(session.adopt(await signIn())), broken);
    assert.equal(await rejection(session.accessToken()), broken);
    assert.equal(refreshes(chabi), count);

    // An action whose call has already failed is not run any more: it would undo what came after it.
    let lock = failures["rejects, and runs it later"];
    const moved = make({ lock: (run) => lock(run) });
    assert.equal(await rejection(moved.adopt(await signIn())), broken);
    lock = (run) => run();
    const next = await signIn();
    await moved.adopt(next);
    await late();
    assert.equal(await moved.accessToken(), next.accessToken);
  }));

test("adopt takes nothing when the lock fails without running it", () =>
  withSession(async ({ signIn, session: make }) => {
    const store = memoryStore();
    const broken = new Error("the lock is broken");
    let lock = (run) => run();
    const session = make({ store, lock: (run) => lock(run) });
    const before = await signIn();
    await session.adopt(before);
    lock = async () => {
      throw broken;
    };
    assert.equal(await rejection(session.adopt(await signIn())), broken);
    lock = (run) => run();
    assert.equal(await session.accessToken(), before.accessToken);
    assert.equal(await store.load(), before.refreshToken);
  }));

test("an action that is still running is waited for when the lock gives up", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    const unhandled = [];
    const note = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", note);
    try {
      const stolen = new Error("the lock was stolen");
      for (const [how, giveUp] of Object.entries({
        rejects: async (run) => {
          run();
          throw stolen;
        },
        "resolves too early": async (run) => {
          run();
        },
      })) {
        let steal = false;
        const session = make({
          lock: (run) => {
            if (!steal) return run();
            steal = false;
            return giveUp(run);
          },
        });
        await session.adopt(await signIn());
        expire();
        chabi.delay(REFRESH, 50);
        const count = refreshes(chabi);
        steal = true;
        const [first, second] = await Promise.allSettled([session.accessToken(), session.accessToken()]);
        assert.equal(refreshes(chabi), count + 1, `${how}: the same refresh token was not sent again`);
        if (how === "rejects") assert.equal(first.reason, stolen);
        else assert.equal(first.value, second.value);
        assert.equal(second.status, "fulfilled", `${how}: ${second.reason}`);
        assert.equal(await session.accessToken(), second.value);

        // The same when what is running fails.
        expire();
        chabi.failNext(REFRESH, 503);
        steal = true;
        const failed = await rejection(session.accessToken());
        if (how === "rejects") assert.equal(failed, stolen);
        else assert.equal(failed.status, 503);
        assert.equal(await session.hasSession(), true);
      }
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual(unhandled, []);
    } finally {
      process.off("unhandledRejection", note);
    }
  }));

test("fetch never sends a request as another session", () =>
  withSession(async (t) => {
    const { chabi, api, signIn, session: make, expire } = t;
    const post = { method: "POST", body: "transfer=1" };
    const bare = ({ sessionId, ...tokens }) => tokens;
    for (const named of [true, false]) {
      // An api may leave the session's ID out: then only a session's own refresh token is known to be its own.
      const cut = named ? (tokens) => tokens : bare;
      const options = () => ({ store: memoryStore(), lock: sharedLock(), api: { ...api, refresh: async (token) => cut(await api.refresh(token)) } });
      const what = named ? "with session IDs" : "without session IDs";

      const shared = options();
      const a = make(shared);
      const b = make(shared);
      await a.adopt(cut(await signIn()));
      await b.signOut();
      await b.adopt(cut(await signInEve(t)));
      expire();
      let count = sent(chabi, ME).length;
      const calls = await Promise.allSettled([a.fetch(chabi.url + ME, post), a.fetch(chabi.url + ME)]);
      for (const { reason } of calls) assert.ok(reason instanceof SignedOutError, `${what}: ${reason}`);
      assert.equal(sent(chabi, ME).length, count, `${what}: nothing was sent`);
      // From here on the session that the store names is the one held.
      assert.equal((await (await a.fetch(chabi.url + ME)).json()).data.email, "eve@example.com");
      // A session that held nothing takes the store's.
      assert.equal((await make(shared).fetch(chabi.url + ME)).status, 200);

      // A sign-in that is still under way when fetch is called.
      const session = make(options());
      const early = [session.adopt(cut(await signIn())), session.fetch(chabi.url + ME)];
      assert.equal((await early[1]).status, 200, "nothing was held yet");
      await early[0];
      const eve = cut(await signInEve(t));
      count = sent(chabi, ME).length;
      const adopting = session.adopt(eve);
      assert.ok((await rejection(session.fetch(chabi.url + ME, post))) instanceof SignedOutError, what);
      await adopting;
      assert.equal(sent(chabi, ME).length, count, what);

      // The session's own refresh changes nothing, before the request and after a 401.
      expire();
      assert.equal((await session.fetch(chabi.url + ME)).status, 200, what);
      chabi.failNext(ME, 401);
      assert.equal((await session.fetch(chabi.url + ME)).status, 200, what);

      // After a 401 the answer is handed back when somebody else has signed in meanwhile.
      let signedIn;
      const other = cut(await signIn());
      const changing = make({
        ...options(),
        fetch: async (url, init) => {
          const response = await fetch(url, init);
          signedIn ??= changing.adopt(other);
          await signedIn;
          return response;
        },
      });
      await changing.adopt(cut(await signInEve(t))); // the clock has moved: tokens of her own
      count = sent(chabi, ME).length;
      chabi.failNext(ME, 401);
      assert.equal((await changing.fetch(chabi.url + ME)).status, 401, what);
      assert.equal(sent(chabi, ME).length, count + 1, what);
    }

    // Another tab that refreshed the same session has not changed it.
    const shared = { store: memoryStore(), lock: sharedLock() };
    const a = make(shared);
    const b = make(shared);
    await a.adopt(await signIn());
    expire();
    await b.accessToken();
    assert.equal((await a.fetch(chabi.url + ME)).status, 200);
  }));

test("an http origin is allowed only for a loopback host", () =>
  withSession(async ({ api }) => {
    const options = (allowedOrigins, more = {}) => ({ api, allowedOrigins, ...more });
    for (const origin of ["http://api.example.com", "http://10.0.0.7:8080", "http://127.0.0.1.example.com", "http://localhost.example.com"]) {
      assert.throws(() => new Session(options([origin])), (e) => e instanceof TypeError && /allowInsecureHttp/.test(e.message), origin);
      assert.throws(() => new Session(options(["https://api.example.com", origin])), TypeError, origin);
      assert.throws(() => new Session(options([origin], { allowInsecureHttp: "yes" })), TypeError, origin);
      assert.ok(new Session(options([origin], { allowInsecureHttp: true })));
    }
    for (const origin of ["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000", "http://app.localhost", "https://api.example.com"]) {
      assert.ok(new Session(options([origin])), origin);
    }
    assert.throws(() => new Session(options(["ftp://api.example.com"], { allowInsecureHttp: true })), TypeError);

    // A client passes its own setting on, and the options of the session come first.
    const plain = new PublicClient({ baseUrl: "http://id.example.com", clientId: "app_test", allowInsecureHttp: true });
    assert.ok(plain.session());
    assert.ok(plain.session({ allowedOrigins: ["http://api.example.com"] }));
    assert.throws(() => plain.session({ allowInsecureHttp: false }), TypeError);
    const secure = new PublicClient({ baseUrl: "https://id.example.com", clientId: "app_test" });
    assert.ok(secure.session());
    assert.throws(() => secure.session({ allowedOrigins: ["http://api.example.com"] }), TypeError);
  }));

test("the store, the lock, the fetch and the clock are checked", () =>
  withSession(async ({ api, client }) => {
    const { load, save, clear } = memoryStore();
    for (const store of [null, 7, {}, { load, save }, { load, clear }, { save, clear }, { load, save, clear: true }]) {
      assert.throws(() => new Session({ api, store }), (e) => e instanceof TypeError && /^store /.test(e.message));
      if (store !== null) assert.throws(() => client.session({ store }), TypeError);
    }
    for (const name of ["lock", "fetch", "now"]) {
      for (const value of [null, 7, "x", {}]) assert.throws(() => new Session({ api, [name]: value }), (e) => e instanceof TypeError && e.message.startsWith(`${name} `), `${name}: ${value}`);
      assert.ok(new Session({ api, [name]: undefined }));
    }
    assert.ok(new Session({ api, store: undefined }));
    assert.ok(new Session({ api, store: { load, save, clear }, lock: (run) => run(), fetch, now: Date.now }));
  }));

test("a refresh answer of Chabi without usable tokens ends the session", () =>
  withSession(async ({ chabi, signIn, session: make, expire }) => {
    // Chabi's 200 says that the refresh token is used up, also when nothing usable comes with it.
    const broken = [
      ["no access token", (d) => ({ ...d, access_token: undefined })],
      ["no refresh token", (d) => ({ ...d, refresh_token: undefined })],
      ["no members at all", () => ({})],
      ["no expiry", (d) => ({ ...d, expires_in: undefined })],
      ["a member of the wrong type", (d) => ({ ...d, session_id: 5 })],
      ["another kind of token", (d) => ({ ...d, token_type: "mac" })],
    ];
    for (const [what, change] of broken) {
      const store = memoryStore();
      const session = make({ store });
      await session.adopt(await signIn());
      expire();
      const count = refreshes(chabi);
      chabi.alterNext(REFRESH, change);
      const over = await rejection(session.accessToken());
      assert.ok(over instanceof SignedOutError, `${what}: ${over}`);
      assert.ok(over.cause instanceof ChabiUnavailableError, `${what}: ${over.cause}`);
      assert.equal(over.cause.code, "invalid_response", what);
      assert.match(over.cause.message, /access.token|refresh.token|expires_in|session_id|token_type/i, what);
      assert.equal(await store.load(), null, what);
      assert.ok((await rejection(session.accessToken())) instanceof SignedOutError, what);
      assert.equal(refreshes(chabi), count + 1, `${what}: the used token is not sent again`);
    }
  }));

test("an answer to a refresh that is not Chabi's keeps the session", () =>
  withSession(async ({ chabi, client }) => {
    const answers = [
      ["a proxy's page", "<html>please sign in to the network</html>"],
      ["JSON without data", '{"status":"ok"}'],
      ["data that is null", '{"data":null}'],
      ["data that is text", '{"data":"ok"}'],
      ["data that is a list", '{"data":[]}'],
      ["nothing", ""],
    ];
    for (const [what, body] of answers) {
      let other = false;
      const proxied = new PublicClient({
        baseUrl: chabi.url,
        clientId: chabi.clientId,
        fetch: (url, init) => (other && String(url).endsWith(REFRESH) ? Promise.resolve(new Response(body, { status: 200 })) : fetch(url, init)),
      });
      const store = memoryStore();
      const session = proxied.session({ store });
      const tokens = await client.login({ email: chabi.user.email, password: chabi.user.password });
      await session.adopt(tokens);
      other = true;
      const error = await rejection(session.accessToken({ rejected: tokens.accessToken }));
      assert.ok(error instanceof ChabiUnavailableError && error.code === "invalid_response", `${what}: ${error}`);
      assert.equal(await store.load(), tokens.refreshToken, what);
      other = false;
      assert.ok((await session.accessToken({ rejected: tokens.accessToken })) !== tokens.accessToken, what);
    }
  }));

test("fetch refuses a Host that is not that of the URL", () =>
  withSession(async ({ client, chabi, signIn }) => {
    // The token goes to the allowed origin's server, and the Host says which application there gets it.
    const session = client.session();
    await session.adopt(await signIn());
    for (const headers of [{ Host: "evil.example" }, { host: `${new URL(chabi.url).hostname}:1` }, new Headers([["HOST", "evil.example"]])]) {
      const error = await rejection(session.fetch(chabi.url + ME, { headers }));
      assert.ok(error instanceof TypeError, `${error}`);
    }
    assert.equal(sent(chabi, ME).length, 0, "nothing was sent");
    assert.equal((await session.fetch(chabi.url + ME, { headers: { Host: new URL(chabi.url).host } })).status, 200);
  }));
