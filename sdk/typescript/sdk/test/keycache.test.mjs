import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { inspect } from "node:util";
import { setTimeout as sleep } from "node:timers/promises";
import { KeysUnavailableError } from "../dist/index.js";
import { KeyCache, MIN_REFETCH_MS } from "../dist/jwks.js";
import { startFakeChabi } from "./fake-chabi.mjs";
import { rsaKey } from "./keys.mjs";

const JWKS = "/.well-known/jwks.json";
const TTL = 300_000;

/**
 * Runs `run` with a fake Chabi, a key cache on its key set and the clock the cache reads.
 * `options` are laid over the cache's; `options.url` is a function of the fake.
 */
async function withCache(run, options = {}) {
  const chabi = await startFakeChabi();
  const clock = { t: 1_800_000_000_000 };
  const { url, ...rest } = options;
  const cache = new KeyCache({
    url: url ? url(chabi) : chabi.url + JWKS,
    cacheTtlMs: TTL,
    timeoutMs: 2000,
    staleWaitMs: 20,
    allowInsecureHttp: false,
    now: () => clock.t,
    ...rest,
  });
  try {
    return await run({ chabi, cache, clock });
  } finally {
    chabi.jwks.stall(false);
    await chabi.close();
  }
}

/** The rejection of a promise, or a failed assertion when it resolves. */
async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** Waits until the fake has seen `count` key set requests. */
async function arrived(chabi, count) {
  for (let i = 0; i < 400 && chabi.jwks.fetches < count; i++) await sleep(5);
  assert.equal(chabi.jwks.fetches, count);
}

function assertUnavailable(error, what = "the call") {
  assert.ok(error instanceof KeysUnavailableError, `${what}: expected a KeysUnavailableError, got ${error?.name}`);
  assert.equal(error.status, 503, what);
  assert.equal(error.code, "identity_unavailable", what);
}

test("keys are fetched once and cached", async () => {
  await withCache(async ({ chabi, cache, clock }) => {
    const first = await cache.key("key-1", "RS256");
    assert.equal(first.n, chabi.keys[0].publicJwk.n);
    assert.equal(first.alg, "RS256");
    for (let i = 0; i < 24; i++) assert.ok(await cache.key("key-1", "RS256"));
    const together = await Promise.all(Array.from({ length: 25 }, () => cache.key("key-1-rs384", "RS384")));
    assert.ok(together.every((key) => key?.alg === "RS384"));
    assert.equal(chabi.jwks.fetches, 1);

    // Up to the last millisecond of the lifetime the cached key is used as it is.
    clock.t += TTL - 1;
    assert.ok(await cache.key("key-1", "RS256"));
    assert.equal(chabi.jwks.fetches, 1);

    // A key is found only for the algorithm it is published for.
    assert.equal(await cache.key("key-1", "RS384"), undefined);
    assert.equal(await cache.key("key-1-rs384", "RS256"), undefined);
  });
});

test("a key change is picked up", async () => {
  await withCache(async ({ chabi, cache, clock }) => {
    assert.ok(await cache.key("key-1", "RS256"));
    const second = chabi.jwks.rotate();
    clock.t += 31_000;
    const found = await cache.key("key-2", "RS256");
    assert.equal(found.n, second.publicJwk.n);
    assert.equal(chabi.jwks.fetches, 2);
    assert.ok(await cache.key("key-1", "RS256"), "a key that is still published stays");

    // The old keys are retired: they go once the lifetime has passed and a fetch has ended.
    const third = chabi.jwks.rotate({ retire: true });
    clock.t += TTL + 1;
    assert.equal((await cache.key("key-3", "RS256")).n, third.publicJwk.n);
    assert.equal(chabi.jwks.fetches, 3);
    assert.equal(await cache.key("key-1", "RS256"), undefined);
    assert.equal(await cache.key("key-2", "RS256"), undefined);
    assert.equal(chabi.jwks.fetches, 3);
  });
});

test("made-up key IDs cannot hammer the JWKS endpoint", async () => {
  await withCache(async ({ chabi, cache, clock }) => {
    assert.ok(await cache.key("key-1", "RS256"));
    assert.equal(chabi.jwks.fetches, 1);

    /** A hundred key IDs nobody has, half of them at once. In an outage each is answered as one. */
    const hammer = async (round, outage = false) => {
      const answered = async (kid, alg) => {
        if (outage) assertUnavailable(await rejection(cache.key(kid, alg)), kid);
        else assert.equal(await cache.key(kid, alg), undefined, kid);
      };
      for (let i = 0; i < 50; i++) await answered(`made-up-${round}-${i}`, "RS256");
      await Promise.all(Array.from({ length: 50 }, (_, i) => answered(`made-up-${round}-b${i}`, "RS512")));
    };

    clock.t += MIN_REFETCH_MS - 1;
    await hammer(1);
    assert.equal(chabi.jwks.fetches, 1, "no fetch within 30 seconds of the last one");

    clock.t += 1;
    await hammer(2);
    assert.equal(chabi.jwks.fetches, 2, "one fetch once 30 seconds have passed");

    clock.t += MIN_REFETCH_MS - 1;
    await hammer(3);
    assert.equal(chabi.jwks.fetches, 2);

    // A fetch that failed counts as much as one that worked.
    chabi.jwks.fail(true);
    clock.t += 1;
    await hammer(4, true);
    assert.equal(chabi.jwks.fetches, 3);
    clock.t += MIN_REFETCH_MS - 1;
    await hammer(5, true);
    assert.equal(chabi.jwks.fetches, 3);
    clock.t += 1;
    await hammer(6, true);
    assert.equal(chabi.jwks.fetches, 4);
  });
});

test("concurrent verifications share one JWKS fetch", async () => {
  // An empty cache and a slow answer: twenty callers, one request, the same key for all.
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  let calls = 0;
  const slowFetch = async (...args) => {
    calls++;
    await gate;
    return fetch(...args);
  };
  await withCache(
    async ({ chabi, cache, clock }) => {
      const waiting = Array.from({ length: 20 }, (_, i) => cache.key(i % 2 ? "key-1" : "key-1-rs512", i % 2 ? "RS256" : "RS512"));
      await sleep(30);
      assert.equal(calls, 1);
      release();
      const keys = await Promise.all(waiting);
      assert.ok(keys.every((key) => key?.n === chabi.keys[0].publicJwk.n));
      assert.equal(calls, 1);
      assert.equal(chabi.jwks.fetches, 1);

      // A stale cache: again one request for everybody.
      clock.t += TTL + 1;
      const stale = await Promise.all(Array.from({ length: 20 }, () => cache.key("key-1", "RS256")));
      assert.ok(stale.every((key) => key !== undefined));
      await arrived(chabi, 2);
      assert.equal(calls, 2);
    },
    { fetch: slowFetch },
  );

  // The same with a key set that does not answer, and then drops the request: one request, one failure for all.
  await withCache(async ({ chabi, cache }) => {
    chabi.jwks.stall(true);
    const waiting = Array.from({ length: 20 }, () => rejection(cache.key("key-1", "RS256")));
    await arrived(chabi, 1);
    await sleep(30);
    chabi.jwks.stall(false);
    for (const error of await Promise.all(waiting)) assertUnavailable(error);
    assert.equal(chabi.jwks.fetches, 1);
  });
});

test("an outage does not turn valid tokens into invalid ones", async () => {
  await withCache(async ({ chabi, cache, clock }) => {
    const key = await cache.key("key-1", "RS256");
    chabi.jwks.fail(true);
    clock.t += TTL + 1;
    for (let i = 0; i < 5; i++) {
      const again = await cache.key("key-1", "RS256");
      assert.deepEqual(again, key, "a known key outlives its cache lifetime while the key set cannot be fetched");
      // The caller above waits only briefly, so its fetch may still be running. It has to
      // end before the clock moves: a fetch that is still running is shared by the next
      // caller, and one that ends after the clock moved counts as an attempt made then.
      // A key that is not known waits for the running fetch and starts none of its own.
      await arrived(chabi, 2 + i);
      assertUnavailable(await rejection(cache.key("made-up", "RS256")));
      assert.equal(chabi.jwks.fetches, 2 + i, "one attempt for each time the floor passed");
      clock.t += MIN_REFETCH_MS;
    }
    assert.equal(chabi.jwks.fetches, 6, "the cache kept trying");

    chabi.jwks.fail(false);
    clock.t += MIN_REFETCH_MS;
    const before = chabi.jwks.fetches;
    assert.ok(await cache.key("key-9", "RS256") === undefined);
    assert.equal(chabi.jwks.fetches, before + 1);
    assert.deepEqual(await cache.key("key-1", "RS256"), key);
    assert.equal(chabi.jwks.fetches, before + 1, "fresh again after the outage");
  });

  // No keys at all: the answer is "unavailable", and the next caller tries again at once.
  await withCache(async ({ chabi, cache }) => {
    chabi.jwks.fail(true);
    assertUnavailable(await rejection(cache.key("key-1", "RS256")));
    assert.equal(chabi.jwks.fetches, 1);
    assertUnavailable(await rejection(cache.key("key-1", "RS256")));
    assert.equal(chabi.jwks.fetches, 2, "with no keys the 30 second floor does not apply");
    chabi.jwks.fail(false);
    assert.ok(await cache.key("key-1", "RS256"));
    assert.equal(chabi.jwks.fetches, 3);
  });

  // Nothing listening: the error says so by name and code, and holds nothing of the URL.
  const closed = await startFakeChabi();
  await closed.close();
  const cache = new KeyCache({
    url: `${closed.url}${JWKS}?marker=URL-MARKER`,
    cacheTtlMs: TTL, timeoutMs: 2000, staleWaitMs: 20, allowInsecureHttp: false, now: Date.now,
  });
  const error = await rejection(cache.key("key-1", "RS256"));
  assertUnavailable(error);
  assert.equal(error.cause?.code, "ECONNREFUSED");
  const shown = inspect(error, { depth: Infinity }) + String(error) + JSON.stringify(error);
  assert.ok(!shown.includes("URL-MARKER") && !shown.includes(closed.url), "the error does not hold the URL");
});

test("a key that is not known is an outage only while the newest fetch failed", async () => {
  await withCache(async ({ chabi, cache, clock }) => {
    const key = await cache.key("key-1", "RS256");

    // The newest fetch worked, so the key set does not have the key.
    assert.equal(await cache.key("key-2", "RS256"), undefined);
    assert.equal(chabi.jwks.fetches, 1);
    clock.t += MIN_REFETCH_MS;
    assert.equal(await cache.key("key-2", "RS256"), undefined);
    assert.equal(chabi.jwks.fetches, 2, "fetched again, with the same result");

    // The newest fetch failed: key-2 may have been published since. Nobody can say.
    chabi.jwks.rotate();
    chabi.jwks.fail(true);
    clock.t += MIN_REFETCH_MS;
    assertUnavailable(await rejection(cache.key("key-2", "RS256")), "the caller that waited for the fetch");
    assert.equal(chabi.jwks.fetches, 3);
    clock.t += MIN_REFETCH_MS - 1;
    assertUnavailable(await rejection(cache.key("key-2", "RS256")), "a caller for whom no fetch is due");
    assertUnavailable(await rejection(cache.key("key-1", "RS384")), "a known key ID with another algorithm");
    assert.equal(chabi.jwks.fetches, 3, "the answer costs no fetch");
    // What is known goes on, within its lifetime and past it.
    assert.deepEqual(await cache.key("key-1", "RS256"), key);
    clock.t += TTL;
    assert.deepEqual(await cache.key("key-1", "RS256"), key);
    await arrived(chabi, 4);
    assertUnavailable(await rejection(cache.key("key-2", "RS256")), "the second failure in a row");

    // Chabi is back: the new key is found, and a key nobody has is unknown again.
    chabi.jwks.fail(false);
    clock.t += MIN_REFETCH_MS;
    assert.ok(await cache.key("key-2", "RS256"));
    assert.equal(await cache.key("key-3", "RS256"), undefined);
    assert.equal(chabi.jwks.fetches, 5);
  });

  // The error names what failed, also for a caller for whom no fetch is due.
  let broken = false;
  const flaky = async (...args) => {
    if (broken) throw Object.assign(new TypeError("fetch failed THROW-MARKER"), { code: "ECONNRESET" });
    return fetch(...args);
  };
  await withCache(
    async ({ cache, clock }) => {
      await cache.key("key-1", "RS256");
      broken = true;
      clock.t += MIN_REFETCH_MS;
      for (let i = 0; i < 2; i++) {
        const error = await rejection(cache.key("key-2", "RS256"));
        assertUnavailable(error);
        assert.equal(error.cause?.code, "ECONNRESET");
        assert.ok(!inspect(error, { depth: Infinity }).includes("THROW-MARKER"));
      }
    },
    { fetch: flaky },
  );
});

test("a stale key waits only briefly for a slow fetch", async () => {
  await withCache(
    async ({ chabi, cache, clock }) => {
      const key = await cache.key("key-1", "RS256");
      chabi.jwks.stall(true);
      clock.t += TTL + 1;

      let started = performance.now();
      assert.deepEqual(await cache.key("key-1", "RS256"), key);
      let took = performance.now() - started;
      assert.ok(took >= 45, `the fetch is given the brief wait (${took} ms)`);
      assert.ok(took < 50 + 200, `the caller is not held by the fetch (${took} ms)`);

      // A second caller joins the same fetch and waits no longer than the first.
      started = performance.now();
      assert.deepEqual(await cache.key("key-1", "RS256"), key);
      took = performance.now() - started;
      assert.ok(took < 50 + 200, `the second caller is not held either (${took} ms)`);
      assert.equal(chabi.jwks.fetches, 2);
    },
    { staleWaitMs: 50, timeoutMs: 5000 },
  );
});

test("the brief wait for a slow fetch is counted from the start of the fetch", { timeout: 20_000 }, async () => {
  const WAIT = 400;
  await withCache(
    async ({ chabi, cache, clock }) => {
      const key = await cache.key("key-1", "RS256");
      chabi.jwks.stall(true);
      clock.t += TTL + 1;

      // The first caller starts the fetch; another joins halfway and waits only for the rest.
      const begun = performance.now();
      const first = cache.key("key-1", "RS256").then((found) => ({ found, at: performance.now() - begun }));
      await sleep(WAIT / 2);
      const joined = performance.now();
      assert.deepEqual(await cache.key("key-1", "RS256"), key);
      const halfway = performance.now() - joined;
      assert.ok(halfway < WAIT * 0.8, `a caller that joins halfway waits for the rest, not the whole wait again (${halfway} ms)`);
      const one = await first;
      assert.deepEqual(one.found, key);
      assert.ok(one.at >= WAIT - 10, `the first caller gives the fetch the whole wait (${one.at} ms)`);

      // The wait is over and the fetch still hangs: everybody gets the old key at once.
      for (let i = 0; i < 3; i++) {
        const started = performance.now();
        assert.deepEqual(await cache.key("key-1", "RS256"), key);
        const took = performance.now() - started;
        assert.ok(took < WAIT / 4, `a caller after the wait is not held at all (${took} ms)`);
      }
      // A key that is not known still waits for the fetch itself.
      const unknown = rejection(cache.key("key-2", "RS256"));
      assert.equal(await Promise.race([unknown, sleep(WAIT / 2, "waiting")]), "waiting");
      assert.equal(chabi.jwks.fetches, 2);
      chabi.jwks.stall(false); // which drops the request: a failed fetch
      assertUnavailable(await unknown);
    },
    { staleWaitMs: WAIT, timeoutMs: 10_000 },
  );
});

test("a fetch that ignores its time limit does not wedge the key cache", { timeout: 20_000 }, async () => {
  let calls = 0;
  let hang = true;
  // It takes the signal and never looks at it, and never settles.
  const deaf = (...args) => {
    calls++;
    return hang ? new Promise(() => {}) : fetch(...args);
  };
  const within = (promise) => Promise.race([promise, sleep(3000, "no end")]);
  await withCache(
    async ({ chabi, cache, clock }) => {
      const started = performance.now();
      const error = await within(rejection(cache.key("key-1", "RS256")));
      const took = performance.now() - started;
      assert.notEqual(error, "no end", "the cache has a time limit of its own");
      assertUnavailable(error);
      assert.equal(error.cause?.name, "TimeoutError");
      assert.ok(took >= 140 && took < 1500, `ended after about 150 ms (${took} ms)`);
      assert.equal(calls, 1);

      // The fetch that never ended is over as far as the cache goes: the next caller starts another.
      const again = await within(rejection(cache.key("key-1", "RS256")));
      assert.notEqual(again, "no end");
      assertUnavailable(again);
      assert.equal(calls, 2);
      hang = false;
      const key = await within(cache.key("key-1", "RS256"));
      assert.equal(key?.n, chabi.keys[0].publicJwk.n);
      assert.equal(calls, 3);

      // With keys: a fetch that hangs for ever counts as a failed one, and the floor runs from its end.
      hang = true;
      clock.t += TTL + 1;
      assert.deepEqual(await within(cache.key("key-1", "RS256")), key);
      assert.equal(calls, 4);
      await sleep(250);
      clock.t += MIN_REFETCH_MS;
      hang = false;
      chabi.jwks.rotate();
      assert.ok(await within(cache.key("key-2", "RS256")), "a new fetch could start");
      assert.equal(calls, 5);
    },
    { fetch: deaf, timeoutMs: 150 },
  );
});

test("a JWKS fetch that never answers ends at the time limit", async () => {
  await withCache(
    async ({ chabi, cache }) => {
      chabi.jwks.stall(true);
      const started = performance.now();
      // Without the limit the call would never end, so the test gives up by itself.
      const giveUp = new AbortController();
      const error = await Promise.race([
        rejection(cache.key("key-1", "RS256")),
        sleep(3000, "no end", { signal: giveUp.signal }).catch(() => undefined),
      ]);
      giveUp.abort();
      const took = performance.now() - started;
      assert.notEqual(error, "no end", "the fetch has a time limit of its own");
      assertUnavailable(error);
      assert.equal(error.cause?.name, "TimeoutError");
      assert.ok(took >= 140 && took < 1500, `ended after about 150 ms (${took} ms)`);
      assert.equal(chabi.jwks.fetches, 1);
    },
    { timeoutMs: 150 },
  );
});

test("keys are not fetched over plain HTTP", () => {
  const options = (url, allowInsecureHttp = false) => ({ url, cacheTtlMs: TTL, timeoutMs: 2000, staleWaitMs: 20, allowInsecureHttp, now: Date.now });
  const refused = (url) =>
    assert.throws(
      () => new KeyCache(options(url)),
      (error) => error instanceof TypeError && !error.message.includes("example.com") && !error.message.includes("hunter2"),
    );

  refused("http://id.example.com/.well-known/jwks.json");
  refused("http://127.0.0.1.example.com/.well-known/jwks.json");
  refused("ftp://id.example.com/jwks.json");
  refused("file:///etc/jwks.json");
  refused("not a url");
  refused("https://user:hunter2@id.example.com/.well-known/jwks.json");

  new KeyCache(options("https://id.example.com/.well-known/jwks.json"));
  new KeyCache(options("http://127.0.0.1:8080/.well-known/jwks.json"));
  new KeyCache(options("http://localhost:8080/.well-known/jwks.json"));
  new KeyCache(options("http://[::1]:8080/.well-known/jwks.json"));
  new KeyCache(options("http://id.localhost/.well-known/jwks.json"));
  new KeyCache(options("http://id.example.com/.well-known/jwks.json", true));
});

test("the JWKS fetch does not follow a redirect", async () => {
  // Followed, the keys would be taken from the other server, which has a set of its own.
  const other = await startFakeChabi();
  try {
    for (const status of [301, 302, 303, 307, 308]) {
      await withCache(async ({ chabi, cache, clock }) => {
        const attempts = () => chabi.requests.filter((r) => r.path === JWKS).length;
        chabi.redirectNext(JWKS, status, `${other.url}${JWKS}?hint=LOCATION-MARKER`);
        const error = await rejection(cache.key("key-1", "RS256"));
        assertUnavailable(error, String(status));
        const shown = inspect(error, { depth: Infinity, showHidden: true });
        for (const marker of ["LOCATION-MARKER", other.url]) assert.equal(shown.includes(marker), false, shown);

        // A failed fetch like any other: the next one can work, and keys that are known are kept.
        const { n } = await cache.key("key-1", "RS256");
        assert.equal(attempts(), 2);
        clock.t += TTL;
        chabi.redirectNext(JWKS, status, other.url + JWKS);
        assert.equal((await cache.key("key-1", "RS256")).n, n);
        assert.equal(attempts(), 3);
      }, { staleWaitMs: 1000 });
    }
    assert.equal(other.requests.length, 0, "the other server was not called at all");
  } finally {
    await other.close();
  }

  // What a browser's fetch answers for a redirect, and a fetch that followed one against its orders.
  const { publicJwk } = rsaKey();
  const set = JSON.stringify({ keys: [{ kty: "RSA", kid: "key-1", alg: "RS256", n: publicJwk.n, e: publicJwk.e }] });
  const hidden = { type: "opaqueredirect", status: 0, redirected: false, headers: new Headers(), body: null };
  const followed = Object.defineProperty(new Response(set), "redirected", { value: true });
  for (const answer of [hidden, followed]) {
    const modes = [];
    await withCache(async ({ cache }) => assertUnavailable(await rejection(cache.key("key-1", "RS256"))), {
      fetch: async (_url, init) => (modes.push(init.redirect), answer),
    });
    // Some platforms refuse "error" with a TypeError.
    assert.deepEqual(modes, ["manual"]);
  }
});

test("a JWKS answer that is too large or not JSON is a failed fetch", async () => {
  const jwk = rsaKey().publicJwk;
  const entry = (kid) => ({ kty: "RSA", use: "sig", kid, n: jwk.n, e: jwk.e });
  const good = JSON.stringify({ keys: [entry("k1")] });
  // A sound key set with another key in it, so that only the rule under test refuses it.
  const other = { keys: [entry("k2")] };
  const large = JSON.stringify({ ...other, padding: "x".repeat(2 << 20) });

  let answer = { body: good };
  let served = 0;
  const server = createServer((req, res) => {
    served++;
    const { body, status = 200, chunked = false } = answer;
    res.writeHead(status, { "Content-Type": "application/json", ...(chunked ? {} : { "Content-Length": Buffer.byteLength(body) }) });
    res.end(body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const clock = { t: 1_800_000_000_000 };
  const make = () =>
    new KeyCache({
      url: `http://127.0.0.1:${server.address().port}${JWKS}`,
      cacheTtlMs: TTL, timeoutMs: 5000, staleWaitMs: 20, allowInsecureHttp: false, now: () => clock.t,
    });

  try {
    const cache = make();
    assert.ok(await cache.key("k1", "RS256"));

    const bad = {
      "2 MiB with a length": { body: large },
      "2 MiB without a length": { body: large, chunked: true },
      "not JSON": { body: "not json" },
      "a JSON array": { body: JSON.stringify([entry("k2")]) },
      "a JSON string": { body: JSON.stringify("keys") },
      "JSON null": { body: "null" },
      "a 404 with a key set": { body: JSON.stringify(other), status: 404 },
      "a 201 with a key set": { body: JSON.stringify(other), status: 201 },
      "a 500": { body: "{}", status: 500 },
      // Not the form of a key set: the answer was not understood, so nothing of it is used.
      "keys that are a string": { body: JSON.stringify({ keys: "x" }) },
      "keys that are an object": { body: JSON.stringify({ keys: { k2: entry("k2") } }) },
      "keys that are a number": { body: JSON.stringify({ keys: 0 }) },
      "an entry that is a string": { body: JSON.stringify({ keys: [entry("k2"), "x"] }) },
      "an entry that is a list": { body: JSON.stringify({ keys: [entry("k2"), [entry("k3")]] }) },
      "an entry with a numeric n": { body: JSON.stringify({ keys: [entry("k2"), { ...entry("k3"), n: 12345 }] }) },
      "an entry with a numeric kid": { body: JSON.stringify({ keys: [entry("k2"), { ...entry("k3"), kid: 3 }] }) },
      "an entry with a use that is a list": { body: JSON.stringify({ keys: [{ ...entry("k3"), use: ["sig"] }, entry("k2")] }) },
      "an entry with an alg that is a number": { body: JSON.stringify({ keys: [entry("k2"), { ...entry("k3"), alg: 256 }] }) },
      "an entry with a kty that is true": { body: JSON.stringify({ keys: [entry("k2"), { ...entry("k3"), kty: true }] }) },
      "an entry with an e that is an object": { body: JSON.stringify({ keys: [entry("k2"), { ...entry("k3"), e: {} }] }) },
    };
    for (const [what, served_] of Object.entries(bad)) {
      answer = served_;
      const before = served;
      // Past the lifetime: an answer that counted as a key set would replace k1 with k2.
      clock.t += TTL + 1;
      assertUnavailable(await rejection(cache.key("k2", "RS256")), `${what}: its keys are not used`);
      assert.equal(served, before + 1, `${what}: it was fetched`);
      assert.ok(await cache.key("k1", "RS256"), `${what}: the old keys stay`);
    }

    // With no keys to keep, each of them is an outage.
    for (const [what, served_] of Object.entries(bad)) {
      answer = served_;
      assertUnavailable(await rejection(make().key("k1", "RS256")), what);
    }

    // A set of the right form is a set, whatever is usable in it: an entry that is null or
    // of another key type is passed over, and the set replaces the old one.
    answer = { body: JSON.stringify({ keys: [null, { kty: "EC", kid: "ec", crv: "P-256", x: 1 }, entry("k3")] }) };
    clock.t += TTL + 1;
    assert.ok(await cache.key("k3", "RS256"));
    assert.equal(await cache.key("k1", "RS256"), undefined);
    for (const body of ["{}", JSON.stringify({ keys: null }), JSON.stringify({ keys: [] })]) {
      answer = { body: JSON.stringify({ keys: [entry("k1")] }) };
      clock.t += TTL + 1;
      assert.ok(await cache.key("k1", "RS256"));
      answer = { body };
      clock.t += TTL + 1;
      assert.equal(await cache.key("k1", "RS256"), undefined, `${body} is an empty key set and replaces the keys`);
    }
    answer = { body: good };
    clock.t += TTL + 1;
    assert.ok(await cache.key("k1", "RS256"));

    // The same set without the padding is taken, so it was the size that refused it.
    answer = { body: JSON.stringify(other), chunked: true };
    clock.t += TTL + 1;
    assert.ok(await cache.key("k2", "RS256"));
    assert.equal(await cache.key("k1", "RS256"), undefined);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("a fetch that throws at once does not wedge the key cache", async () => {
  let broken = true;
  const flaky = (...args) => {
    if (broken) throw new Error("boom THROW-MARKER");
    return fetch(...args);
  };
  await withCache(
    async ({ chabi, cache }) => {
      const error = await rejection(cache.key("key-1", "RS256"));
      assertUnavailable(error);
      assert.ok(!inspect(error, { depth: Infinity }).includes("THROW-MARKER"));
      broken = false;
      assert.ok(await cache.key("key-1", "RS256"));
      assert.equal(chabi.jwks.fetches, 1);
    },
    { fetch: flaky },
  );
});

test("a clock set back does not stop key fetches", async () => {
  await withCache(async ({ chabi, cache, clock }) => {
    assert.ok(await cache.key("key-1", "RS256"));
    chabi.jwks.rotate();
    clock.t -= 3_600_000;
    assert.ok(await cache.key("key-2", "RS256"), "an hour back is not an hour without new keys");
    assert.equal(chabi.jwks.fetches, 2);
    assert.equal(await cache.key("key-3", "RS256"), undefined);
    assert.equal(chabi.jwks.fetches, 2, "the floor counts from the new time");
  });
});
