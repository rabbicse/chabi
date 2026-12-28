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

function assertUnavailable(error) {
  assert.ok(error instanceof KeysUnavailableError, `expected a KeysUnavailableError, got ${error?.name}`);
  assert.equal(error.status, 503);
  assert.equal(error.code, "identity_unavailable");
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

    /** A hundred key IDs nobody has, half of them at once. */
    const hammer = async (round) => {
      for (let i = 0; i < 50; i++) assert.equal(await cache.key(`made-up-${round}-${i}`, "RS256"), undefined);
      const together = await Promise.all(Array.from({ length: 50 }, (_, i) => cache.key(`made-up-${round}-b${i}`, "RS512")));
      assert.ok(together.every((key) => key === undefined));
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
    await hammer(4);
    assert.equal(chabi.jwks.fetches, 3);
    clock.t += MIN_REFETCH_MS - 1;
    await hammer(5);
    assert.equal(chabi.jwks.fetches, 3);
    clock.t += 1;
    await hammer(6);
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
      clock.t += MIN_REFETCH_MS;
    }
    await sleep(50); // let the last attempt end
    assert.ok(chabi.jwks.fetches >= 5, "the cache kept trying");
    // A key nobody has is still "not found", not an outage: there are keys.
    assert.equal(await cache.key("made-up", "RS256"), undefined);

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
  // A server that answers 307 to the fake's key set: followed, the keys would be taken from there.
  const chabi = await startFakeChabi();
  const target = createServer((req, res) => {
    res.writeHead(307, { Location: chabi.url + JWKS });
    res.end();
  });
  await new Promise((resolve) => target.listen(0, "127.0.0.1", resolve));
  try {
    const cache = new KeyCache({
      url: `http://127.0.0.1:${target.address().port}/jwks`,
      cacheTtlMs: TTL, timeoutMs: 2000, staleWaitMs: 20, allowInsecureHttp: false, now: Date.now,
    });
    assertUnavailable(await rejection(cache.key("key-1", "RS256")));
    assert.equal(chabi.jwks.fetches, 0);
  } finally {
    target.closeAllConnections();
    await new Promise((resolve) => target.close(resolve));
    await chabi.close();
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
    };
    for (const [what, served_] of Object.entries(bad)) {
      answer = served_;
      const before = served;
      // Past the lifetime: an answer that counted as a key set would replace k1 with k2.
      clock.t += TTL + 1;
      assert.equal(await cache.key("k2", "RS256"), undefined, `${what}: its keys are not used`);
      assert.equal(served, before + 1, `${what}: it was fetched`);
      assert.ok(await cache.key("k1", "RS256"), `${what}: the old keys stay`);
    }

    // With no keys to keep, each of them is an outage.
    for (const [what, served_] of Object.entries(bad)) {
      answer = served_;
      assertUnavailable(await rejection(make().key("k1", "RS256")), what);
    }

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
