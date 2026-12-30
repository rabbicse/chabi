// The cases that the tests of the Go and the Python SDK read too, so that the three decide the same.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ChabiError } from "../dist/index.js";
import { createHttp } from "../dist/http.js";

const cases = JSON.parse(readFileSync(new URL("../../../testdata/cases.json", import.meta.url), "utf8"));
const HIDDEN = "status 400; the message repeats a secret of the request and is not shown";

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

const requestOf = ({ as, secret }) => {
  if (as === "bearer") return ["GET", "/x", { bearer: secret }];
  if (as === "basic") return ["GET", "/x", { authorization: `Basic ${secret}` }];
  if (as === "password") return ["POST", "/x", { body: { password: secret } }];
  return assert.fail(`a secret cannot be sent as ${as}`);
};

for (const base of ["https://id.example.com", "https://id.example.com/id"]) {
  test(`the shared paths, under ${base}`, async (t) => {
    const seen = [];
    const http = createHttp({
      baseUrl: base,
      fetch: async (url) => {
        seen.push(String(url));
        return new Response('{"data":{}}');
      },
    });
    assert.ok(cases.paths.refused.length > 0 && cases.paths.sent.length > 0);
    for (const path of cases.paths.refused) {
      await t.test(`refused: ${JSON.stringify(path)}`, async () => {
        const error = await rejection(http.call("GET", path));
        assert.ok(error instanceof TypeError && !(error instanceof ChabiError), String(error));
        assert.deepEqual(seen, [], "nothing was sent");
      });
      seen.length = 0;
    }
    for (const path of cases.paths.sent) {
      await t.test(`sent: ${JSON.stringify(path)}`, async () => {
        await http.call("GET", path);
        assert.deepEqual(seen, [base + path]);
      });
      seen.length = 0;
    }
  });
}

test("the shared texts that repeat a secret, and those that do not", async (t) => {
  assert.ok(cases.repeats.length > 0 && cases.no_repeats.length > 0);
  for (const one of [...cases.repeats.map((c) => ({ ...c, want: HIDDEN })), ...cases.no_repeats.map((c) => ({ ...c, want: c.text }))]) {
    await t.test(one.name, async () => {
      const text = JSON.stringify({ error: { code: "invalid_input", message: one.text } });
      const http = createHttp({ baseUrl: "https://id.example.com", fetch: async () => new Response(text, { status: 400 }) });
      const error = await rejection(http.call(...requestOf(one)));
      assert.deepEqual([error.code, error.message], ["invalid_input", one.want]);
    });
  }
});

test("the shared paths in an error", async (t) => {
  assert.ok(cases.error_paths.length > 0);
  for (const { name, bearer, path, shown } of cases.error_paths) {
    await t.test(name, async () => {
      const http = createHttp({ baseUrl: "https://id.example.com", fetch: async () => { throw new Error("no"); } });
      const error = await rejection(http.call("GET", path, { bearer }));
      assert.equal(error.code, "unavailable");
      assert.equal(error.message.includes(path.split("?")[0]), shown, error.message);
    });
  }
});

test("the shared requests: what an error shows of their answer", async (t) => {
  assert.ok(cases.requests.length > 0);
  for (const one of cases.requests) {
    await t.test(one.name, async () => {
      const text = JSON.stringify({ error: { code: "invalid_input", message: one.message }, meta: { request_id: one.request_id } });
      const http = createHttp({ baseUrl: "https://id.example.com", fetch: async () => new Response(text, { status: 400 }) });
      const error = await rejection(http.call(one.method, one.path, { body: one.body }));
      assert.deepEqual(
        [error.code, error.message, error.requestId],
        ["invalid_input", one.message_shown ? one.message : HIDDEN, one.request_id_shown ? one.request_id : undefined],
      );
    });
  }
});
