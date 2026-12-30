import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { inspect } from "node:util";
import { ChabiApiError, ChabiError, ChabiUnavailableError, Codes } from "../dist/index.js";
import { ROUTES } from "../dist/api.js";
import { PublicClient } from "../dist/client.js";
import { ConfidentialClient } from "../dist/server.js";
import { ADMIN_TOKEN, GROUP, MEMBER, ROLE, startFakeChabi } from "./fake-chabi.mjs";

const SECRET = "SECRET-MARKER";
const GROUPS = "/api/v1/tenants/{}/groups";
/** The same in the tests of the Go and the Python SDK. */
const REFUSED = [
  "", ".", "..", "../x", "a/..", "a/../b", "a/./b", "..\\x", "a\\..", "a\\.\\b",
  "%2e%2e", "%2E%2E%2Fx", "a%2f..", "a%5c..", "%252e%252e", "%25252e%25252e", "a/..;x", "a/.. ", "a/ ..", "..?x", "..#x", "a/..%00",
  "a\nb", "a\x00", "\x7f", "\u0085", "\ud800",
];
const ONE = `${GROUPS}/{}`;

const camel = (raw) => ({ id: raw.id, tenantId: raw.tenant_id, name: raw.name, description: raw.description, createdAt: raw.created_at, updatedAt: raw.updated_at, raw });
const group = camel(GROUP);
const described = camel({ ...GROUP, description: "Answers mail" });
const role = { ...camel(ROLE), permissions: ["notes:write"] };
const member = { id: "user-1", email: "ada@example.com", name: "Ada", emailVerified: true, raw: MEMBER };

/** Every method: `path` has a place for each of `ids`, which come right after the bearer, and `args` come after them. */
const CALLS = [
  { name: "createGroup", method: "POST", path: GROUPS, ids: ["tenant-1"], args: [{ name: "support", description: "Answers mail" }], body: { name: "support", description: "Answers mail" }, want: described },
  { name: "listGroups", method: "GET", path: GROUPS, ids: ["tenant-1"], args: [{ limit: 50, offset: 100 }], query: "?limit=50&offset=100", want: [group] },
  { name: "getGroup", method: "GET", path: ONE, ids: ["tenant-1", "group-1"], want: group },
  { name: "updateGroup", method: "PATCH", path: ONE, ids: ["tenant-1", "group-1"], args: [{ description: "Answers mail" }], body: { description: "Answers mail" }, want: described },
  { name: "deleteGroup", method: "DELETE", path: ONE, ids: ["tenant-1", "group-1"] },
  { name: "listGroupRoles", method: "GET", path: `${ONE}/roles`, ids: ["tenant-1", "group-1"], want: [role] },
  { name: "assignGroupRole", method: "PUT", path: `${ONE}/roles/{}`, ids: ["tenant-1", "group-1", "role-1"] },
  { name: "unassignGroupRole", method: "DELETE", path: `${ONE}/roles/{}`, ids: ["tenant-1", "group-1", "role-1"] },
  { name: "listGroupMembers", method: "GET", path: `${ONE}/members`, ids: ["tenant-1", "group-1"], args: [{ limit: 100 }], query: "?limit=100", want: [member] },
  { name: "addGroupMember", method: "PUT", path: `${ONE}/members/{}`, ids: ["tenant-1", "group-1", "user-1"] },
  { name: "removeGroupMember", method: "DELETE", path: `${ONE}/members/{}`, ids: ["tenant-1", "group-1", "user-1"] },
  { name: "listUserGroups", method: "GET", path: "/api/v1/tenants/{}/users/{}/groups", ids: ["tenant-1", "user-1"], want: [group] },
];

const pathOf = (call, ids = call.ids) => ids.reduce((path, id) => path.replace("{}", () => id), call.path);
const use = (client, call, { bearer = ADMIN_TOKEN, ids = call.ids, more = [] } = {}) => client[call.name](bearer, ...ids, ...(call.args ?? []), ...more);

async function withClient(run) {
  const chabi = await startFakeChabi({ clientSecret: SECRET });
  try {
    return await run(chabi, new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: SECRET }));
  } finally {
    await chabi.close();
  }
}

/** A client that gets its answers from `fetch`. */
const over = (fetch) => new ConfidentialClient({ baseUrl: "https://id.example.com", clientId: "app_test", clientSecret: SECRET, fetch });
const answered = (status, text) => over(async () => new Response(text, { status }));

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

function assertClean(error, marker) {
  for (const form of [String(error), JSON.stringify(error), inspect(error, { depth: Infinity, showHidden: true }), String(error.stack)]) {
    assert.equal(form.includes(marker), false, `${marker} in ${form}`);
  }
}

test("the calls for groups are the administrator's", () =>
  withClient(async (chabi, client) => {
    const basic = Buffer.from(`${chabi.clientId}:${SECRET}`).toString("base64");
    for (const call of CALLS) {
      // `forwarded` is in the last argument, after the page or the input.
      const result = await use(client, call, { more: [{ forwarded: { ip: "203.0.113.9" } }] });
      assert.deepEqual(result, call.want, call.name);
      const request = chabi.requests.at(-1);
      assert.equal(`${request.method} ${request.url}`, `${call.method} ${pathOf(call)}${call.query ?? ""}`);
      assert.deepEqual(request.body, call.body ?? {}, call.name);
      assert.equal(request.headers.authorization, `Bearer ${ADMIN_TOKEN}`, call.name);
      assert.equal(request.headers["x-forwarded-for"], "203.0.113.9", call.name);
      for (const own of [SECRET, basic, chabi.clientId]) {
        assert.equal(JSON.stringify([request.url, request.headers, request.body]).includes(own), false, `${call.name} sends ${own}`);
      }
    }
    assert.equal(chabi.requests.length, 12);
    const routes = ROUTES.filter(([, path]) => path.includes("/tenants/")).map(([method, path]) => `${method} ${path.replace(/\{\w+\}/g, "{}")}`);
    assert.deepEqual(CALLS.map((call) => `${call.method} ${call.path}`), routes);
    for (const { name } of CALLS) assert.equal(name in PublicClient.prototype, false, `the public client has ${name}`);
  }));

test("an ID is one segment of the path", () =>
  withClient(async (chabi, client) => {
    for (const call of CALLS) {
      for (let i = 0; i < call.ids.length; i++) {
        for (const [id, escaped] of [["a/b", "a%2Fb"], ["a?b", "a%3Fb"], ["a#b", "a%23b"], ["a%2Fb", "a%252Fb"], ["a\\b", "a%5Cb"], ["a{id}", "a%7Bid%7D"], ["$&", "%24%26"], ["a b", "a%20b"], ["a..b", "a..b"], ["...", "..."], ["a/.b", "a%2F.b"], ["100%", "100%25"], ["x".repeat(4000), "x".repeat(4000)], ["\u00e9", "%C3%A9"]]) {
          await use(client, call, { ids: call.ids.with(i, id) });
          assert.equal(chabi.requests.at(-1).url, pathOf(call, call.ids.with(i, escaped)) + (call.query ?? ""), `${call.name}, ID ${i}`);
        }
        const before = chabi.requests.length;
        for (const id of [...REFUSED, undefined, null, 7]) {
          const error = await rejection(use(client, call, { ids: call.ids.with(i, id) }));
          assert.ok(error instanceof TypeError && !(error instanceof ChabiError), `${call.name} with ${String(id)}: ${error}`);
          assert.match(error.message, /^(tenant|group|role|user)Id /);
        }
        assert.equal(chabi.requests.length, before);
      }
    }
  }));

test("a group is sent with what is given, and nothing else", () =>
  withClient(async (chabi, client) => {
    const ids = [ADMIN_TOKEN, "tenant-1"];
    for (const [given, body] of [
      [{ name: "help" }, { name: "help" }],
      [{ description: "" }, { description: "" }],
      [{ name: undefined, description: "x", color: "red" }, { description: "x" }],
      [{}, {}],
    ]) {
      await client.updateGroup(...ids, "group-1", given);
      assert.deepEqual(chabi.requests.at(-1).body, body);
    }
    await client.createGroup(...ids, { name: "help" });
    assert.deepEqual(chabi.requests.at(-1).body, { name: "help" });

    const before = chabi.requests.length;
    for (const given of [undefined, null, {}, { name: "" }, { name: 7 }, { name: "help", description: null }]) {
      assert.ok((await rejection(client.createGroup(...ids, given))) instanceof TypeError);
    }
    for (const given of [undefined, null, { name: null }, { name: "" }, { name: "", description: "x" }, { description: 7 }]) {
      assert.ok((await rejection(client.updateGroup(...ids, "group-1", given))) instanceof TypeError);
    }
    assert.equal(chabi.requests.length, before);
  }));

test("a list takes a limit and an offset", () =>
  withClient(async (chabi, client) => {
    for (const [list, path] of [
      [(page) => client.listGroups(ADMIN_TOKEN, "tenant-1", page), "/api/v1/tenants/tenant-1/groups"],
      [(page) => client.listGroupMembers(ADMIN_TOKEN, "tenant-1", "group-1", page), "/api/v1/tenants/tenant-1/groups/group-1/members"],
    ]) {
      for (const [page, query] of [[undefined, ""], [{}, ""], [{ limit: 7 }, "?limit=7"], [{ offset: 40 }, "?offset=40"], [{ limit: 1, offset: 0 }, "?limit=1&offset=0"]]) {
        await list(page);
        assert.equal(chabi.requests.at(-1).url, path + query);
      }
      const before = chabi.requests.length;
      for (const page of [null, 7, { limit: "1&cursor=x" }, { limit: 1.5 }, { offset: Number.NaN }, { offset: null }]) {
        assert.ok((await rejection(list(page))) instanceof TypeError);
      }
      assert.equal(chabi.requests.length, before);
    }
  }));

test("the codes of groups arrive as they are", () =>
  withClient(async (chabi, client) => {
    assert.deepEqual(
      [Codes.nameTaken, Codes.groupLimitReached, Codes.groupRoleLimitReached, Codes.userGroupLimitReached],
      ["name_taken", "group_limit_reached", "group_role_limit_reached", "user_group_limit_reached"],
    );
    for (const [name, code] of [["createGroup", "name_taken"], ["createGroup", "group_limit_reached"], ["assignGroupRole", "group_role_limit_reached"], ["addGroupMember", "user_group_limit_reached"]]) {
      const call = CALLS.find((one) => one.name === name);
      chabi.failNext(pathOf(call), 409, { code });
      const error = await rejection(use(client, call));
      assert.ok(error instanceof ChabiApiError);
      assert.deepEqual([error.code, error.status], [code, 409]);
    }
  }));

test("the administrator's token is in no error", () =>
  withClient(async (chabi, client) => {
    const quoting = over(async (_url, init) => {
      throw new TypeError(`cannot send ${init.headers.Authorization}`);
    });
    for (const call of CALLS) {
      const broken = [quoting, answered(200, `"${ADMIN_TOKEN}"`), answered(403, '{"error":{"code":"forbidden","message":"no"}}')];
      if (call.want !== undefined) broken.push(answered(200, `{"data":"${ADMIN_TOKEN}"}`));
      for (const one of broken) {
        const error = await rejection(use(one, call));
        assert.ok(error instanceof ChabiError, call.name);
        assertClean(error, ADMIN_TOKEN);
      }
      // Without a token nothing is sent: least of all the application's own secret.
      for (const bearer of ["", null, `${ADMIN_TOKEN}\n`]) {
        const error = await rejection(use(client, call, { bearer }));
        assert.ok(error instanceof TypeError, call.name);
        assertClean(error, ADMIN_TOKEN);
      }
      const error = await rejection(client[call.name](undefined, ...call.ids, ...(call.args ?? [])));
      assert.match(error.message, /^bearer must be/, call.name);
    }
    assert.equal(chabi.requests.length, 0);
  }));

/** What each kind of server makes of the Authorization header it got. */
const REPEATS = {
  text: (said) => said,
  message: (said) => JSON.stringify({ error: { code: "forbidden", message: `not with ${said}` } }),
  code: (said) => JSON.stringify({ error: { code: said.split(" ").at(-1), message: "m" } }),
  "whole-code": (said) => JSON.stringify({ error: { code: said, message: "m" } }),
  "no-message": (said) => JSON.stringify({ error: { code: said.split(" ").at(-1) } }),
  "request-id": (said) => JSON.stringify({ error: { code: "forbidden", message: "m" }, meta: { request_id: said } }),
  header: () => '{"error":{"code":"forbidden","message":"m"}}',
  oauth: (said) => JSON.stringify({ error: "invalid_client", error_description: said }),
};

test("a server that repeats the Authorization header puts it into no error", async () => {
  // It does so in the way that the path names.
  const server = createServer((request, response) => {
    const said = request.headers.authorization;
    const way = request.url.split("?")[0].split("/").find((part) => part in REPEATS);
    request.resume();
    response.writeHead(403, { "X-Request-ID": said });
    response.end(REPEATS[way](said));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const client = new ConfidentialClient({ baseUrl: `http://127.0.0.1:${server.address().port}`, clientId: "app_test", clientSecret: SECRET });
    const basic = Buffer.from(`app_test:${SECRET}`).toString("base64");
    for (const way of Object.keys(REPEATS)) {
      for (const call of CALLS) {
        const error = await rejection(use(client, call, { ids: call.ids.with(0, way) }));
        assert.ok(error instanceof ChabiError, `${call.name}, ${way}: ${error}`);
        assertClean(error, ADMIN_TOKEN);
      }
      assertClean(await rejection(client.request("GET", `/${way}`, { bearer: ADMIN_TOKEN })), ADMIN_TOKEN);
      const own = await rejection(client.request("POST", `/${way}`));
      assertClean(own, SECRET);
      assertClean(own, basic);
    }
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("an ID that is the token by mistake is in no error", async () => {
  const broken = [
    over(async () => {
      throw new TypeError("no");
    }),
    answered(500, ""),
    answered(500, "{}"),
    answered(502, "<html>"),
    over(async () => new Response(null, { status: 302 })),
  ];
  for (const call of CALLS) {
    for (let i = 0; i < call.ids.length; i++) {
      for (const one of broken) assertClean(await rejection(use(one, call, { ids: call.ids.with(i, ADMIN_TOKEN) })), ADMIN_TOKEN);
    }
  }
});

test("an answer about groups has to be one", async () => {
  const good = { id: "i", tenant_id: "t", name: "n", description: "", created_at: "c", updated_at: "u" };
  for (const call of CALLS.filter((one) => one.want !== undefined)) {
    const answers = [null, "MARKER", 7, { id: "MARKER" }, [{ id: "MARKER" }], [null]];
    if (Array.isArray(call.want)) {
      answers.push({}, good);
      assert.deepEqual(await use(answered(200, '{"data":[]}'), call), []);
    } else {
      answers.push([], [good], { ...good, description: 7 });
      for (const name of ["id", "tenant_id", "name", "created_at", "updated_at"]) answers.push({ ...good, [name]: undefined }, { ...good, [name]: 7 });
    }
    for (const data of answers) {
      const error = await rejection(use(answered(200, JSON.stringify({ data })), call));
      assert.ok(error instanceof ChabiUnavailableError, `${call.name}: ${JSON.stringify(data)}`);
      assert.equal(error.code, "invalid_response");
      assertClean(error, "MARKER");
    }
  }
});
