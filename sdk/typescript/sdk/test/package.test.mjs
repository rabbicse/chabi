import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { VERSION } from "../dist/index.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (name) => readFileSync(join(root, name), "utf8");

/** Every module an import or export statement of `code` names. Such a statement starts its line, so comments do not count. */
function specifiers(code) {
  const statement = /^[ \t]*(?:import|export)\b\s*(?:[\w$]+\s*,?\s*)?(?:\{[^}]*\}|\*(?:\s+as\s+[\w$]+)?)?\s*(?:from\s*)?["']([^"']+)["']/gm;
  return [...code.matchAll(statement)].map((match) => match[1]);
}

/** The files of dist that `entry` reaches through static imports, and the bare names they import. */
function graph(entry) {
  const files = new Set();
  const bare = new Set();
  const queue = [join(root, "dist", entry)];
  while (queue.length > 0) {
    const file = queue.pop();
    const name = relative(join(root, "dist"), file);
    if (files.has(name)) continue;
    files.add(name);
    const code = readFileSync(file, "utf8");
    // A dynamic import would not be followed, so there must be none.
    assert.doesNotMatch(code, /\bimport\s*\(|\brequire\s*\(/, `${name} imports at run time`);
    for (const specifier of specifiers(code)) {
      if (specifier.startsWith(".")) queue.push(fileURLToPath(new URL(specifier, `file://${file}`)));
      else bare.add(specifier);
    }
  }
  return { files, bare: [...bare] };
}

test("the client entry has no dependencies", () => {
  const client = graph("client.js");
  assert.ok(client.files.has("api.js") && client.files.has("http.js"), "the walk follows the imports");
  assert.deepEqual(client.bare, [], "dist/client.js reaches a package");
  for (const file of ["verify.js", "jwks.js", "server.js", "server.browser.js", "refresh-gate.js"]) {
    assert.equal(client.files.has(file), false, `dist/client.js reaches ${file}`);
  }
  assert.deepEqual(graph("index.js").bare, []);
  assert.deepEqual(graph("verify.js").bare, ["jose"]);
});

test("the source has no storage API", () => {
  const files = readdirSync(join(root, "src"), { recursive: true }).filter((name) => name.endsWith(".ts"));
  assert.ok(files.includes("session.ts"));
  for (const file of files) {
    const code = read(join("src", file));
    for (const word of ["localStorage", "sessionStorage", "indexedDB", "document.cookie", "node:fs", "console."]) {
      assert.equal(code.includes(word), false, `src/${file} holds ${word}`);
    }
  }
});

test("the package cannot be published by accident", async (t) => {
  const manifest = JSON.parse(read("package.json"));
  assert.equal(manifest.private, true);
  assert.equal(Object.hasOwn(manifest, "publishConfig"), false);
  assert.deepEqual(Object.keys(manifest.dependencies), ["jose"]);
  assert.deepEqual(Object.keys(manifest.devDependencies), ["typescript"]);
  for (const other of ["peerDependencies", "optionalDependencies", "bundleDependencies", "bundledDependencies"]) {
    assert.equal(Object.hasOwn(manifest, other), false, other);
  }
  // Until the README is written. Task 15 writes it and takes the mark off.
  await t.test("the README says what the package is not", { todo: true }, () => {
    const head = read("README.md").split("\n").slice(0, 10).join("\n");
    assert.match(head, /not published/);
    assert.match(head, /not independently reviewed/);
  });
});

test("check-version accepts the package's own version and refuses another", (t) => {
  const check = (dir, ...args) => spawnSync(process.execPath, [join(dir, "scripts/check-version.mjs"), ...args], { encoding: "utf8" });
  assert.equal(JSON.parse(read("package.json")).version, VERSION);
  assert.equal(check(root, `v${VERSION}`).status, 0);
  const refused = check(root, "v9.9.9");
  assert.equal(refused.status, 1);
  assert.ok(refused.stderr.includes("9.9.9") && refused.stderr.includes(VERSION), refused.stderr);
  assert.equal(check(root).status, 1);

  // Each of the two files is checked by itself. The first pair is the control: the copy itself is fine, so what is refused is the version.
  const copy = mkdtempSync(join(tmpdir(), "chabi-version-"));
  t.after(() => rmSync(copy, { recursive: true, force: true }));
  mkdirSync(join(copy, "src"));
  cpSync(join(root, "scripts"), join(copy, "scripts"), { recursive: true });
  for (const [inPackage, inSource, status] of [["9.9.9", "9.9.9", 0], ["9.9.9", VERSION, 1], [VERSION, "9.9.9", 1]]) {
    writeFileSync(join(copy, "package.json"), JSON.stringify({ version: inPackage }));
    writeFileSync(join(copy, "src/version.ts"), `export const VERSION = "${inSource}";\n`);
    assert.equal(check(copy, "v9.9.9").status, status, `package.json ${inPackage}, src/version.ts ${inSource}`);
  }
});
