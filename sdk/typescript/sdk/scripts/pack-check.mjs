// Usage: node scripts/pack-check.mjs
// Builds into an empty dist, packs the package as npm would, installs the tarball in an
// empty project, imports every entry from there (once as Node.js does and once with the
// "browser" condition) and checks what the tarball holds.
// Needs `npm ci` here first, and the registry for the package's one dependency.
// Nothing is published.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const run = (command, args, cwd) => execFileSync(command, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });

/** What the tarball has to hold, no more and no less: what the sources build to. A declaration file in src builds nothing. */
function expected() {
  const sources = readdirSync(join(root, "src")).filter((name) => name.endsWith(".ts") && !name.endsWith(".d.ts"));
  const built = sources.flatMap((name) => [`dist/${name.slice(0, -3)}.js`, `dist/${name.slice(0, -3)}.d.ts`]);
  return ["package.json", ...(existsSync(join(root, "README.md")) ? ["README.md"] : []), ...built].sort();
}

/** Throws when an entry has no types or names a file that is not in `held`. */
function checkExports(manifest, held) {
  const packed = (target) => typeof target === "string" && target.startsWith("./") && held.includes(target.slice(2));
  for (const [entry, targets] of Object.entries(manifest.exports)) {
    if (typeof targets.types !== "string") throw new Error(`the export "${entry}" has no types`);
    for (const [condition, target] of Object.entries(targets)) {
      if (!packed(target)) throw new Error(`the export "${entry}" has ${condition}: ${target}, which is not in the tarball`);
    }
  }
}

const IMPORTS = `
const wanted = [
  ["@chabi/sdk", "VERSION", "string"],
  ["@chabi/sdk/client", "PublicClient", "function"],
  ["@chabi/sdk/server", "ConfidentialClient", "function"],
  ["@chabi/sdk/verify", "createVerifier", "function"],
];
for (const [entry, name, type] of wanted) {
  const module = await import(entry);
  if (typeof module[name] !== type) throw new Error(entry + " has no " + name);
}
// The entry for browsers refuses before it looks at anything; the other one says what is missing.
const { ConfidentialClient } = await import("@chabi/sdk/server");
let message = "";
try {
  new ConfidentialClient({});
} catch (error) {
  message = error.message;
}
const refused = message.includes("must not run in a browser");
if (refused !== (process.argv[2] === "browser")) throw new Error("@chabi/sdk/server is the wrong file: " + message);
`;

const project = mkdtempSync(join(tmpdir(), "chabi-pack-"));
try {
  // A file left over from an earlier build would be packed with the rest.
  rmSync(join(root, "dist"), { recursive: true, force: true });
  run("npm", ["run", "build"], root);
  const [packed] = JSON.parse(run("npm", ["pack", "--json", "--pack-destination", project], root));

  const held = packed.files.map((file) => file.path).sort();
  const wanted = expected();
  const extra = held.filter((path) => !wanted.includes(path));
  const missing = wanted.filter((path) => !held.includes(path));
  if (extra.length > 0 || missing.length > 0) {
    throw new Error(`the tarball differs: unexpected [${extra.join(", ")}], missing [${missing.join(", ")}]`);
  }

  writeFileSync(join(project, "package.json"), JSON.stringify({ name: "pack-check", private: true, type: "module" }));
  run("npm", ["install", "--no-audit", "--no-fund", join(project, packed.filename)], project);
  writeFileSync(join(project, "check.mjs"), IMPORTS);
  checkExports(JSON.parse(readFileSync(join(project, "node_modules/@chabi/sdk/package.json"), "utf8")), held);
  run(process.execPath, ["check.mjs"], project);
  run(process.execPath, ["--conditions=browser", "check.mjs", "browser"], project);
  process.stdout.write(`pack-check: ${held.length} files, all four entries import, also with the browser condition\n`);
} finally {
  rmSync(project, { recursive: true, force: true });
}
