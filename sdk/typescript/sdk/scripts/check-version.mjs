// Usage: node scripts/check-version.mjs <tag>
// Exits 0 when the version in package.json and the one in src/version.ts are the tag
// without its leading "v", and otherwise prints them and exits 1. Needs nothing installed.
import { readFileSync } from "node:fs";

const read = (name) => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");

const tag = process.argv[2] ?? "";
const wanted = tag.replace(/^v/, "");
const manifest = JSON.parse(read("package.json")).version;
const source = /^export const VERSION = "([^"]*)";$/m.exec(read("src/version.ts"))?.[1];

if (wanted === "" || manifest !== wanted || source !== wanted) {
  process.stderr.write(`tag "${tag}": package.json has version ${manifest}, src/version.ts has ${source}\n`);
  process.exit(1);
}
