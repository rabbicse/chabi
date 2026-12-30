// Where the live tests find Chabi and its applications: examples/.env, as examples/setup.sh
// writes it, and the CHABI_* variables of the process, which win (as in examples/verify.py).
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const REQUIRED = [
  "CHABI_URL",
  "CHABI_CLIENT_ID",
  "CHABI_CLIENT_SECRET",
  "CHABI_OTHER_CLIENT_ID",
  "CHABI_OTHER_CLIENT_SECRET",
  "CHABI_PKCE_CLIENT_ID",
  "CHABI_PKCE_REDIRECT_URI",
  "CHABI_VERIFY_REDIRECT_URI",
  "CHABI_ADMIN_KEY",
];

/**
 * `values` are the settings, and `missing` the names of those that are absent or empty.
 * `file` is the settings file, which need not exist: `CHABI_ENV_FILE`, or examples/.env.
 */
export function readEnv() {
  const file = process.env.CHABI_ENV_FILE || fileURLToPath(new URL("../../../../../examples/.env", import.meta.url));
  const values = {};
  for (const line of existsSync(file) ? readFileSync(file, "utf8").split("\n") : []) {
    const text = line.trim();
    const at = text.indexOf("=");
    if (at > 0 && !text.startsWith("#")) values[text.slice(0, at)] = text.slice(at + 1);
  }
  for (const [name, value] of Object.entries(process.env)) {
    if (name.startsWith("CHABI_")) values[name] = value;
  }
  values.CHABI_ISSUER ||= values.CHABI_URL;
  return { file, values, missing: REQUIRED.filter((name) => !values[name]) };
}
