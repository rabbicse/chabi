// Runs live.test.mjs against a real Chabi and says whether it proved anything: exit 0 only
// when every test in REQUIRED passed, nothing failed, and nothing was skipped or marked
// todo. A run that cannot start is a failure too, never a skip, and so is one that does not
// end: it is stopped after LIMIT_MS.
//
//   ./examples/setup.sh          (a Chabi is running; see the comment in live.test.mjs)
//   CHABI_SDK_LIVE=1 npm run test:live
import { run } from "node:test";
import { fileURLToPath } from "node:url";
import { readEnv } from "./env.mjs";

/** The whole run takes seconds. A connection or a timer left open would otherwise keep it for ever. */
const LIMIT_MS = 3 * 60_000;
/** How long the stopped test process has to go before this one leaves without it. */
const GRACE_MS = 5_000;

const REQUIRED = [
  "live: register and sign in",
  "live: a real access token verifies and carries the claims",
  "live: a token of another application is refused",
  "live: a real ID token is refused",
  "live: tampered and garbage tokens are refused",
  "live: refresh rotates and reuse ends the session",
  "live: introspection sees a sign-out that offline verification cannot",
  "live: client credentials",
  "live: the contract application refuses a token of another application",
  "live: the contract application accepts the configured algorithm only",
  "live: PKCE sign-in as a public application",
  "live: twenty concurrent callers cause one refresh and the session survives",
  "live: the MFA step with a recovery code",
  "live: the set-up of MFA that a tenant requires",
  "live: user fields",
  "live: an invitation while sign-up is closed",
];

function stop(...lines) {
  for (const line of lines) console.error(line);
  process.exit(1);
}

if (process.env.CHABI_SDK_LIVE !== "1") {
  stop("The live tests need a running Chabi. Start one, run examples/setup.sh, and set CHABI_SDK_LIVE=1.");
}
const { file, missing } = readEnv();
if (missing.length > 0) stop(`Not set, neither in ${file} nor in the environment: ${missing.join(", ")}`);

const passed = new Set();
const problems = [];

const limit = new AbortController();
let timer = setTimeout(() => {
  const line = `stopped: the run did not end within ${LIMIT_MS / 1000} seconds`;
  problems.push(line);
  limit.abort();
  timer = setTimeout(stop, GRACE_MS, line);
}, LIMIT_MS);

const stream = run({ files: [fileURLToPath(new URL("live.test.mjs", import.meta.url))], concurrency: false, signal: limit.signal });
stream.on("test:pass", ({ name, nesting, skip, todo }) => {
  if (skip !== undefined && skip !== false) problems.push(`skipped: ${name}`);
  else if (todo !== undefined && todo !== false) problems.push(`marked todo: ${name}`);
  else if (nesting === 0) passed.add(name);
  console.log(`  ok    ${name}`);
});
stream.on("test:fail", ({ name, details }) => {
  problems.push(`failed: ${name}`);
  const cause = details.error?.cause;
  console.log(`  FAIL  ${name}\n${cause?.stack ?? cause ?? details.error?.message}`);
});
// What a test file prints when it cannot even be loaded, for example before `npm run build`.
stream.on("test:stderr", ({ message }) => process.stderr.write(message));
stream.on("end", () => {
  clearTimeout(timer);
  for (const title of REQUIRED) if (!passed.has(title)) problems.push(`did not pass: ${title}`);
  for (const problem of problems) console.error(problem);
  console.log(`${passed.size} passed, ${problems.length} problems`);
  process.exitCode = problems.length === 0 ? 0 : 1;
});
// Until the end was reached the run has proved nothing.
process.exitCode = 1;
stream.resume();
