import { defineConfig, devices } from "@playwright/test";

// The tests type passwords. PLAYWRIGHT_NO_COPY_PROMPT stops the snapshot of a
// page (form values included) that is still open when a test fails, and
// preserveOutput "never" removes each test's files when it ends. Workers load
// this file too, so they see the variable.
process.env.PLAYWRIGHT_NO_COPY_PROMPT = "1";

// The sign-in app (:4000), App A (:4001), App B (:4002) and Chabi are started
// by the caller (examples/sso/run.sh; see the README and CI), not here. Their
// certificate is self-signed, so HTTPS errors are ignored.
export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  preserveOutput: "never",
  forbidOnly: true,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  globalTimeout: 600_000,
  reporter: "line",
  use: {
    ignoreHTTPSErrors: true,
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    trace: "off",
    video: "off",
    screenshot: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], ignoreHTTPSErrors: true } }],
});
