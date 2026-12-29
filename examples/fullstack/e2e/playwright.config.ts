import { defineConfig, devices } from "@playwright/test";

// The tests type passwords, and Playwright can save a snapshot of a page,
// with the values of its form fields, in error-context.md next to a failed
// test. Two settings here limit that; fullstack.spec.ts adds a third.
//  - PLAYWRIGHT_NO_COPY_PROMPT stops the snapshot of a page that is still open
//    when a test fails or times out. It does not stop the snapshot that a
//    failed toHaveURL or toBeVisible attaches to its own error.
//  - preserveOutput "never" removes each test's files when the test ends. It
//    does not stop Playwright from writing them first.
// Workers load this file too, so they see the variable.
process.env.PLAYWRIGHT_NO_COPY_PROMPT = "1";

// The app under test is started by the caller (see the README and CI), not here.
// With no E2E_* variable set this runs fullstack.spec.ts against :3000, as the
// CI job does. The matrix runs contract.spec.ts against any stack:
//   E2E_SPEC=contract.spec.ts E2E_BASE_URL=http://localhost:3004 \
//   E2E_STACK=vite-go E2E_TRANSPORT=rest npx playwright test
export default defineConfig({
  testDir: ".",
  testMatch: process.env.E2E_SPEC || "fullstack.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  preserveOutput: "never",
  forbidOnly: true,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  globalTimeout: 300_000,
  reporter: "line",
  use: {
    baseURL: process.env.E2E_BASE_URL || "http://localhost:3000",
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    trace: "off",
    video: "off",
    screenshot: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
