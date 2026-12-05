import { defineConfig, devices } from "@playwright/test";

const OPEN = "http://127.0.0.1:18090";
const LOCKED = "http://127.0.0.1:18091";

// End-to-end tests run against the real gateway and the real management API
// (see e2e/start-stack.sh). One worker: the tests share one stack and one feed.
export default defineConfig({
  testDir: "e2e",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  timeout: 45_000,
  expect: { timeout: 8_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: OPEN,
    trace: "retain-on-failure",
  },
  projects: [
    { name: "open", testIgnore: /locked\.spec\.ts/ },
    { name: "locked", testMatch: /locked\.spec\.ts/, use: { baseURL: LOCKED } },
  ],
  webServer: {
    command: "npm run build && bash e2e/start-stack.sh",
    url: `${OPEN}/healthz`,
    reuseExistingServer: !process.env.CI,
    timeout: 240_000,
    gracefulShutdown: { signal: "SIGTERM", timeout: 5_000 },
    stdout: "ignore",
    stderr: "pipe",
  },
});
