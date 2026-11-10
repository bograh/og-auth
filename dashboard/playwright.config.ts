import { defineConfig } from "@playwright/test";

// Browser tests of the dashboard as it really ships: embedded in the og-auth
// binary, talking to PostgreSQL and Redis. Run with `pnpm e2e` after
// `make build`. Needs Docker.
export default defineConfig({
  testDir: "./e2e",
  testMatch: "*.e2e.ts",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  reporter: [["list"]],
  use: { trace: "retain-on-failure" },
});
