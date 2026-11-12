/// <reference types="vitest/config" />
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the dashboard talks to a local Og-Auth server through this
// proxy, so the browser sees a single origin (no CORS needed).
const apiTarget = process.env.OGAUTH_API_URL ?? "http://localhost:8080";

export default defineConfig({
  // The Go server serves the built dashboard under /dashboard/.
  base: "/dashboard/",
  plugins: [react(), tailwindcss()],
  // Never inline fonts as data: URIs; the Content-Security-Policy only allows
  // fonts from the server itself.
  build: {
    assetsInlineLimit: (file) => (/\.(woff2?|ttf|otf)$/.test(file) ? false : undefined),
  },
  server: {
    proxy: {
      "/v1": apiTarget,
      "/healthz": apiTarget,
      "/readyz": apiTarget,
      "/.well-known": apiTarget,
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
