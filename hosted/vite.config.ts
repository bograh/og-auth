/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const apiTarget = process.env.OGAUTH_API_URL ?? "http://localhost:8080";

export default defineConfig({
  // The Go server serves the built pages under /hosted/.
  base: "/hosted/",
  plugins: [react()],
  server: { proxy: { "/v1": apiTarget } },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
