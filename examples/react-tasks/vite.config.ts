import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

// examples/setup.mjs writes examples/.env.demo for every demo, with the
// server's names (OGAUTH_ISSUER, OGAUTH_APP_ID). Use them when the VITE_
// ones aren't set, so `pnpm dev` works straight after setup. Only these two
// public values are copied: the file also holds secrets the browser must
// never see.
const demo = loadEnv("demo", "..", ["OGAUTH_", "VITE_"]);
const fallbacks = {
  VITE_OGAUTH_ISSUER: demo["VITE_OGAUTH_ISSUER"] ?? demo["OGAUTH_ISSUER"],
  VITE_OGAUTH_APP_ID: demo["VITE_OGAUTH_APP_ID"] ?? demo["OGAUTH_APP_ID"],
  VITE_API_URL: demo["VITE_API_URL"],
};
for (const [name, value] of Object.entries(fallbacks)) {
  if (value && !process.env[name]) process.env[name] = value;
}

// Port 5173 is the origin the API allows by CORS (WEB_ORIGIN) and the one
// setup.mjs registers on the Og-Auth app, so Vite must not pick another.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
  preview: { port: 5173, strictPort: true },
});
