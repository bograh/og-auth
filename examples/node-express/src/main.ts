// Reads the environment (examples/tasks-api.md, "Configuration"), creates
// the verifiers and starts the API on $HOST (default 127.0.0.1).
import { AdminClient, createVerifier } from "@og-auth/node";

import { createApp } from "./server.ts";

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    console.error(`${name} is not set. Run examples/setup.mjs, then: node --env-file=../.env.demo …`);
    process.exit(1);
  }
  return value;
}

const issuer = required("OGAUTH_ISSUER");
const appId = required("OGAUTH_APP_ID");
const apiKey = process.env["OGAUTH_API_KEY"] || undefined;
const webhookSecret = process.env["OGAUTH_WEBHOOK_SECRET"] || undefined;
const m2mAudience = process.env["OGAUTH_M2M_AUDIENCE"] || "https://tasks-api.local";
const port = Number(process.env["PORT"] || 8091);
const webOrigin = process.env["WEB_ORIGIN"] || "http://localhost:5173";
const onWarning = (message: string) => console.warn(message);

// createVerifier fetches the signing keys before the API takes traffic.
// With an API key the user verifier is strict: it follows the revocation
// stream, so a signed-out session is refused within seconds rather than
// when its token expires. Machine tokens have no session to revoke.
let verifiers;
try {
  verifiers = await Promise.all([
    createVerifier({ issuer, audience: appId, ...(apiKey ? { strict: true, apiKey } : {}), onWarning }),
    createVerifier({ issuer, audience: m2mAudience, acceptMachineTokens: true, onWarning }),
  ]);
} catch (err) {
  console.error(`Can't start: loading keys from ${issuer} failed (${(err as Error).message}). Is Og-Auth running?`);
  process.exit(1);
}
const [users, machines] = verifiers;

const app = createApp({
  users,
  machines,
  admin: apiKey ? new AdminClient({ issuer, apiKey }) : undefined,
  webhookSecret,
  webOrigin,
});

const host = process.env.HOST || "127.0.0.1";
const server = app.listen(port, host, () => {
  console.log(`Acme Tasks API (Node) on http://${host}:${port}`);
  console.log(`  strict revocation: ${apiKey ? "on" : "off (set OGAUTH_API_KEY)"}`);
  console.log(`  webhooks:          ${webhookSecret ? "on" : "off (set OGAUTH_WEBHOOK_SECRET)"}`);
  console.log(`  machine audience:  ${m2mAudience}`);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    users.close();
    machines.close();
    server.close(() => process.exit(0));
  });
}
