#!/usr/bin/env node
// Provisions everything the Acme Tasks demos need in a running Og-Auth,
// through the Admin API, and writes the values to examples/.env.demo.
//
//   OGAUTH_ADMIN_KEY=<api key> node examples/setup.mjs
//   OGAUTH_ADMIN_KEY=<api key> node examples/setup.mjs grant you@example.com [tasks:admin|tasks:member]
//
// The admin key needs the scopes apps:write, roles:write, orgs:write,
// webhooks:write, api_keys:write and users:read, plus revocations:read and
// sessions:write: a key can only grant scopes it holds, and setup creates the
// demo APIs' key with those two. Create it in the dashboard under API keys. Running setup again reuses the app, roles, organization and
// machine app, and replaces the secrets it can't read back (the demo API key,
// the webhook and the machine app's secret).
//
// Options (setup only):
//   --issuer <url>       Og-Auth's URL (default $OGAUTH_ISSUER or http://localhost:8080)
//   --web <origin>       the React app's origin (default http://localhost:5173)
//   --webhook-url <url>  where Og-Auth delivers webhooks
//                        (default http://host.docker.internal:8091/webhooks/ogauth,
//                        the Node API as seen from the Docker Compose stack)
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const { values: opts, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    issuer: { type: "string", default: process.env.OGAUTH_ISSUER ?? "http://localhost:8080" },
    web: { type: "string", default: "http://localhost:5173" },
    "webhook-url": { type: "string", default: "http://host.docker.internal:8091/webhooks/ogauth" },
  },
});
const issuer = opts.issuer.replace(/\/$/, "");
const adminKey = process.env.OGAUTH_ADMIN_KEY;
if (!adminKey) fail("Set OGAUTH_ADMIN_KEY to an Admin API key (dashboard → API keys). See the comment at the top of this file for its scopes.");

const APP_NAME = "Acme Tasks";
const WORKER_NAME = "Acme Tasks report worker";
const M2M_AUDIENCE = "https://tasks-api.local";
const DEMO_KEY_NAME = "acme-tasks-demo";
const ORG_SLUG = "acme";
const ROLES = [
  { key: "tasks:admin", name: "Tasks admin", permissions: ["tasks:read", "tasks:write", "tasks:delete", "tasks:export"] },
  { key: "tasks:member", name: "Tasks member", permissions: ["tasks:read", "tasks:write"] },
];

function fail(message) {
  console.error(`setup: ${message}`);
  process.exit(1);
}

async function admin(method, path, body) {
  let res;
  try {
    res = await fetch(`${issuer}/v1/admin${path}`, {
      method,
      headers: { Authorization: `Bearer ${adminKey}`, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    fail(`cannot reach Og-Auth at ${issuer}. Is it running?`);
  }
  if (res.status === 204) return null;
  const text = await res.text();
  const json = text ? JSON.parse(text) : null;
  if (!res.ok) fail(`${method} ${path}: ${res.status} ${json?.code ?? ""} ${json?.detail ?? text}`);
  return json;
}
const list = async (path) => (await admin("GET", path)).data;

async function setup() {
  // The single-page app users sign in to.
  const apps = await list("/apps");
  let app = apps.find((a) => a.name === APP_NAME && a.type === "spa");
  if (!app) {
    app = await admin("POST", "/apps", { name: APP_NAME, type: "spa", allowed_origins: [opts.web], app_url: `${opts.web}/` });
    console.log(`Created the app "${APP_NAME}".`);
  }

  // Roles carry the permissions the APIs check.
  const roles = await list("/roles");
  for (const role of ROLES) {
    if (roles.some((r) => r.key === role.key)) continue;
    await admin("POST", "/roles", { ...role, description: "Created by examples/setup.mjs for the Acme Tasks demos." });
    console.log(`Created the role ${role.key}.`);
  }

  // The organization tasks belong to.
  const orgs = await list(`/orgs?q=${ORG_SLUG}`);
  if (!orgs.some((o) => o.slug === ORG_SLUG)) {
    await admin("POST", "/orgs", { name: "Acme", slug: ORG_SLUG });
    console.log('Created the organization "Acme".');
  }

  // The machine app the Go worker uses, and a fresh secret for it.
  let worker = apps.find((a) => a.name === WORKER_NAME && a.type === "m2m");
  if (!worker) {
    worker = await admin("POST", "/apps", { name: WORKER_NAME, type: "m2m", audience: M2M_AUDIENCE, allowed_scopes: ["tasks:report"] });
    console.log(`Created the machine app "${WORKER_NAME}".`);
  }
  const { client_secret: workerSecret } = await admin("POST", `/apps/${worker.id}/client-secret`);

  // An API key for the demo APIs: strict verification and revoking sessions.
  for (const k of await list("/api-keys")) {
    if (k.name === DEMO_KEY_NAME) await admin("DELETE", `/api-keys/${k.id}`);
  }
  const { key: apiKey } = await admin("POST", "/api-keys", { name: DEMO_KEY_NAME, scopes: ["revocations:read", "sessions:write"] });

  // A webhook endpoint for the activity feed.
  for (const w of await list("/webhooks")) {
    if (w.url === opts["webhook-url"]) await admin("DELETE", `/webhooks/${w.id}`);
  }
  const { secret: webhookSecret } = await admin("POST", "/webhooks", {
    url: opts["webhook-url"],
    description: "Acme Tasks demo activity feed",
    event_types: ["user.created", "session.created", "session.revoked", "org.member.added", "org.member.updated", "org.member.removed"],
  });

  const env = {
    OGAUTH_ISSUER: issuer,
    OGAUTH_APP_ID: app.id,
    OGAUTH_API_KEY: apiKey,
    OGAUTH_WEBHOOK_SECRET: webhookSecret,
    OGAUTH_M2M_AUDIENCE: M2M_AUDIENCE,
    OGAUTH_M2M_CLIENT_ID: worker.id,
    OGAUTH_M2M_CLIENT_SECRET: workerSecret,
    WEB_ORIGIN: opts.web,
    // The demo APIs listen on every interface so Og-Auth, inside Docker,
    // can deliver webhooks to them. Remove it to keep them on 127.0.0.1.
    HOST: "0.0.0.0",
    VITE_OGAUTH_ISSUER: issuer,
    VITE_OGAUTH_APP_ID: app.id,
  };
  const file = join(dirname(fileURLToPath(import.meta.url)), ".env.demo");
  writeFileSync(file, `# Written by examples/setup.mjs. Holds secrets: never commit it.\n${Object.entries(env).map(([k, v]) => `${k}=${v}`).join("\n")}\n`, { mode: 0o600 });
  console.log(`\nWrote ${file}.`);
  console.log(`Next: sign up in the React app, then make yourself an admin of Acme:\n  node examples/setup.mjs grant <your email>`);
}

async function grant(email, role = "tasks:admin") {
  if (!email) fail("usage: node examples/setup.mjs grant <email> [tasks:admin|tasks:member]");
  if (!ROLES.some((r) => r.key === role)) fail(`role must be one of ${ROLES.map((r) => r.key).join(", ")}`);
  const users = await list(`/users?q=${encodeURIComponent(email)}`);
  const user = users.find((u) => u.email?.toLowerCase() === email.toLowerCase());
  if (!user) fail(`no user with the email ${email}. Sign up in the React app first.`);
  const org = (await list(`/orgs?q=${ORG_SLUG}`)).find((o) => o.slug === ORG_SLUG);
  if (!org) fail("the Acme organization doesn't exist yet. Run setup first.");
  await admin("PUT", `/orgs/${org.id}/members/${user.id}`, { role });
  console.log(`${email} is now ${role} in Acme. Pick Acme in the app's organization switcher; the new role reaches the token at its next refresh.`);
}

if (positionals[0] === "grant") await grant(positionals[1], positionals[2]);
else if (positionals.length === 0) await setup();
else fail(`unknown command ${positionals[0]}`);
