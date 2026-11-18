// Exercises the API with real signed tokens: a fake Og-Auth serves a JWKS
// (and the one Admin API call the app makes), and the tests sign tokens
// with its private key, as sdks/node/src/node.test.ts does.
import { createHmac, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { AdminClient, createVerifier, type Verifier } from "@og-auth/node";
import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { createApp } from "./server.ts";

const APP_ID = "0192f0c4-0000-7000-8000-00000000a001";
const M2M_AUDIENCE = "https://tasks-api.local";
const API_KEY = "ogk_0123456789ab_secret";
const WEBHOOK_SECRET = "whsec_test";
const WEB_ORIGIN = "http://localhost:5173";
const ADMIN_PERMS = ["tasks:read", "tasks:write", "tasks:delete", "tasks:export"];
const MEMBER_PERMS = ["tasks:read", "tasks:write"];

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
const listen = async (s: Server) => {
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
};

/** Just enough of Og-Auth: the JWKS, and DELETE /v1/admin/users/{id}/sessions. */
class FakeOgAuth {
  url = "";
  revokedUsers: string[] = [];
  private readonly key: KeyObject;
  private readonly server: Server;

  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    this.key = privateKey;
    this.server = createServer((req, res) => {
      if (req.url === "/.well-known/jwks.json") {
        res.setHeader("Content-Type", "application/json");
        return res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "EdDSA", use: "sig" }] }));
      }
      const m = /^\/v1\/admin\/users\/([^/]+)\/sessions$/.exec(req.url ?? "");
      if (m?.[1] && req.method === "DELETE" && req.headers.authorization === `Bearer ${API_KEY}`) {
        this.revokedUsers.push(decodeURIComponent(m[1]));
        res.statusCode = 204;
        return res.end();
      }
      res.statusCode = 404;
      res.end();
    });
  }

  async start() {
    this.url = await listen(this.server);
  }

  stop() {
    return new Promise((r) => this.server.close(r));
  }

  /** Signs an access token; claims in `over` replace the defaults (undefined removes one). */
  token(over: Record<string, unknown> = {}): string {
    const now = Math.floor(Date.now() / 1000);
    const h = b64u(JSON.stringify({ alg: "EdDSA", kid: "k1", typ: "at+jwt" }));
    const p = b64u(JSON.stringify({ iss: this.url, sub: "user-1", aud: [APP_ID], sid: "sess-1", iat: now, exp: now + 600, auth_time: now, amr: ["pwd"], ...over }));
    return `${h}.${p}.${b64u(sign(null, Buffer.from(`${h}.${p}`), this.key))}`;
  }

  /** A user acting for an organization with the given permissions. */
  member(orgId: string, perms: string[], over: Record<string, unknown> = {}) {
    return this.token({ org_id: orgId, roles: [perms.includes("tasks:delete") ? "tasks:admin" : "tasks:member"], perms, ...over });
  }

  /** A client credentials token, as the Go worker gets. */
  machine(over: Record<string, unknown> = {}) {
    return this.token({ sub: "worker-1", client_id: "worker-1", aud: [M2M_AUDIENCE], sid: undefined, amr: undefined, auth_time: undefined, scope: "tasks:report", ...over });
  }
}

const og = new FakeOgAuth();
let users: Verifier;
let machines: Verifier;
const servers: Server[] = [];

/** Starts an instance of the API and returns a fetch bound to it. */
async function startApi(opts: { admin?: boolean; webhooks?: boolean } = {}) {
  const app = createApp({
    users,
    machines,
    admin: opts.admin ? new AdminClient({ issuer: og.url, apiKey: API_KEY, retries: 0 }) : undefined,
    webhookSecret: opts.webhooks ? WEBHOOK_SECRET : undefined,
    webOrigin: WEB_ORIGIN,
  });
  const server = createServer(app);
  servers.push(server);
  const base = await listen(server);
  return async (path: string, init: { method?: string; token?: string; body?: unknown; raw?: string; headers?: Record<string, string> } = {}) => {
    const headers: Record<string, string> = { ...init.headers };
    if (init.token) headers["Authorization"] = `Bearer ${init.token}`;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    const res = await fetch(base + path, { method: init.method ?? "GET", headers, ...(init.raw !== undefined ? { body: init.raw } : init.body !== undefined ? { body: JSON.stringify(init.body) } : {}) });
    const text = await res.text();
    return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : undefined };
  };
}

beforeAll(async () => {
  await og.start();
  users = await createVerifier({ issuer: og.url, audience: APP_ID });
  machines = await createVerifier({ issuer: og.url, audience: M2M_AUDIENCE, acceptMachineTokens: true });
});
afterAll(async () => {
  users.close();
  machines.close();
  for (const s of servers) s.close();
  await og.stop();
});

test("healthz needs nothing", async () => {
  const api = await startApi();
  expect((await api("/healthz")).status).toBe(204);
});

describe("authentication", () => {
  test("no token: 401 unauthenticated as problem+json", async () => {
    const api = await startApi();
    const res = await api("/api/me");
    expect(res.status).toBe(401);
    expect(res.headers.get("content-type")).toMatch(/^application\/problem\+json/);
    expect(res.headers.get("www-authenticate")).toBe("Bearer");
    expect(res.body).toMatchObject({ status: 401, code: "unauthenticated" });
  });

  test("a bad or expired token: 401 invalid_token", async () => {
    const api = await startApi();
    const now = Math.floor(Date.now() / 1000);
    for (const token of ["junk", og.token({ iat: now - 3600, exp: now - 60 }), og.token({ aud: ["another-app"] })]) {
      expect((await api("/api/me", { token })).body).toMatchObject({ status: 401, code: "invalid_token" });
    }
  });

  test("/api/me shows what the API sees", async () => {
    const api = await startApi();
    const now = Math.floor(Date.now() / 1000);
    const res = await api("/api/me", { token: og.member("org-1", ADMIN_PERMS, { amr: ["pwd", "mfa"], auth_time: now - 30 }) });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      user_id: "user-1",
      session_id: "sess-1",
      org_id: "org-1",
      roles: ["tasks:admin"],
      permissions: ADMIN_PERMS,
      mfa: true,
      auth_time: now - 30,
      expires_at: now + 600,
    });
    expect((await api("/api/me", { token: og.token() })).body).toMatchObject({ org_id: null, roles: [], permissions: [], mfa: false });
  });
});

describe("tasks", () => {
  test("personal mode has no permissions: 403 insufficient_permission", async () => {
    const api = await startApi();
    const token = og.token();
    for (const [method, path] of [["GET", "/api/tasks"], ["POST", "/api/tasks"], ["POST", "/api/tasks/export"]] as const) {
      expect((await api(path, { method, token, ...(method === "POST" ? { body: { title: "x" } } : {}) })).body).toMatchObject({ status: 403, code: "insufficient_permission" });
    }
  });

  test("create, list, complete and delete, scoped to the organization", async () => {
    const api = await startApi();
    const member = og.member("org-1", MEMBER_PERMS);
    const admin = og.member("org-1", ADMIN_PERMS, { sub: "user-2", sid: "sess-2" });
    const outsider = og.member("org-2", ADMIN_PERMS, { sub: "user-3", sid: "sess-3" });

    const first = await api("/api/tasks", { method: "POST", token: member, body: { title: "  Write the README  " } });
    expect(first.status).toBe(201);
    expect(first.body).toMatchObject({ title: "Write the README", done: false, created_by: "user-1" });
    expect(first.body.created_at).toBeTypeOf("number");
    await api("/api/tasks", { method: "POST", token: admin, body: { title: "Ship it" } });

    const list = await api("/api/tasks", { token: member });
    expect(list.body.tasks.map((t: { title: string }) => t.title)).toEqual(["Write the README", "Ship it"]);

    // Another organization sees none of it, and can't reach it by ID.
    expect((await api("/api/tasks", { token: outsider })).body).toEqual({ tasks: [] });
    expect((await api(`/api/tasks/${first.body.id}`, { method: "PATCH", token: outsider, body: { done: true } })).body).toMatchObject({ status: 404, code: "not_found" });
    expect((await api(`/api/tasks/${first.body.id}`, { method: "DELETE", token: outsider })).status).toBe(404);

    const patched = await api(`/api/tasks/${first.body.id}`, { method: "PATCH", token: member, body: { done: true } });
    expect(patched.body).toMatchObject({ id: first.body.id, done: true });

    // Deleting needs tasks:delete, which members don't have.
    expect((await api(`/api/tasks/${first.body.id}`, { method: "DELETE", token: member })).body).toMatchObject({ status: 403, code: "insufficient_permission" });
    expect((await api(`/api/tasks/${first.body.id}`, { method: "DELETE", token: admin })).status).toBe(204);
    expect((await api(`/api/tasks/${first.body.id}`, { method: "DELETE", token: admin })).body).toMatchObject({ status: 404, code: "not_found" });
    expect((await api("/api/tasks", { token: member })).body.tasks).toHaveLength(1);
  });

  test("malformed bodies: 400 invalid_request", async () => {
    const api = await startApi();
    const token = og.member("org-1", MEMBER_PERMS);
    for (const body of [{}, { title: "   " }, { title: "x".repeat(201) }, { title: 42 }]) {
      expect((await api("/api/tasks", { method: "POST", token, body })).body).toMatchObject({ status: 400, code: "invalid_request" });
    }
    const bad = await api("/api/tasks", { method: "POST", token, raw: "{nope", headers: { "Content-Type": "application/json" } });
    expect(bad.body).toMatchObject({ status: 400, code: "invalid_request" });
    expect(bad.headers.get("content-type")).toMatch(/^application\/problem\+json/);
    const created = await api("/api/tasks", { method: "POST", token, body: { title: "ok" } });
    expect((await api(`/api/tasks/${created.body.id}`, { method: "PATCH", token, body: { done: "yes" } })).body).toMatchObject({ code: "invalid_request" });
  });

  test("export needs the permission, two-step verification and a recent sign-in", async () => {
    const api = await startApi();
    const now = Math.floor(Date.now() / 1000);
    await api("/api/tasks", { method: "POST", token: og.member("org-1", MEMBER_PERMS), body: { title: "Quarterly report" } });
    const exp = (token: string) => api("/api/tasks/export", { method: "POST", token });

    expect((await exp(og.member("org-1", MEMBER_PERMS, { amr: ["pwd", "mfa"] }))).body).toMatchObject({ status: 403, code: "insufficient_permission" });
    expect((await exp(og.member("org-1", ADMIN_PERMS))).body).toMatchObject({ status: 403, code: "mfa_required" });
    expect((await exp(og.member("org-1", ADMIN_PERMS, { amr: ["pwd", "mfa"], auth_time: now - 600 }))).body).toMatchObject({ status: 403, code: "reauthentication_required" });

    const ok = await exp(og.member("org-1", ADMIN_PERMS, { amr: ["pwd", "otp", "mfa"], auth_time: now - 60 }));
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ org_id: "org-1", tasks: [{ title: "Quarterly report" }] });
    expect(ok.body.exported_at).toBeTypeOf("number");
  });
});

describe("machine tokens", () => {
  test("are accepted on /internal/summary with the tasks:report scope", async () => {
    const api = await startApi();
    const org1 = og.member("org-1", ADMIN_PERMS);
    const t = await api("/api/tasks", { method: "POST", token: org1, body: { title: "a" } });
    await api("/api/tasks", { method: "POST", token: org1, body: { title: "b" } });
    await api(`/api/tasks/${t.body.id}`, { method: "PATCH", token: org1, body: { done: true } });
    await api("/api/tasks", { method: "POST", token: og.member("org-2", MEMBER_PERMS), body: { title: "c" } });

    const res = await api("/internal/summary", { token: og.machine() });
    expect(res.status).toBe(200);
    expect(res.body.organizations).toEqual([
      { org_id: "org-1", total: 2, done: 1 },
      { org_id: "org-2", total: 1, done: 0 },
    ]);
    expect(res.body.generated_at).toBeTypeOf("number");
  });

  test("without the scope: 403 insufficient_scope", async () => {
    const api = await startApi();
    expect((await api("/internal/summary", { token: og.machine({ scope: "tasks:other" }) })).body).toMatchObject({ status: 403, code: "insufficient_scope" });
  });

  test("are refused on /api", async () => {
    const api = await startApi();
    // Even with the app's audience: the user verifier doesn't accept machine tokens.
    for (const token of [og.machine(), og.machine({ aud: [APP_ID] })]) {
      expect((await api("/api/me", { token })).body).toMatchObject({ status: 401, code: "invalid_token" });
    }
  });

  test("users' tokens are refused on /internal", async () => {
    const api = await startApi();
    const admin = og.member("org-1", ADMIN_PERMS, { scope: "tasks:report" });
    expect((await api("/internal/summary", { token: admin })).body).toMatchObject({ status: 401, code: "invalid_token" });
    // Even one minted for the machine audience: it has a session, not a client.
    const sneaky = og.member("org-1", ADMIN_PERMS, { aud: [M2M_AUDIENCE], scope: "tasks:report" });
    expect((await api("/internal/summary", { token: sneaky })).body).toMatchObject({ status: 401, code: "invalid_token" });
  });
});

describe("webhooks", () => {
  const event = (id: string, type = "user.created") => JSON.stringify({ id, type, created_at: new Date().toISOString(), data: { user: { id: "user-9" } } });
  const signature = (body: string, secret = WEBHOOK_SECRET, t = Math.floor(Date.now() / 1000)) => `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${body}`).digest("hex")}`;
  const deliver = (api: Awaited<ReturnType<typeof startApi>>, body: string, sig: string) =>
    api("/webhooks/ogauth", { method: "POST", raw: body, headers: { "Content-Type": "application/json", "Og-Auth-Signature": sig } });

  test("a good signature is recorded in /api/activity, newest first and once per ID", async () => {
    const api = await startApi({ webhooks: true });
    const one = event("evt_1");
    expect((await deliver(api, one, signature(one))).status).toBe(204);
    expect((await deliver(api, one, signature(one))).status).toBe(204); // a retry
    const two = event("evt_2", "session.revoked");
    await deliver(api, two, signature(two));
    const res = await api("/api/activity", { token: og.token() });
    expect(res.body.events.map((e: { id: string; type: string }) => [e.id, e.type])).toEqual([
      ["evt_2", "session.revoked"],
      ["evt_1", "user.created"],
    ]);
    expect((await api("/api/activity")).status).toBe(401);
  });

  test("a bad signature: 400 invalid_signature", async () => {
    const api = await startApi({ webhooks: true });
    const body = event("evt_3");
    for (const sig of [signature(body, "whsec_wrong"), signature(body, WEBHOOK_SECRET, Math.floor(Date.now() / 1000) - 3600), "", "t=1,v1=00"]) {
      expect((await deliver(api, body, sig)).body).toMatchObject({ status: 400, code: "invalid_signature" });
    }
    // A signature over a different body: the raw bytes are what count.
    expect((await deliver(api, body.replace("user-9", "user-0"), signature(body))).body).toMatchObject({ code: "invalid_signature" });
    expect((await api("/api/activity", { token: og.token() })).body).toEqual({ events: [] });
  });

  test("without a secret: 503 not_configured", async () => {
    const api = await startApi();
    const body = event("evt_4");
    expect((await deliver(api, body, signature(body))).body).toMatchObject({ status: 503, code: "not_configured" });
  });
});

describe("sign out everywhere", () => {
  test("revokes the caller's sessions through the Admin API", async () => {
    const api = await startApi({ admin: true });
    expect((await api("/api/sessions/revoke-all", { method: "POST", token: og.token({ sub: "user-7" }) })).status).toBe(204);
    expect(og.revokedUsers).toContain("user-7");
    expect((await api("/api/sessions/revoke-all", { method: "POST" })).status).toBe(401);
  });

  test("without an API key: 503 not_configured", async () => {
    const api = await startApi();
    expect((await api("/api/sessions/revoke-all", { method: "POST", token: og.token() })).body).toMatchObject({ status: 503, code: "not_configured" });
  });
});

describe("CORS", () => {
  test("allows the web origin, without credentials", async () => {
    const api = await startApi();
    const pre = await api("/api/tasks", { method: "OPTIONS", headers: { Origin: WEB_ORIGIN, "Access-Control-Request-Method": "POST" } });
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-origin")).toBe(WEB_ORIGIN);
    expect(pre.headers.get("access-control-allow-methods")).toBe("GET, POST, PATCH, DELETE");
    expect(pre.headers.get("access-control-allow-headers")).toBe("Authorization, Content-Type");
    expect(pre.headers.get("access-control-allow-credentials")).toBeNull();
    // Error answers carry the header too, so the app can read them.
    expect((await api("/api/me", { headers: { Origin: WEB_ORIGIN } })).headers.get("access-control-allow-origin")).toBe(WEB_ORIGIN);
  });

  test("ignores other origins", async () => {
    const api = await startApi();
    const res = await api("/api/me", { headers: { Origin: "https://evil.example" } });
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
  });
});

test("unknown routes: 404 not_found", async () => {
  const api = await startApi();
  expect((await api("/nope")).body).toMatchObject({ status: 404, code: "not_found" });
});
