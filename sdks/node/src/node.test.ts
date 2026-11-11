import { createHmac, generateKeyPairSync, sign as nodeSign, type KeyObject } from "node:crypto";
import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import Fastify from "fastify";
import { AdminClient, createVerifier, type Claims, expressAuth, fastifyAuth, honoAuth, OgAuthAdminError, requireRecentAuth, requireRole, requireScope, verifyWebhook, type Verifier } from "./index";

const APP = "0192f0c4-0000-7000-8000-00000000a001";
const API_KEY = "ogk_0123456789ab_secret";
const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");

class FakeAuth {
  server!: Server;
  url = "";
  key: KeyObject;
  pub: KeyObject;
  revoked: { sid: string; revoked_at: string }[] = [];
  streams: ServerResponse[] = [];
  down = false;
  jwksHits = 0;

  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    this.key = privateKey;
    this.pub = publicKey;
  }

  async start(): Promise<void> {
    this.server = createServer((req, res) => {
      const auth = req.headers.authorization === `Bearer ${API_KEY}`;
      if (req.url === "/.well-known/jwks.json") {
        this.jwksHits++;
        const jwk = this.pub.export({ format: "jwk" });
        res.setHeader("Content-Type", "application/json");
        return res.end(JSON.stringify({ keys: [{ ...jwk, kid: "k1", alg: "EdDSA", use: "sig" }, { kty: "RSA", kid: "future", n: "x", e: "AQAB" }] }));
      }
      if (this.down || !auth) {
        res.statusCode = this.down ? 503 : 401;
        return res.end();
      }
      if (req.url?.startsWith("/v1/revocations/stream")) {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write("retry: 1000\n\n");
        this.streams.push(res);
        req.on("close", () => (this.streams = this.streams.filter((s) => s !== res)));
        return;
      }
      if (req.url?.startsWith("/v1/revocations")) {
        res.setHeader("Content-Type", "application/json");
        return res.end(JSON.stringify({ as_of: new Date().toISOString(), access_token_ttl: 3600, sessions: this.revoked, users: [] }));
      }
      res.statusCode = 404;
      res.end();
    });
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", r));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  push(event: string, data: unknown): void {
    for (const s of this.streams) s.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  }

  async stop(): Promise<void> {
    for (const s of this.streams) s.destroy();
    await new Promise((r) => this.server.close(r));
  }

  token(over: Record<string, unknown> = {}, header: Record<string, unknown> = {}): string {
    const now = Math.floor(Date.now() / 1000);
    const h = b64u(JSON.stringify({ alg: "EdDSA", kid: "k1", typ: "at+jwt", ...header }));
    const p = b64u(JSON.stringify({ iss: this.url, sub: "user-1", aud: [APP], sid: "sess-1", iat: now, exp: now + 600, auth_time: now, amr: ["pwd"], ...over }));
    return `${h}.${p}.${b64u(nodeSign(null, Buffer.from(`${h}.${p}`), this.key))}`;
  }
}

let auth: FakeAuth;
const verifiers: Verifier[] = [];
async function verifier(extra: Record<string, unknown> = {}): Promise<Verifier> {
  const v = await createVerifier({ issuer: auth.url, audience: APP, ...extra });
  verifiers.push(v);
  return v;
}

beforeEach(async () => {
  auth = new FakeAuth();
  await auth.start();
});
afterEach(async () => {
  for (const v of verifiers.splice(0)) v.close();
  await auth.stop();
});

describe("verify", () => {
  test("accepts a valid token and maps the claims", async () => {
    const v = await verifier();
    const c = await v.verify(auth.token({ roles: ["admin"], perms: ["billing:read"], org_id: "org-1", pid: "proj-1", tenant: "t-42", acr: "aal2", act: { sub: "op-1" }, amr: ["pwd", "mfa"] }));
    expect(c).toMatchObject({ sub: "user-1", aud: APP, sid: "sess-1", roles: ["admin"], permissions: ["billing:read"], orgId: "org-1", acr: "aal2", actorId: "op-1", projectId: "proj-1", custom: { tenant: "t-42" } });
  });

  test("rejects every kind of bad token", async () => {
    const v = await verifier();
    const good = auth.token();
    const [h, p, s] = good.split(".") as [string, string, string];
    const { privateKey: otherKey } = generateKeyPairSync("ed25519");
    const forged = (() => {
      const hh = b64u(JSON.stringify({ alg: "EdDSA", kid: "k1", typ: "at+jwt" }));
      return `${hh}.${p}.${b64u(nodeSign(null, Buffer.from(`${hh}.${p}`), otherKey))}`;
    })();
    const none = `${b64u(JSON.stringify({ alg: "none", kid: "k1", typ: "at+jwt" }))}.${p}.`;
    const hs = (() => {
      const hh = b64u(JSON.stringify({ alg: "HS256", kid: "k1", typ: "at+jwt" }));
      return `${hh}.${p}.${b64u(createHmac("sha256", auth.pub.export({ format: "der", type: "spki" })).update(`${hh}.${p}`).digest())}`;
    })();
    const now = Math.floor(Date.now() / 1000);
    const bad: Record<string, string> = {
      empty: "",
      garbage: "a.b.c",
      tampered: `${h}.${b64u(JSON.stringify({ sub: "admin" }))}.${s}`,
      forged,
      none,
      "hmac confusion": hs,
      "wrong audience": auth.token({ aud: ["other-app"] }),
      "two audiences": auth.token({ aud: [APP, "other"] }),
      "wrong issuer": auth.token({ iss: "https://evil.example" }),
      expired: auth.token({ iat: now - 3600, exp: now - 60 }),
      "from the future": auth.token({ iat: now + 3600, exp: now + 7200 }),
      "not an access token": auth.token({}, { typ: "JWT" }),
      "unknown kid": auth.token({}, { kid: "nope" }),
    };
    for (const [name, token] of Object.entries(bad)) {
      await expect(v.verify(token), name).rejects.toMatchObject({ code: "invalid_token" });
    }
  });

  test("makes no network calls on the hot path, and keeps working when Og-Auth is down", async () => {
    const v = await verifier();
    const hits = auth.jwksHits;
    for (let i = 0; i < 50; i++) await v.verify(auth.token({ sid: `s-${i}` }));
    expect(auth.jwksHits).toBe(hits);
    await auth.stop();
    await expect(v.verify(auth.token())).resolves.toMatchObject({ sub: "user-1" });
    await auth.start(); // for afterEach
  });

  test("requires issuer and audience", async () => {
    await expect(createVerifier({ issuer: "nope", audience: APP })).rejects.toThrow(/issuer/);
    await expect(createVerifier({ issuer: auth.url })).rejects.toThrow(/audience/);
    await expect(createVerifier({ issuer: auth.url, audience: APP, strict: true })).rejects.toThrow(/apiKey/);
  });
});

describe("strict mode", () => {
  test("revocations from the snapshot and the stream take effect", async () => {
    auth.revoked.push({ sid: "sess-old", revoked_at: new Date().toISOString() });
    const v = await verifier({ strict: true, apiKey: API_KEY });
    await expect(v.verify(auth.token({ sid: "sess-old" }))).rejects.toMatchObject({ code: "revoked" });
    const live = auth.token({ sid: "sess-live" });
    await v.verify(live);
    await vi.waitFor(() => expect(auth.streams.length).toBe(1));

    const t0 = Date.now();
    auth.push("session_revoked", { sid: "sess-live", revoked_at: new Date().toISOString() });
    await vi.waitFor(() => expect(v.verify(live)).rejects.toMatchObject({ code: "revoked" }));
    expect(Date.now() - t0).toBeLessThan(1000);

    // Kill switch and user-level cut-off.
    const before = auth.token({ sid: "sess-k", iat: Math.floor(Date.now() / 1000) - 60 });
    auth.push("global_revoked", { valid_after: new Date().toISOString() });
    await vi.waitFor(() => expect(v.verify(before)).rejects.toMatchObject({ code: "revoked" }));

    // Key revocation drops the key immediately.
    auth.push("key_revoked", { kid: "k1" });
    await vi.waitFor(() => expect(v.verify(auth.token({ sid: "fresh", iat: Math.floor(Date.now() / 1000) + 1 }))).rejects.toMatchObject({ code: "invalid_token" }));
  });

  test("fails closed when Og-Auth is unreachable, unless failOpen", async () => {
    const closed = await verifier({ strict: true, apiKey: API_KEY, maxStalenessMs: 200 });
    const open = await verifier({ strict: true, apiKey: API_KEY, maxStalenessMs: 200, failOpen: true });
    const token = auth.token();
    auth.down = true;
    for (const s of auth.streams) s.destroy();
    await vi.waitFor(() => expect(closed.verify(token)).rejects.toMatchObject({ code: "revocation_unavailable" }), { timeout: 3000 });
    await expect(open.verify(token)).resolves.toBeTruthy();
  });

  test("refuses to start blind with a bad API key", async () => {
    await expect(createVerifier({ issuer: auth.url, audience: APP, strict: true, apiKey: "ogk_wrong" })).rejects.toThrow(/revocations:read/);
  });
});

describe("middleware", () => {
  function fakeRes() {
    const res = {
      statusCode: 0,
      headers: {} as Record<string, string>,
      body: "",
      status(c: number) { res.statusCode = c; return res; },
      set(h: Record<string, string>) { Object.assign(res.headers, h); return res; },
      type(t: string) { res.headers["Content-Type"] = t; return res; },
      send(b: string) { res.body = b; },
    };
    return res;
  }

  test("express: authenticates, checks roles, and answers with problem details", async () => {
    const v = await verifier();
    const run = (authorization: string | undefined, ...checks: ReturnType<typeof requireRole>[]) =>
      new Promise<{ next: boolean; req: { ogauth?: Claims }; res: ReturnType<typeof fakeRes> }>((resolve) => {
        const req: { headers: Record<string, string | undefined>; ogauth?: Claims } = { headers: { authorization } };
        const res = fakeRes();
        expressAuth(v, ...checks)(req, res, () => resolve({ next: true, req, res }));
        setTimeout(() => resolve({ next: false, req, res }), 100);
      });
    expect((await run(undefined)).res).toMatchObject({ statusCode: 401, headers: { "WWW-Authenticate": "Bearer" } });
    expect((await run("Bearer junk")).res.statusCode).toBe(401);
    const ok = await run(`Bearer ${auth.token()}`);
    expect(ok.next).toBe(true);
    expect(ok.req.ogauth).toMatchObject({ sub: "user-1" });
    const denied = await run(`Bearer ${auth.token()}`, requireRole("admin"));
    expect(denied.res.statusCode).toBe(403);
    expect(JSON.parse(denied.res.body)).toMatchObject({ code: "insufficient_role", status: 403 });
    const stale = await run(`Bearer ${auth.token({ auth_time: Math.floor(Date.now() / 1000) - 3600 })}`, requireRecentAuth(300));
    expect(JSON.parse(stale.res.body).code).toBe("reauthentication_required");
  });

  test("fastify: a real app, through inject()", async () => {
    const v = await verifier();
    const app = Fastify();
    app.register(async (scoped) => {
      scoped.addHook("preHandler", fastifyAuth(v));
      scoped.get("/me", async (request) => ({ sub: (request as { ogauth?: Claims }).ogauth?.sub }));
    });
    app.register(async (scoped) => {
      scoped.addHook("preHandler", fastifyAuth(v, requireRole("admin")));
      scoped.get("/admin", async () => ({ ok: true }));
    });
    try {
      const none = await app.inject({ url: "/me" });
      expect(none.statusCode).toBe(401);
      expect(none.headers["www-authenticate"]).toBe("Bearer");
      expect(none.headers["content-type"]).toContain("application/problem+json");
      expect(none.headers["cache-control"]).toBe("no-store");
      expect(none.json()).toMatchObject({ code: "unauthenticated", status: 401 });

      const junk = await app.inject({ url: "/me", headers: { authorization: "Bearer junk" } });
      expect(junk.statusCode).toBe(401);
      expect(junk.json().code).toBe("invalid_token");

      const ok = await app.inject({ url: "/me", headers: { authorization: `Bearer ${auth.token()}` } });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ sub: "user-1" });

      // The handler never runs when a check refuses.
      const denied = await app.inject({ url: "/admin", headers: { authorization: `Bearer ${auth.token()}` } });
      expect(denied.statusCode).toBe(403);
      expect(denied.json()).toMatchObject({ code: "insufficient_role" });
      const admin = await app.inject({ url: "/admin", headers: { authorization: `Bearer ${auth.token({ roles: ["admin"] })}` } });
      expect(admin.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  test("hono: sets claims on the context", async () => {
    const v = await verifier();
    const store: Record<string, unknown> = {};
    const ctx = (authorization?: string) => ({
      req: { header: (n: string) => (n === "authorization" ? authorization : undefined) },
      set: (k: "ogauth", val: unknown) => (store[k] = val),
      body: (data: string, status: number, headers: Record<string, string>) => new Response(data, { status, headers }),
    });
    let reached = false;
    const res = await honoAuth(v)(ctx(), async () => void (reached = true));
    expect(res?.status).toBe(401);
    expect(res?.headers.get("Content-Type")).toBe("application/problem+json");
    await honoAuth(v)(ctx(`Bearer ${auth.token()}`), async () => void (reached = true));
    expect(reached).toBe(true);
    expect(store["ogauth"]).toMatchObject({ sub: "user-1" });
  });
});

test("verifyWebhook", async () => {
  const body = JSON.stringify({ id: "evt_1", type: "user.created", created_at: new Date().toISOString(), data: { user: { id: "u1" } } });
  const t = Math.floor(Date.now() / 1000);
  const sig = (secret: string, ts = t, b = body) => `t=${ts},v1=${createHmac("sha256", secret).update(`${ts}.${b}`).digest("hex")}`;
  await expect(verifyWebhook("whsec_a", sig("whsec_a"), body)).resolves.toMatchObject({ id: "evt_1", type: "user.created" });
  await expect(verifyWebhook("whsec_a", sig("whsec_b"), body)).rejects.toThrow(/invalid webhook/);
  await expect(verifyWebhook("whsec_a", sig("whsec_a"), body.replace("u1", "u2"))).rejects.toThrow();
  await expect(verifyWebhook("whsec_a", sig("whsec_a", t - 600), body)).rejects.toThrow();
  await expect(verifyWebhook("whsec_a", undefined, body)).rejects.toThrow();
});

test("AdminClient retries with one idempotency key and reports problems", async () => {
  const seen: { method: string; idem: string | null }[] = [];
  let n = 0;
  const fetchImpl: typeof fetch = async (_input, init) => {
    const headers = new Headers(init?.headers);
    seen.push({ method: init?.method ?? "GET", idem: headers.get("Idempotency-Key") });
    expect(headers.get("Authorization")).toBe(`Bearer ${API_KEY}`);
    if (init?.method === "POST" && ++n < 3) return new Response(null, { status: 503 });
    if (init?.method === "PATCH") {
      return new Response(JSON.stringify({ code: "validation_failed", detail: "Some fields are invalid.", errors: [{ field: "email", message: "Enter a valid email address." }] }), { status: 422 });
    }
    return new Response(JSON.stringify({ id: "u-1", email: "kofi@example.com" }), { status: 201 });
  };
  const admin = new AdminClient({ issuer: "https://auth.example.com/", apiKey: API_KEY, fetch: fetchImpl });
  admin.backoffMs = 1;
  await expect(admin.users.create({ email: "kofi@example.com" })).resolves.toMatchObject({ id: "u-1" });
  const posts = seen.filter((s) => s.method === "POST");
  expect(posts).toHaveLength(3);
  expect(new Set(posts.map((p) => p.idem)).size).toBe(1);
  expect(posts[0]?.idem).toBeTruthy();
  const err = await admin.users.update("u-1", { email: "bad" }).catch((e: unknown) => e);
  expect(err).toBeInstanceOf(OgAuthAdminError);
  expect(err).toMatchObject({ status: 422, code: "validation_failed", fields: { email: "Enter a valid email address." } });
  expect(seen.filter((s) => s.method === "PATCH")).toHaveLength(1); // 4xx is not retried
});

test("AdminClient acts in a project when asked, and only then", async () => {
  const projects: (string | null)[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    projects.push(new Headers(init?.headers).get("Og-Auth-Project"));
    if (String(input).endsWith("/v1/admin/projects") && init?.method === "POST") {
      return new Response(JSON.stringify({ id: "p-1", slug: "acme", name: "Acme" }), { status: 201 });
    }
    if (String(input).endsWith("/v1/admin/projects")) return new Response(JSON.stringify({ data: [{ id: "p-1", slug: "acme" }] }));
    return new Response(JSON.stringify({ id: "u-1" }));
  };
  const admin = new AdminClient({ issuer: "https://auth.example.com", apiKey: API_KEY, fetch: fetchImpl });
  await expect(admin.projects.create("acme", "Acme")).resolves.toMatchObject({ id: "p-1" });
  await expect(admin.projects.list()).resolves.toHaveLength(1);
  await admin.forProject("acme").users.get("u-1");
  await admin.users.get("u-1");
  expect(projects).toEqual([null, null, "acme", null]);
});

describe("machine tokens", () => {
  const machine = (over: Record<string, unknown> = {}) =>
    auth.token({ sub: "client-1", client_id: "client-1", sid: undefined, amr: undefined, auth_time: undefined, scope: "invoices:read invoices:write", ...over });

  test("are refused unless asked for", async () => {
    await expect((await verifier()).verify(machine())).rejects.toMatchObject({ code: "invalid_token" });
  });

  test("carry the client and its scopes", async () => {
    const v = await verifier({ acceptMachineTokens: true });
    const c = await v.verify(machine());
    expect(c).toMatchObject({ sub: "client-1", clientId: "client-1", sid: "", scopes: ["invoices:read", "invoices:write"] });
    expect(requireScope("invoices:write")(c)).toBeNull();
    expect(requireScope("users:delete")(c)).toMatchObject({ status: 403, code: "insufficient_scope" });
    for (const bad of [machine({ sub: "client-2" }), machine({ sid: "sess-1" }), auth.token({ sid: undefined })]) {
      await expect(v.verify(bad)).rejects.toMatchObject({ code: "invalid_token" });
    }
    // Users' tokens still verify, without a client.
    expect((await v.verify(auth.token())).clientId).toBeUndefined();
  });
});
