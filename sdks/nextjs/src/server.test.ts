import { generateKeyPairSync, sign } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, expect, test, vi } from "vitest";

const APP = "app-1";
let srv: Server;
let issuer = "";
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const b64u = (s: Buffer | string) => Buffer.from(s).toString("base64url");
function token(over: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64u(JSON.stringify({ alg: "EdDSA", kid: "k1", typ: "at+jwt" }));
  const p = b64u(JSON.stringify({ iss: issuer, sub: "user-1", aud: [APP], sid: "s1", iat: now, exp: now + 600, amr: ["pwd"], ...over }));
  return `${h}.${p}.${b64u(sign(null, Buffer.from(`${h}.${p}`), privateKey))}`;
}

const cookieJar: Record<string, string> = {};
const headerJar: Record<string, string> = {};
vi.mock("next/headers", () => ({
  cookies: async () => ({ get: (n: string) => (cookieJar[n] ? { value: cookieJar[n] } : undefined) }),
  headers: async () => ({ get: (n: string) => headerJar[n.toLowerCase()] ?? null }),
}));

beforeAll(async () => {
  srv = createServer((_req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "EdDSA", use: "sig" }] }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  issuer = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  process.env["OGAUTH_ISSUER"] = issuer;
  process.env["OGAUTH_APP_ID"] = APP;
});
afterAll(() => srv.close());

test("getAuth reads the session cookie or the Authorization header", async () => {
  const { getAuth } = await import("./server");
  expect(await getAuth()).toBeNull();
  cookieJar["og_session"] = token();
  expect(await getAuth()).toMatchObject({ sub: "user-1" });
  cookieJar["og_session"] = "garbage";
  expect(await getAuth()).toBeNull();
  headerJar["authorization"] = `Bearer ${token({ sub: "api-user" })}`;
  expect(await getAuth()).toMatchObject({ sub: "api-user" });
  delete headerJar["authorization"];
});

test("withAuth guards route handlers and blocks cross-site cookie requests", async () => {
  const { withAuth } = await import("./server");
  const handler = withAuth(async (_req, { auth }) => Response.json({ sub: auth.sub }));
  const call = (init: RequestInit & { cookie?: string }) =>
    handler(new Request("https://app.example.com/api/orders", { ...init, headers: { ...(init.headers as object), ...(init.cookie ? { cookie: init.cookie } : {}) } }), {});

  expect((await call({})).status).toBe(401);
  const ok = await call({ cookie: `og_session=${token()}` });
  expect(ok.status).toBe(200);
  expect(await ok.json()).toEqual({ sub: "user-1" });
  // A cookie-authenticated POST from another site is refused...
  expect((await call({ method: "POST", cookie: `og_session=${token()}`, headers: { origin: "https://evil.example" } })).status).toBe(403);
  expect((await call({ method: "POST", cookie: `og_session=${token()}` })).status).toBe(403);
  // ...the same POST from this site, or with a bearer token, goes through.
  expect((await call({ method: "POST", cookie: `og_session=${token()}`, headers: { origin: "https://app.example.com" } })).status).toBe(200);
  expect((await call({ method: "POST", headers: { authorization: `Bearer ${token()}`, origin: "https://evil.example" } })).status).toBe(200);
});

test("authMiddleware redirects signed-out visitors, without open redirects", async () => {
  const { authMiddleware } = await import("./server");
  const mw = authMiddleware({ publicRoutes: ["/", "/pricing", /^\/blog\//] });
  const req = (path: string, cookie?: string) => new Request(`https://app.example.com${path}`, cookie ? { headers: { cookie } } : {});

  for (const path of ["/", "/pricing", "/pricing/team", "/blog/hello", "/sign-in"]) {
    expect(await mw(req(path)), path).toBeUndefined();
  }
  const res = await mw(req("/dashboard?tab=2"));
  expect(res?.status).toBe(307);
  const loc = new URL(res?.headers.get("location") ?? "");
  expect(loc.origin).toBe("https://app.example.com");
  expect(loc.pathname).toBe("/sign-in");
  expect(loc.searchParams.get("redirect_url")).toBe("/dashboard?tab=2");
  expect(await mw(req("/dashboard", `og_session=${token()}`))).toBeUndefined();
  // "/pricing" must not make "/pricingx" public, and "/" is the home page only.
  expect((await mw(req("/pricingx")))?.status).toBe(307);
  expect((await mw(req("/settings")))?.status).toBe(307);
});
