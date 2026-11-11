import { OgAuthVerifyError, type Claims, type Verifier } from "./verifier";

/** What to answer when authentication fails. */
export interface AuthFailure {
  status: 401 | 403 | 503;
  code: string;
  detail: string;
  headers: Record<string, string>;
}

/** Checks an Authorization header value. Shared by every adapter. */
export async function authenticate(verifier: Verifier, authorization: string | undefined | null): Promise<{ claims: Claims } | { failure: AuthFailure }> {
  const m = /^Bearer\s+(.+)$/i.exec(authorization ?? "");
  if (!m?.[1]) {
    return { failure: { status: 401, code: "unauthenticated", detail: "Send an access token in the Authorization header.", headers: { "WWW-Authenticate": "Bearer" } } };
  }
  try {
    return { claims: await verifier.verify(m[1].trim()) };
  } catch (err) {
    if (err instanceof OgAuthVerifyError && err.code === "revocation_unavailable") {
      return { failure: { status: 503, code: "auth_unavailable", detail: "Authentication is temporarily unavailable.", headers: { "Retry-After": "5" } } };
    }
    return {
      failure: { status: 401, code: "invalid_token", detail: "The access token is invalid, expired or revoked.", headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' } },
    };
  }
}

/** A guard on verified claims: return a failure to refuse the request. */
export type Check = (claims: Claims) => AuthFailure | null;

const forbidden = (code: string, detail: string): AuthFailure => ({ status: 403, code, detail, headers: {} });

export const requireRole = (role: string): Check => (c) => (c.roles.includes(role) ? null : forbidden("insufficient_role", "You don't have the role this action needs."));
export const requirePermission = (perm: string): Check => (c) =>
  c.permissions.includes(perm) ? null : forbidden("insufficient_permission", "You don't have permission to do this.");
/** The token was granted scope, typically a machine token. */
export const requireScope = (scope: string): Check => (c) =>
  c.scopes.includes(scope) ? null : forbidden("insufficient_scope", "The token was not granted the scope this action needs.");
export const requireMFA = (): Check => (c) => (c.amr.includes("mfa") ? null : forbidden("mfa_required", "Sign in with two-step verification to do this."));
/** Step-up (AUTH-12): the user must have authenticated within maxAgeSeconds. */
export const requireRecentAuth = (maxAgeSeconds: number): Check => (c) =>
  Date.now() / 1000 - c.authTime <= maxAgeSeconds ? null : forbidden("reauthentication_required", "Confirm it's you to continue.");

export function problemBody(f: AuthFailure): Record<string, unknown> {
  return { type: `https://og-auth.dev/problems/${f.code}`, title: f.status === 503 ? "Service Unavailable" : f.status === 403 ? "Forbidden" : "Unauthorized", status: f.status, code: f.code, detail: f.detail };
}

// --- Express ---------------------------------------------------------------

interface ExpressReq {
  headers: Record<string, string | string[] | undefined>;
  ogauth?: Claims;
}
interface ExpressRes {
  status(code: number): ExpressRes;
  set(headers: Record<string, string>): ExpressRes;
  type(t: string): ExpressRes;
  send(body: string): unknown;
}
type ExpressNext = (err?: unknown) => void;

function sendExpress(res: ExpressRes, f: AuthFailure): void {
  res.status(f.status).set({ ...f.headers, "Cache-Control": "no-store" }).type("application/problem+json").send(JSON.stringify(problemBody(f)));
}

/** Express middleware: requires a valid token and sets `req.ogauth`. */
export function expressAuth(verifier: Verifier, ...checks: Check[]) {
  return (req: ExpressReq, res: ExpressRes, next: ExpressNext): void => {
    const header = req.headers["authorization"];
    authenticate(verifier, Array.isArray(header) ? header[0] : header)
      .then((r) => {
        if ("failure" in r) return sendExpress(res, r.failure);
        for (const check of checks) {
          const f = check(r.claims);
          if (f) return sendExpress(res, f);
        }
        req.ogauth = r.claims;
        next();
      })
      .catch(next);
  };
}

// --- Fastify ---------------------------------------------------------------

interface FastifyReq {
  headers: Record<string, string | string[] | undefined>;
  ogauth?: Claims;
}
interface FastifyReply {
  code(c: number): FastifyReply;
  headers(h: Record<string, string>): FastifyReply;
  type(t: string): FastifyReply;
  send(body: unknown): unknown;
}

/** Fastify preHandler hook: `fastify.addHook("preHandler", fastifyAuth(v))`. Sets `request.ogauth`. */
export function fastifyAuth(verifier: Verifier, ...checks: Check[]) {
  return async (request: FastifyReq, reply: FastifyReply): Promise<void> => {
    const header = request.headers["authorization"];
    const r = await authenticate(verifier, Array.isArray(header) ? header[0] : header);
    const fail = (f: AuthFailure) =>
      reply.code(f.status).headers({ ...f.headers, "Cache-Control": "no-store" }).type("application/problem+json").send(JSON.stringify(problemBody(f)));
    if ("failure" in r) return void (await fail(r.failure));
    for (const check of checks) {
      const f = check(r.claims);
      if (f) return void (await fail(f));
    }
    request.ogauth = r.claims;
  };
}

// --- Hono ------------------------------------------------------------------

interface HonoCtx {
  req: { header(name: string): string | undefined };
  set(key: "ogauth", value: Claims): void;
  body(data: string, status: number, headers: Record<string, string>): Response;
}

/** Hono middleware: `app.use("/api/*", honoAuth(v))`; read claims with `c.get("ogauth")`. Works on edge runtimes. */
export function honoAuth(verifier: Verifier, ...checks: Check[]) {
  return async (c: HonoCtx, next: () => Promise<void>): Promise<Response | undefined> => {
    const r = await authenticate(verifier, c.req.header("authorization"));
    const fail = (f: AuthFailure) =>
      c.body(JSON.stringify(problemBody(f)), f.status, { ...f.headers, "Cache-Control": "no-store", "Content-Type": "application/problem+json" });
    if ("failure" in r) return fail(r.failure);
    for (const check of checks) {
      const f = check(r.claims);
      if (f) return fail(f);
    }
    c.set("ogauth", r.claims);
    await next();
    return undefined;
  };
}
