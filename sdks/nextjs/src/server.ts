import { createVerifier, type Claims, type Verifier, type VerifierOptions } from "@og-auth/node";

export const SESSION_COOKIE = "og_session";

export interface NextAuthOptions extends Partial<VerifierOptions> {
  /** Defaults to OGAUTH_ISSUER or NEXT_PUBLIC_OGAUTH_ISSUER. */
  issuer?: string;
  /** Defaults to OGAUTH_APP_ID or NEXT_PUBLIC_OGAUTH_APP_ID. */
  audience?: string;
}

const verifiers = new Map<string, Promise<Verifier>>();

function env(name: string): string | undefined {
  return typeof process !== "undefined" ? process.env[name] : undefined;
}

/** A shared verifier per issuer and app, created on first use. */
export function getVerifier(opts: NextAuthOptions = {}): Promise<Verifier> {
  const issuer = opts.issuer ?? env("OGAUTH_ISSUER") ?? env("NEXT_PUBLIC_OGAUTH_ISSUER");
  const audience = opts.audience ?? env("OGAUTH_APP_ID") ?? env("NEXT_PUBLIC_OGAUTH_APP_ID");
  if (!issuer || !audience) {
    return Promise.reject(new Error("og-auth: set OGAUTH_ISSUER and OGAUTH_APP_ID (or pass issuer and audience)"));
  }
  const apiKey = opts.apiKey ?? env("OGAUTH_API_KEY");
  const key = `${issuer}|${audience}|${opts.strict ? "strict" : "std"}`;
  let v = verifiers.get(key);
  if (!v) {
    v = createVerifier({ ...opts, issuer, audience, ...(apiKey ? { apiKey } : {}) });
    v.catch(() => verifiers.delete(key)); // retry on the next call
    verifiers.set(key, v);
  }
  return v;
}

async function verifyOrNull(token: string | undefined | null, opts?: NextAuthOptions): Promise<Claims | null> {
  if (!token) return null;
  try {
    return await (await getVerifier(opts)).verify(token);
  } catch {
    return null;
  }
}

/**
 * The signed-in user's claims in a server component or route handler, or
 * null. Reads the Authorization header first, then the session cookie.
 */
export async function getAuth(opts?: NextAuthOptions): Promise<Claims | null> {
  const { cookies, headers } = await import("next/headers");
  const bearer = /^Bearer\s+(.+)$/i.exec((await headers()).get("authorization") ?? "")?.[1];
  return verifyOrNull(bearer ?? (await cookies()).get(SESSION_COOKIE)?.value, opts);
}

function cookieValue(req: Request, name: string): string | undefined {
  for (const part of (req.headers.get("cookie") ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return undefined;
}

const json = (status: number, code: string, detail: string) =>
  new Response(JSON.stringify({ type: `https://og-auth.dev/problems/${code}`, status, code, detail }), {
    status,
    headers: { "Content-Type": "application/problem+json", "Cache-Control": "no-store" },
  });

/**
 * Wraps a route handler so it only runs for a signed-in user.
 *
 * A request authenticated only by the session cookie that changes state
 * (anything but GET/HEAD) must come from this site: the Origin header has
 * to match. That stops cross-site request forgery, since browsers attach
 * cookies to cross-site requests too.
 */
export function withAuth<Ctx = unknown>(handler: (req: Request, ctx: Ctx & { auth: Claims }) => Response | Promise<Response>, opts?: NextAuthOptions) {
  return async (req: Request, ctx: Ctx): Promise<Response> => {
    const bearer = /^Bearer\s+(.+)$/i.exec(req.headers.get("authorization") ?? "")?.[1];
    const fromCookie = !bearer;
    const claims = await verifyOrNull(bearer ?? cookieValue(req, SESSION_COOKIE), opts);
    if (!claims) return json(401, "unauthenticated", "Sign in to continue.");
    if (fromCookie && req.method !== "GET" && req.method !== "HEAD") {
      const origin = req.headers.get("origin");
      if (!origin || origin !== new URL(req.url).origin) return json(403, "csrf_failed", "The request could not be verified.");
    }
    return handler(req, { ...(ctx as object), auth: claims } as Ctx & { auth: Claims });
  };
}

export interface MiddlewareOptions extends NextAuthOptions {
  /** Where to send signed-out visitors. Default "/sign-in". */
  signInUrl?: string;
  /**
   * Paths that don't need a session. A string matches that path and
   * everything below it ("/" matches only the home page). The sign-in URL
   * is always public.
   */
  publicRoutes?: (string | RegExp)[];
}

/**
 * Next.js middleware that sends signed-out visitors to the sign-in page.
 * Runs on the edge runtime (Web Crypto only). In middleware.ts:
 *
 *   export default authMiddleware({ publicRoutes: ["/", "/pricing"] });
 */
export function authMiddleware(opts: MiddlewareOptions = {}) {
  const signInUrl = opts.signInUrl ?? "/sign-in";
  const isPublic = (path: string) =>
    path === signInUrl ||
    (opts.publicRoutes ?? []).some((r) => {
      if (typeof r !== "string") return r.test(path);
      if (path === r) return true;
      // "/docs" also covers "/docs/…", but "/" is the home page only.
      const prefix = r.endsWith("/") ? r : `${r}/`;
      return prefix !== "/" && path.startsWith(prefix);
    });
  return async (req: Request): Promise<Response | undefined> => {
    const url = new URL(req.url);
    if (isPublic(url.pathname)) return undefined;
    const claims = await verifyOrNull(cookieValue(req, SESSION_COOKIE), opts);
    if (claims) return undefined; // carry on
    // Same-origin path only, so the parameter cannot become an open redirect.
    const target = new URL(signInUrl, url.origin);
    target.searchParams.set("redirect_url", url.pathname + url.search);
    return Response.redirect(target.toString(), 307);
  };
}

export type { Claims } from "@og-auth/node";
