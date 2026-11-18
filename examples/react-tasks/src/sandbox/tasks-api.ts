/**
 * The Acme Tasks API (examples/tasks-api.md), running in the page. It is
 * examples/node-express/src/server.ts with Express swapped for a fetch-style
 * handler: the same routes, checks and error bodies, protected by the real
 * @og-auth/node (createVerifier, authenticate, the require* checks,
 * verifyWebhook, AdminClient), which only needs Web Crypto and fetch. Its
 * fetch is the sandbox network, so every call it makes to Og-Auth shows up
 * in the network inspector.
 */

import {
  AdminClient,
  authenticate,
  createVerifier,
  OgAuthAdminError,
  OgAuthVerifyError,
  OgAuthWebhookError,
  problemBody,
  requireMFA,
  requirePermission,
  requireRecentAuth,
  requireScope,
  verifyWebhook,
  type AuthFailure,
  type Check,
  type Claims,
  type Verifier,
} from "@og-auth/node";

// The Node demo's in-memory store, shared as is.
import { ActivityLog, TaskStore } from "../../../node-express/src/store";
import { decodeJwt } from "./crypto";
import type { Handler, SimRequest, SimResponse } from "./net";

/** Step-up window for the export: authentication within 5 minutes. */
const RECENT_AUTH_SECONDS = 5 * 60;

const STATUS_TITLE: Record<number, string> = { 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable" };

/** application/problem+json, the shape the SDK's middleware uses. */
function problem(status: number, code: string, detail: string): SimResponse {
  return {
    status,
    headers: { "Content-Type": "application/problem+json", "Cache-Control": "no-store" },
    json: { type: `https://og-auth.dev/problems/${code}`, title: STATUS_TITLE[status] ?? "Error", status, code, detail },
  };
}

function failure(f: AuthFailure): SimResponse {
  return { status: f.status, headers: { ...f.headers, "Cache-Control": "no-store", "Content-Type": "application/problem+json" }, json: problemBody(f) };
}

const ok = (status: number, body: unknown): SimResponse => ({ status, json: body });

/** Tasks belong to the active organization; personal mode can't touch them. */
const requireOrganization: Check = (c) =>
  c.orgId ? null : { status: 403, code: "insufficient_permission", detail: "Choose an organization: tasks belong to one.", headers: {} };

/** acceptMachineTokens also admits users' tokens: /internal is for services only. */
const requireMachine: Check = (c) =>
  c.clientId ? null : { status: 401, code: "invalid_token", detail: "This route takes a machine token.", headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' } };

export interface TasksApiOptions {
  issuer: string;
  appId: string;
  /** Admin API key with revocations:read and sessions:write: strict mode and revoke-all. */
  apiKey: string;
  webhookSecret: string;
  m2mAudience: string;
  /** The sandbox network, as seen from the API. */
  fetch: typeof fetch;
  /** How many JWKS fetches the API has made, to tell a local verification from one that needed the network. */
  jwksFetches: () => number;
  /** Called when something the guide tracks happens. */
  onChange: () => void;
}

export interface TasksApi {
  handle: Handler;
  users: Verifier;
  machines: Verifier;
  tasks: TaskStore;
  activity: ActivityLog;
  /** Successful exports, for the guide. */
  exports: number;
  close: () => void;
}

/** Creates the verifiers (which load keys and, for users, the revocation feed) and the routes. */
export async function createTasksApi(o: TasksApiOptions): Promise<TasksApi> {
  const warn = (message: string) => console.warn(`[sandbox API] ${message}`);
  // As in examples/node-express/src/main.ts: the user verifier is strict
  // (it follows the revocation stream), the machine one accepts client
  // credentials tokens for the machine audience.
  const [users, machines] = await Promise.all([
    createVerifier({ issuer: o.issuer, audience: o.appId, strict: true, apiKey: o.apiKey, fetch: o.fetch, onWarning: warn }),
    createVerifier({ issuer: o.issuer, audience: o.m2mAudience, acceptMachineTokens: true, fetch: o.fetch, onWarning: warn }),
  ]);
  const admin = new AdminClient({ issuer: o.issuer, apiKey: o.apiKey, fetch: o.fetch, retries: 1 });
  const tasks = new TaskStore();
  const activity = new ActivityLog();

  const api: TasksApi = { handle: async () => problem(500, "internal_error", ""), users, machines, tasks, activity, exports: 0, close: () => (users.close(), machines.close()) };

  /** authenticate + checks, explaining in the inspector what the SDK did. */
  async function guard(req: SimRequest, verifier: Verifier, kind: "user" | "machine", checks: Check[]): Promise<Claims | SimResponse> {
    const jwksBefore = o.jwksFetches();
    const header = req.headers.get("Authorization");
    const r = await authenticate(verifier, header);
    const fetched = o.jwksFetches() !== jwksBefore;
    if ("failure" in r) {
      req.note(await explainFailure(verifier, kind, header, r.failure));
      return failure(r.failure);
    }
    const c = r.claims;
    req.note(
      `@og-auth/node verified the ${kind === "user" ? "user's" : "machine"} token locally: its signature against Og-Auth's public key ` +
        `(${fetched ? "fetched from the JWKS just now" : "cached from the JWKS"}), then iss, aud and exp` +
        `${kind === "user" ? ", and the revocation list it keeps in memory from the stream (strict mode)" : ""}. ` +
        `${fetched ? "" : "No call to Og-Auth."}`,
    );
    for (const check of checks) {
      const f = check(c);
      if (f) {
        req.note(`A check refused it: ${f.code}. ${checkHint(f.code, c)}`);
        return failure(f);
      }
    }
    if (checks.length) req.note("Every check passed (permission, MFA, recent sign-in or scope, as the route needs).");
    return c;
  }

  async function explainFailure(verifier: Verifier, kind: "user" | "machine", header: string | null, f: AuthFailure): Promise<string> {
    if (f.code === "unauthenticated") return "No Authorization header: authenticate() refused it without verifying anything.";
    if (f.code === "auth_unavailable") return "Strict mode has lost the revocation feed for too long, so the SDK refuses tokens rather than risk accepting a revoked one.";
    const token = /^Bearer\s+(.+)$/i.exec(header ?? "")?.[1]?.trim() ?? "";
    const decoded = decodeJwt(token);
    const claims = decoded?.claims ?? {};
    if (kind === "user" && typeof claims["client_id"] === "string") return "Refused: a machine token on a user route. This verifier doesn't accept machine tokens.";
    if (kind === "machine" && typeof claims["sid"] === "string") return "Refused: a user's token on /internal. Its audience is the app ID, not the machine audience, so the machine verifier rejects it.";
    if (typeof claims["exp"] === "number" && claims["exp"] < Date.now() / 1000 - 5) return "Refused: the token has expired. The browser SDK refreshes it and retries once.";
    try {
      await verifier.verify(token);
    } catch (err) {
      if (err instanceof OgAuthVerifyError && err.code === "revoked") {
        return "Refused by the strict verifier: the revocation stream from Og-Auth said this session was revoked. The signature is still valid; that's why strict mode exists.";
      }
    }
    return "Refused: the token's signature, issuer, audience or expiry didn't check out.";
  }

  function checkHint(code: string, c: Claims): string {
    if (code === "insufficient_permission") return c.orgId ? `The token's perms are [${c.permissions.join(", ")}].` : "The token has no org_id: personal mode carries no permissions.";
    if (code === "mfa_required") return `amr is [${c.amr.join(", ")}], without "mfa".`;
    if (code === "reauthentication_required") return `auth_time is ${Math.round(Date.now() / 1000 - c.authTime)} seconds ago; the export wants 300 or less.`;
    return "";
  }

  const user = (req: SimRequest, ...checks: Check[]) => guard(req, users, "user", checks);
  const machine = (req: SimRequest, ...checks: Check[]) => guard(req, machines, "machine", [requireMachine, ...checks]);
  const tasksWith = (req: SimRequest, permission: string, ...checks: Check[]) => user(req, requireOrganization, requirePermission(permission), ...checks);
  const isResponse = (v: Claims | SimResponse): v is SimResponse => "status" in v && typeof v.status === "number";

  function jsonBody(req: SimRequest): Record<string, unknown> | null {
    try {
      const v: unknown = JSON.parse(req.body || "null");
      return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
    } catch {
      return null;
    }
  }

  api.handle = async (req) => {
    const path = req.url.pathname;
    const route = `${req.method} ${path}`;

    if (route === "GET /healthz") return { status: 204 };

    // The signature covers the raw body, so it is checked before any parsing.
    if (route === "POST /webhooks/ogauth") {
      try {
        const event = await verifyWebhook(o.webhookSecret, req.headers.get("Og-Auth-Signature"), req.body);
        activity.record({ id: event.id, type: event.type, created_at: event.created_at });
        req.note("verifyWebhook checked the HMAC-SHA256 signature over the raw body and the timestamp (5-minute window) before recording the event.");
        o.onChange();
        return { status: 204 };
      } catch (err) {
        if (err instanceof OgAuthWebhookError) return problem(400, "invalid_signature", "The webhook signature is missing, wrong or too old.");
        throw err;
      }
    }

    if (path.startsWith("/api/") && req.body && jsonBody(req) === null) return problem(400, "invalid_request", "The body isn't valid JSON.");

    if (route === "GET /api/me") {
      const c = await user(req);
      if (isResponse(c)) return c;
      return ok(200, {
        user_id: c.sub,
        session_id: c.sid,
        org_id: c.orgId ?? null,
        roles: c.roles,
        permissions: c.permissions,
        mfa: c.amr.includes("mfa"),
        auth_time: c.authTime,
        expires_at: c.exp,
      });
    }

    if (route === "GET /api/tasks") {
      const c = await tasksWith(req, "tasks:read");
      if (isResponse(c)) return c;
      return ok(200, { tasks: tasks.list(c.orgId ?? "") });
    }

    if (route === "POST /api/tasks") {
      const c = await tasksWith(req, "tasks:write");
      if (isResponse(c)) return c;
      const title = jsonBody(req)?.["title"];
      const trimmed = typeof title === "string" ? title.trim() : "";
      if (trimmed.length < 1 || trimmed.length > 200) return problem(400, "invalid_request", "Give the task a title of 1 to 200 characters.");
      const task = tasks.add(c.orgId ?? "", trimmed, c.sub);
      o.onChange();
      return ok(201, task);
    }

    // Before /api/tasks/:id so "export" is never taken for an ID. Step-up:
    // the permission, a second factor in this session, and a recent sign-in.
    if (route === "POST /api/tasks/export") {
      const c = await tasksWith(req, "tasks:export", requireMFA(), requireRecentAuth(RECENT_AUTH_SECONDS));
      if (isResponse(c)) return c;
      const orgId = c.orgId ?? "";
      api.exports++;
      o.onChange();
      return ok(200, { exported_at: Math.floor(Date.now() / 1000), org_id: orgId, tasks: tasks.list(orgId) });
    }

    const task = /^\/api\/tasks\/([^/]+)$/.exec(path);
    if (task && req.method === "PATCH") {
      const c = await tasksWith(req, "tasks:write");
      if (isResponse(c)) return c;
      const done = jsonBody(req)?.["done"];
      if (typeof done !== "boolean") return problem(400, "invalid_request", "Send `done` as true or false.");
      const t = tasks.setDone(c.orgId ?? "", decodeURIComponent(task[1] ?? ""), done);
      if (!t) return problem(404, "not_found", "There's no such task in this organization.");
      o.onChange();
      return ok(200, t);
    }
    if (task && req.method === "DELETE") {
      const c = await tasksWith(req, "tasks:delete");
      if (isResponse(c)) return c;
      if (!tasks.remove(c.orgId ?? "", decodeURIComponent(task[1] ?? ""))) return problem(404, "not_found", "There's no such task in this organization.");
      o.onChange();
      return { status: 204 };
    }

    // Signs the caller out everywhere through the Admin API. The verifier is
    // strict, so even this request's token stops working within seconds.
    if (route === "POST /api/sessions/revoke-all") {
      const c = await user(req);
      if (isResponse(c)) return c;
      try {
        await admin.sessions.revokeAllForUser(c.sub);
      } catch (err) {
        if (err instanceof OgAuthAdminError) return problem(502, "upstream_error", "Og-Auth refused to sign you out. Check the API key's scopes.");
        throw err;
      }
      req.note("The API called AdminClient.sessions.revokeAllForUser. Og-Auth publishes user_revoked on the revocation stream, which the strict verifier is following.");
      return { status: 204 };
    }

    if (route === "GET /api/activity") {
      const c = await user(req);
      if (isResponse(c)) return c;
      return ok(200, { events: activity.latest() });
    }

    if (route === "GET /internal/summary") {
      const c = await machine(req, requireScope("tasks:report"));
      if (isResponse(c)) return c;
      return ok(200, { generated_at: Math.floor(Date.now() / 1000), organizations: tasks.summary() });
    }

    return problem(404, "not_found", "There's no such route.");
  };

  return api;
}
