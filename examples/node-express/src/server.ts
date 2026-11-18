import { STATUS_CODES } from "node:http";

import {
  type AdminClient,
  type AuthFailure,
  type Check,
  type Claims,
  expressAuth,
  OgAuthAdminError,
  OgAuthWebhookError,
  requireMFA,
  requirePermission,
  requireRecentAuth,
  requireScope,
  type Verifier,
  verifyWebhook,
} from "@og-auth/node";
import express, { type ErrorRequestHandler, type Request, type RequestHandler, type Response } from "express";

import { ActivityLog, TaskStore } from "./store.ts";

// expressAuth puts the verified claims on req.ogauth. Express's types can
// only be extended through their global namespace.
declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      ogauth?: Claims;
    }
  }
}

export interface AppOptions {
  /** Verifies users' tokens: audience is the Acme Tasks app ID. */
  users: Verifier;
  /** Verifies machine tokens: audience is OGAUTH_M2M_AUDIENCE, acceptMachineTokens on. */
  machines: Verifier;
  /** Set when OGAUTH_API_KEY is: turns on POST /api/sessions/revoke-all. */
  admin?: AdminClient | undefined;
  /** Set when OGAUTH_WEBHOOK_SECRET is: turns on POST /webhooks/ogauth. */
  webhookSecret?: string | undefined;
  /** The React app's origin, allowed by CORS. */
  webOrigin: string;
  tasks?: TaskStore;
  activity?: ActivityLog;
}

/** Step-up window for the export: authentication within 5 minutes. */
const RECENT_AUTH_SECONDS = 5 * 60;

/** Answers with application/problem+json, the shape the SDK's middleware uses. */
function problem(res: Response, status: number, code: string, detail: string): void {
  res
    .status(status)
    .set("Cache-Control", "no-store")
    .type("application/problem+json")
    .send(JSON.stringify({ type: `https://og-auth.dev/problems/${code}`, title: STATUS_CODES[status], status, code, detail }));
}

/**
 * Tasks belong to the active organization, so a token without one (personal
 * mode) can't touch them. Its token has no permissions either, so
 * requirePermission would refuse it too; this check just explains why.
 */
const requireOrganization: Check = (c) =>
  c.orgId ? null : { status: 403, code: "insufficient_permission", detail: "Choose an organization: tasks belong to one.", headers: {} };

/**
 * A verifier with acceptMachineTokens still accepts users' tokens (for an
 * API serving both). /internal/* is for services only, so refuse a token
 * that carries a session rather than a client.
 */
const requireMachine: Check = (c): AuthFailure | null =>
  c.clientId ? null : { status: 401, code: "invalid_token", detail: "This route takes a machine token.", headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' } };

/** The claims expressAuth verified. Only call it behind expressAuth. */
function claimsOf(req: Request): Claims {
  if (!req.ogauth) throw new Error("route is missing expressAuth");
  return req.ogauth;
}

/** The organization of a request that passed requireOrganization. */
function orgOf(req: Request): string {
  return claimsOf(req).orgId ?? "";
}

/** Builds the Acme Tasks API (examples/tasks-api.md). Verifiers and clients are injected so tests can use fakes. */
export function createApp(opts: AppOptions): express.Express {
  const tasks = opts.tasks ?? new TaskStore();
  const activity = opts.activity ?? new ActivityLog();
  const app = express();
  app.disable("x-powered-by");

  // One verifier per kind of caller: a user's token can't reach /internal
  // and a machine's can't reach /api, whatever scopes it carries.
  // Typed as Express handlers so routes keep Express's own req/res types.
  const user = (...checks: Check[]): RequestHandler => expressAuth(opts.users, ...checks);
  const machine = (...checks: Check[]): RequestHandler => expressAuth(opts.machines, requireMachine, ...checks);
  const tasksWith = (permission: string, ...checks: Check[]) => user(requireOrganization, requirePermission(permission), ...checks);

  // CORS for the React app. Bearer tokens, not cookies, so no credentials.
  app.use((req, res, next) => {
    res.vary("Origin");
    if (req.headers.origin !== opts.webOrigin) return next();
    res.set("Access-Control-Allow-Origin", opts.webOrigin);
    if (req.method !== "OPTIONS") return next();
    res
      .set({ "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE", "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Max-Age": "600" })
      .status(204)
      .end();
  });

  app.get("/healthz", (_req, res) => void res.status(204).end());

  // The webhook needs the body exactly as sent: the signature covers the
  // raw bytes, so it is read as text before any JSON parsing.
  app.post("/webhooks/ogauth", express.text({ type: () => true, limit: "1mb" }), async (req, res) => {
    if (!opts.webhookSecret) return problem(res, 503, "not_configured", "Set OGAUTH_WEBHOOK_SECRET to receive webhooks.");
    try {
      const event = await verifyWebhook(opts.webhookSecret, req.get("Og-Auth-Signature"), typeof req.body === "string" ? req.body : "");
      activity.record({ id: event.id, type: event.type, created_at: event.created_at });
      res.status(204).end();
    } catch (err) {
      if (err instanceof OgAuthWebhookError) return problem(res, 400, "invalid_signature", "The webhook signature is missing, wrong or too old.");
      throw err;
    }
  });

  app.use("/api", express.json({ limit: "16kb" }));

  app.get("/api/me", user(), (req, res) => {
    const c = claimsOf(req);
    res.json({
      user_id: c.sub,
      session_id: c.sid,
      org_id: c.orgId ?? null,
      roles: c.roles,
      permissions: c.permissions,
      mfa: c.amr.includes("mfa"),
      auth_time: c.authTime,
      expires_at: c.exp,
    });
  });

  app.get("/api/tasks", tasksWith("tasks:read"), (req, res) => {
    res.json({ tasks: tasks.list(orgOf(req)) });
  });

  app.post("/api/tasks", tasksWith("tasks:write"), (req, res) => {
    const title: unknown = req.body?.title;
    const trimmed = typeof title === "string" ? title.trim() : "";
    if (trimmed.length < 1 || trimmed.length > 200) return problem(res, 400, "invalid_request", "Give the task a title of 1 to 200 characters.");
    res.status(201).json(tasks.add(orgOf(req), trimmed, claimsOf(req).sub));
  });

  // Registered before /api/tasks/:id so "export" is never taken for an ID.
  // Step-up: the permission, a second factor in this session, and a
  // sign-in within the last 5 minutes. Each check answers with its own code
  // so the app knows what to ask the user for.
  app.post("/api/tasks/export", tasksWith("tasks:export", requireMFA(), requireRecentAuth(RECENT_AUTH_SECONDS)), (req, res) => {
    const orgId = orgOf(req);
    res.json({ exported_at: Math.floor(Date.now() / 1000), org_id: orgId, tasks: tasks.list(orgId) });
  });

  app.patch("/api/tasks/:id", tasksWith("tasks:write"), (req, res) => {
    const done: unknown = req.body?.done;
    if (typeof done !== "boolean") return problem(res, 400, "invalid_request", "Send `done` as true or false.");
    const task = tasks.setDone(orgOf(req), String(req.params["id"]), done);
    if (!task) return problem(res, 404, "not_found", "There's no such task in this organization.");
    res.json(task);
  });

  app.delete("/api/tasks/:id", tasksWith("tasks:delete"), (req, res) => {
    if (!tasks.remove(orgOf(req), String(req.params["id"]))) return problem(res, 404, "not_found", "There's no such task in this organization.");
    res.status(204).end();
  });

  // Signs the caller out of every device through the Admin API. The
  // verifier is strict when an API key is set, so even this request's
  // token stops working within seconds.
  app.post("/api/sessions/revoke-all", user(), async (req, res) => {
    if (!opts.admin) return problem(res, 503, "not_configured", "Set OGAUTH_API_KEY to sign users out everywhere.");
    try {
      await opts.admin.sessions.revokeAllForUser(claimsOf(req).sub);
    } catch (err) {
      if (err instanceof OgAuthAdminError) {
        console.error(`revoke-all: Og-Auth answered ${err.status} ${err.code}`);
        return problem(res, 502, "upstream_error", "Og-Auth refused to sign you out. Check the API key's scopes.");
      }
      throw err;
    }
    res.status(204).end();
  });

  app.get("/api/activity", user(), (_req, res) => {
    res.json({ events: activity.latest() });
  });

  app.get("/internal/summary", machine(requireScope("tasks:report")), (_req, res) => {
    res.json({ generated_at: Math.floor(Date.now() / 1000), organizations: tasks.summary() });
  });

  app.use((_req, res) => problem(res, 404, "not_found", "There's no such route."));

  // Body-parser errors (bad JSON, too large) carry a 4xx status. Express
  // recognises an error handler by its four parameters, so _next stays.
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const onError: ErrorRequestHandler = (err: { status?: number; type?: string }, _req, res, _next) => {
    if (typeof err.status === "number" && err.status >= 400 && err.status < 500) {
      return problem(res, 400, "invalid_request", err.type === "entity.parse.failed" ? "The body isn't valid JSON." : "The request body can't be read.");
    }
    console.error(err);
    problem(res, 500, "internal_error", "Something went wrong on our side.");
  };
  app.use(onError);

  return app;
}
