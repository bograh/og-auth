/**
 * Wires the sandbox together: one network, the simulated Og-Auth, the Tasks
 * API (real @og-auth/node) and the worker, plus the operator actions that
 * stand in for `examples/setup.mjs grant`.
 */

import { AdminClient } from "@og-auth/node";

import { setPlainFetch } from "../api";
import { API_ORIGIN, Emitter, Network, OGAUTH_ORIGIN } from "./net";
import { SimulatedOgAuth } from "./og-auth";
import { createTasksApi, type TasksApi } from "./tasks-api";
import { TasksWorker } from "./worker";

export interface Sandbox {
  net: Network;
  og: SimulatedOgAuth;
  api: TasksApi;
  worker: TasksWorker;
  /** Fires when anything the sandbox UI shows changes. */
  changes: Emitter;
  /** Set when a replayed, revoked token was refused, for the guide. */
  replay: { status: number; code: string; at: number } | null;
  /** setup.mjs grant, through the real AdminClient with the operator's key. */
  setRole: (userId: string, role: "tasks:admin" | "tasks:member" | null) => Promise<void>;
}

/** The app's address without any og_* parameters: where emailed links point. */
function appUrl(): string {
  const u = new URL(window.location.href);
  for (const p of ["og_action", "og_token", "og_error", "og_prompt"]) u.searchParams.delete(p);
  u.hash = "";
  return u.toString();
}

export async function createSandbox(): Promise<Sandbox> {
  const net = new Network();
  const changes = new Emitter();
  const og = await SimulatedOgAuth.create({ appUrl, allowedOrigins: [net.pageOrigin], deliver: net.fetchFor("ogauth") });
  net.route(OGAUTH_ORIGIN, "ogauth", og.handle);

  // The API's routes exist before its verifiers load keys; until then it isn't up.
  let api: TasksApi | null = null;
  net.route(API_ORIGIN, "api", async (req) => (api ? api.handle(req) : { status: 503, json: { status: 503, code: "starting", detail: "The API is starting." } }));
  api = await createTasksApi({
    issuer: og.issuer,
    appId: og.appId,
    apiKey: og.apiKey,
    webhookSecret: og.webhookSecret,
    m2mAudience: og.machine.audience,
    fetch: net.fetchFor("api"),
    jwksFetches: () => net.count("api", "/.well-known/jwks.json"),
    onChange: () => changes.emit(),
  });

  const worker = new TasksWorker(
    { issuer: og.issuer, clientId: og.machine.clientId, clientSecret: og.machine.secret, api: API_ORIGIN, scopes: ["tasks:report"] },
    net.fetchFor("worker"),
    () => changes.emit(),
  );
  // The app's health check goes through the sandbox network too.
  setPlainFetch(net.fetchFor("browser"));

  const operator = new AdminClient({ issuer: og.issuer, apiKey: og.operatorKey, fetch: net.fetchFor("cli"), retries: 0 });
  og.changes.subscribe(() => changes.emit());
  net.changes.subscribe(() => changes.emit());

  const sandbox: Sandbox = {
    net,
    og,
    api,
    worker,
    changes,
    replay: null,
    setRole: async (userId, role) => {
      if (role) await operator.orgs.setMember(og.acme.id, userId, role);
      else await operator.orgs.removeMember(og.acme.id, userId);
    },
  };
  return sandbox;
}
