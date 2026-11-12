import { createOgAuth } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { OgAuthProvider } from "@og-auth/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test } from "vitest";

import { App } from "./App";
import { setProject } from "./project";

const DEFAULT_PROJECT = { id: "00000000-0000-0000-0000-000000000001", slug: "default", name: "Default", created_at: "2026-11-01T10:00:00Z", updated_at: "2026-11-01T10:00:00Z" };

interface Ws {
  id: string;
  slug: string;
  name: string;
  plan: string;
  created_at: string;
  suspended_at?: string | null;
  suspended_reason?: string | null;
  members: number;
  projects: number;
}

/** The fake auth server with the Admin API the platform console uses. */
class FakePlatform extends FakeOgAuth {
  selfServe = true;
  role = "owner";
  access: "ok" | "workspace_suspended" = "ok";
  member = false; // a workspace member rather than a deployment operator
  sent: { method: string; path: string; body: unknown }[] = [];
  workspaces: Ws[] = [
    { id: "ws-1", slug: "acme", name: "Acme", plan: "free", created_at: "2026-11-10T10:00:00Z", members: 2, projects: 1 },
    { id: "ws-2", slug: "globex", name: "Globex", plan: "pro", created_at: "2026-11-11T10:00:00Z", suspended_at: "2026-11-12T09:00:00Z", suspended_reason: "Unpaid", members: 1, projects: 3 },
  ];

  constructor() {
    super();
    const auth = this.fetch;
    this.fetch = (input, init = {}) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname === "/v1/platform") return Promise.resolve(new Response(JSON.stringify({ self_serve: this.selfServe }), { status: 200 }));
      if (url.pathname.startsWith("/v1/admin/")) return Promise.resolve(this.admin(url, init));
      return auth(input, init);
    };
  }

  private admin(url: URL, init: RequestInit): Response {
    const method = init.method ?? "GET";
    const path = url.pathname.replace("/v1/admin", "");
    const body = typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
    this.sent.push({ method, path: path + url.search, body });
    const json = (status: number, b: unknown) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
    if (this.access === "workspace_suspended") return json(403, { status: 403, code: "workspace_suspended", detail: "This workspace is suspended." });
    const ws = (id: string) => this.workspaces.find((w) => w.id === id);
    let m: RegExpMatchArray | null;

    if (path === "/apps") return json(200, { data: [] });
    if (path === "/projects") return json(200, { data: [DEFAULT_PROJECT] });
    if (path === "/users") return json(200, { data: [], next_cursor: null });
    if (path === "/me") {
      return json(200, {
        actor_type: "admin", actor_id: "op-1", role: this.member ? "owner" : this.role, scopes: ["users:read", "apps:read", "audit:read"], project: DEFAULT_PROJECT,
        can_manage_projects: !this.member && (this.role === "owner" || this.role === "admin"),
        ...(this.member ? { workspace: { id: "ws-1", slug: "acme", name: "Acme", plan: "free", role: "owner", created_at: "2026-11-10T10:00:00Z" } } : {}),
      });
    }
    if (path === "/platform/overview") {
      return json(200, {
        workspaces: 2, suspended: 1, by_plan: { free: 1, pro: 1, enterprise: 0 }, accounts: 5, monthly_active_users: 1234,
        new_workspaces: Array.from({ length: 30 }, (_, i) => ({ day: new Date(Date.UTC(2026, 9, 14 + i)).toISOString().slice(0, 10), count: i === 29 ? 2 : 0 })),
        top_workspaces: [
          { id: "ws-2", slug: "globex", name: "Globex", plan: "pro", suspended_at: "2026-11-12T09:00:00Z", monthly_active_users: 1200 },
          { id: "ws-1", slug: "acme", name: "Acme", plan: "free", monthly_active_users: 34 },
        ],
      });
    }
    if (path === "/workspaces" && method === "GET") {
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const suspended = url.searchParams.get("suspended");
      return json(200, {
        data: this.workspaces.filter((w) => (!q || w.name.toLowerCase().includes(q) || w.slug.includes(q)) && (suspended === null || String(!!w.suspended_at) === suspended)),
      });
    }
    if ((m = path.match(/^\/workspaces\/([^/]+)$/))) {
      const w = ws(m[1] ?? "");
      if (!w) return json(404, { status: 404, code: "not_found" });
      if (method === "PATCH") {
        w.plan = (body as { plan: string }).plan;
        return json(200, w);
      }
      if (method === "DELETE") {
        if (url.searchParams.get("confirm") !== w.slug) return json(422, { status: 422, code: "confirmation_mismatch", detail: "Type the workspace's slug to confirm." });
        this.workspaces = this.workspaces.filter((x) => x !== w);
        return new Response(null, { status: 204 });
      }
      return json(200, {
        workspace: { id: w.id, slug: w.slug, name: w.name, plan: w.plan, created_at: w.created_at, suspended_at: w.suspended_at ?? null, suspended_reason: w.suspended_reason ?? null },
        plan: { name: w.plan, projects: 2, members: 3, monthly_active_users: 10000, development_users: 100 },
        usage: { projects: 1, members: 2, monthly_active_users: 34 },
        members: [{ user_id: "u-1", email: "kwame@acme.test", display_name: "Kwame", role: "owner", joined_at: "2026-11-10T10:00:00Z" }],
        invites: [{ id: "inv-1", email: "esi@acme.test", role: "member", created_at: "2026-11-11T10:00:00Z", expires_at: "2026-11-18T10:00:00Z" }],
        projects: [{ id: "p-1", name: "Shop", created_at: "2026-11-10T10:00:00Z", production: { id: "p-1", slug: "shop", users: 40 }, development: { id: "p-2", slug: "shop-dev", users: 3 }, monthly_active_users: 34 }],
      });
    }
    if ((m = path.match(/^\/workspaces\/([^/]+)\/(suspend|unsuspend)$/))) {
      const w = ws(m[1] ?? "");
      if (!w) return json(404, { status: 404, code: "not_found" });
      if (m[2] === "suspend") {
        w.suspended_at = "2026-11-12T12:00:00Z";
        w.suspended_reason = (body as { reason: string }).reason;
      } else {
        w.suspended_at = null;
        w.suspended_reason = null;
      }
      return json(200, w);
    }
    if (path === "/platform/accounts") {
      const q = url.searchParams.get("q") ?? "";
      const all = [
        { id: "a-1", email: "kwame@acme.test", display_name: "Kwame", status: "active", email_verified: true, created_at: "2026-11-10T10:00:00Z", operator_role: null, operator_restricted: false, workspaces: [{ id: "ws-1", slug: "acme", name: "Acme", plan: "free", role: "owner", suspended_at: null }] },
        { id: "a-2", email: "ops@deploy.test", display_name: null, status: "active", email_verified: true, created_at: "2026-11-01T10:00:00Z", operator_role: "owner", operator_restricted: false, workspaces: [] },
      ];
      return json(200, { data: all.filter((a) => a.email.startsWith(q)) });
    }
    return json(404, { status: 404, code: "not_found" });
  }
}

let server: FakePlatform;

beforeEach(() => {
  server = new FakePlatform();
  server.cookie = true;
  window.location.hash = "";
  setProject("");
});

function renderApp(hash = "") {
  window.location.hash = hash;
  const client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: (i, init) => server.fetch(i, init) });
  render(
    <OgAuthProvider client={client}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <App />
      </QueryClientProvider>
    </OgAuthProvider>,
  );
}

test("the deployment's operators get a Platform section; Workspaces moved out of Project", async () => {
  renderApp();
  const nav = await screen.findByRole("navigation", { name: "Main" });
  for (const name of ["Overview", "Workspaces", "Accounts"]) expect(within(nav).getByRole("link", { name })).toBeInTheDocument();
  expect(within(nav).getByText("Platform")).toBeInTheDocument();
  expect(within(nav).getAllByRole("link", { name: "Workspaces" })).toHaveLength(1);
  expect(within(nav).getByRole("link", { name: "Workspaces" })).toHaveAttribute("href", "#/workspaces");
});

test("workspace members and self-hosted deployments see no Platform section", async () => {
  server.member = true;
  renderApp();
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(within(nav).queryByText("Platform")).not.toBeInTheDocument();
  expect(within(nav).queryByRole("link", { name: "Accounts" })).not.toBeInTheDocument();
});

test("without hosted mode there is no Platform section", async () => {
  server.selfServe = false;
  renderApp();
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(within(nav).queryByText("Platform")).not.toBeInTheDocument();
});

test("overview: totals, plan mix and the most active workspaces", async () => {
  renderApp("#/platform");
  expect(await screen.findByRole("heading", { name: "Platform" })).toBeInTheDocument();
  expect(await screen.findByText("1,234")).toBeInTheDocument();
  expect(screen.getByText("1 suspended")).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "New workspaces, 2 over 30 days" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "Free: 1, Pro: 1, Enterprise: 0" })).toBeInTheDocument();
  const top = screen.getByRole("table", { name: "Most active workspaces" });
  expect(within(top).getByRole("link", { name: "Globex" })).toHaveAttribute("href", "#/workspaces/ws-2");
  expect(within(top).getByText("Suspended")).toBeInTheDocument();
});

test("workspaces: search, filter on suspension and change a plan", async () => {
  renderApp("#/workspaces");
  const user = userEvent.setup();
  const table = await screen.findByRole("table", { name: "Workspaces" });
  expect(within(table).getAllByRole("row")).toHaveLength(3);
  expect(within(table).getByText("Suspended")).toBeInTheDocument();

  await user.type(screen.getByRole("searchbox", { name: "Search workspaces" }), "glob");
  await expect.poll(() => server.sent.some((c) => c.path === "/workspaces?q=glob")).toBe(true);
  await expect.poll(() => within(screen.getByRole("table", { name: "Workspaces" })).getAllByRole("row").length).toBe(2);
  await user.clear(screen.getByRole("searchbox", { name: "Search workspaces" }));

  await user.selectOptions(screen.getByRole("combobox", { name: "Status" }), "Active");
  await expect.poll(() => server.sent.some((c) => c.path === "/workspaces?suspended=false")).toBe(true);
  await user.selectOptions(await screen.findByRole("combobox", { name: "Plan of Acme" }), "Enterprise");
  await expect.poll(() => server.sent.find((c) => c.method === "PATCH")).toEqual({ method: "PATCH", path: "/workspaces/ws-1", body: { plan: "enterprise" } });
});

test("workspace detail: members, projects, suspend with a reason and lift it", async () => {
  renderApp("#/workspaces/ws-1");
  const user = userEvent.setup();
  expect(await screen.findByRole("heading", { name: "Acme" })).toBeInTheDocument();
  expect(within(screen.getByRole("table", { name: "Members" })).getByText("kwame@acme.test")).toBeInTheDocument();
  expect(within(screen.getByRole("table", { name: "Members" })).getByText("esi@acme.test")).toBeInTheDocument();
  const projects = screen.getByRole("table", { name: "Projects" });
  expect(within(projects).getByText("shop-dev")).toBeInTheDocument();
  expect(within(projects).getByText("3 of 100 users")).toBeInTheDocument();
  expect(screen.getByRole("meter", { name: "Monthly active users" })).toHaveAttribute("aria-valuenow", "34");

  await user.click(screen.getByRole("button", { name: "Suspend" }));
  const dialog = screen.getByRole("dialog", { name: "Suspend Acme" });
  expect(within(dialog).getByRole("button", { name: "Suspend workspace" })).toBeDisabled();
  await user.type(within(dialog).getByLabelText("Reason"), "Abuse report #42");
  await user.click(within(dialog).getByRole("button", { name: "Suspend workspace" }));
  await expect.poll(() => server.sent.find((c) => c.path.endsWith("/suspend"))?.body).toEqual({ reason: "Abuse report #42" });
  expect(await screen.findByText("Reason: Abuse report #42")).toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Lift suspension" }));
  await expect.poll(() => server.sent.some((c) => c.method === "POST" && c.path === "/workspaces/ws-1/unsuspend")).toBe(true);
  expect(await screen.findByRole("button", { name: "Suspend" })).toBeInTheDocument();
});

test("deleting a workspace takes its slug, and only owners see the button", async () => {
  renderApp("#/workspaces/ws-1");
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Delete" }));
  const dialog = screen.getByRole("dialog", { name: "Delete Acme" });
  const go = within(dialog).getByRole("button", { name: "Delete workspace" });
  await user.type(within(dialog).getByLabelText("Type acme to confirm"), "acm");
  expect(go).toBeDisabled();
  await user.type(within(dialog).getByLabelText("Type acme to confirm"), "e");
  await user.click(go);
  await expect.poll(() => server.sent.find((c) => c.method === "DELETE")?.path).toBe("/workspaces/ws-1?confirm=acme");
  await expect.poll(() => window.location.hash).toBe("#/workspaces");
});

test("deployment admins (not owners) can't delete workspaces", async () => {
  server.role = "admin";
  renderApp("#/workspaces/ws-1");
  expect(await screen.findByRole("button", { name: "Suspend" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
});

test("accounts: search by email, with workspaces and operator roles", async () => {
  renderApp("#/accounts");
  const user = userEvent.setup();
  const table = await screen.findByRole("table", { name: "Accounts" });
  expect(within(table).getByText("Operator · Owner")).toBeInTheDocument();
  expect(within(table).getByRole("link", { name: "Acme" })).toHaveAttribute("href", "#/workspaces/ws-1");
  await user.type(screen.getByRole("searchbox", { name: "Search accounts" }), "kw");
  await expect.poll(() => server.sent.some((c) => c.path === "/platform/accounts?q=kw")).toBe(true);
  await expect.poll(() => screen.queryByText("ops@deploy.test")).toBeNull();
});

test("a member of a suspended workspace is told so", async () => {
  server.access = "workspace_suspended";
  renderApp();
  expect(await screen.findByRole("heading", { name: "This workspace is suspended" })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
});
