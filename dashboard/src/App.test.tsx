import { createOgAuth } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { OgAuthProvider } from "@og-auth/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test } from "vitest";

import { App } from "./App";
import { setProject } from "./project";

/** The fake auth server plus the handful of admin endpoints the dashboard uses. */
class FakeAdmin extends FakeOgAuth {
  access: "ok" | "mfa_required" | "forbidden" = "ok";
  role = "owner";
  scopes = ["users:read", "users:write", "users:actions", "sessions:read", "sessions:write", "apps:read", "audit:read", "orgs:read", "roles:read", "webhooks:read", "templates:read"];
  revoked: string[] = [];
  impersonations: Record<string, unknown>[] = [];
  uploads: { type: string | null; body: string }[] = [];
  settings: Record<string, unknown> = {};
  importPolls = 0;
  apps = [
    { id: "app-spa", name: "Storefront", type: "spa", redirect_uris: ["https://shop.example/callback"], allowed_origins: [] },
    { id: "app-ios", name: "iOS", type: "native", redirect_uris: ["com.example:/cb"], allowed_origins: [] },
  ];
  users = [
    { id: "u-1", email: "ama@example.com", display_name: "Ama", status: "active", mfa_enabled: true, email_verified: true, created_at: "2026-11-01T10:00:00Z", identities: [{ id: "i-1", provider: "password", created_at: "2026-11-01T10:00:00Z" }] },
    { id: "u-2", email: "kofi@example.com", display_name: null, status: "disabled", mfa_enabled: false, email_verified: true, created_at: "2026-11-02T10:00:00Z" },
  ];
  projects: { id: string; slug: string; name: string; created_at: string; updated_at: string; environment?: string; workspace_id?: string; production_id?: string }[] = [
    { id: "00000000-0000-0000-0000-000000000001", slug: "default", name: "Default", created_at: "2026-11-01T10:00:00Z", updated_at: "2026-11-01T10:00:00Z" },
  ];
  // Users per project ID; the default project's are `users`.
  projectUsers: Record<string, { id: string; email: string; display_name: null; status: string; mfa_enabled: boolean; email_verified: boolean; created_at: string }[]> = {};
  selfServe = false;
  workspace: { id: string; slug: string; name: string; plan: string; role: string; created_at: string } | null = null;
  billing = { enabled: false, status: null as string | null, current_period_end: null as string | null, cancel_at_period_end: false, can_upgrade: false, can_manage: false };
  // Plans the fake reports on successive GET /workspace calls; the last repeats.
  plans: string[] = [];
  workspaceReads = 0;
  sessions = [{ id: "s-1", device_label: "Chrome on macOS", ip: "203.0.113.7", amr: ["pwd", "mfa"], last_active_at: new Date().toISOString(), created_at: "2026-11-09T10:00:00Z" }];

  constructor() {
    super();
    const auth = this.fetch; // the base fake's handler, bound to this instance
    this.fetch = (input, init = {}) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (url.pathname === "/v1/platform") return Promise.resolve(new Response(JSON.stringify({ self_serve: this.selfServe }), { status: 200 }));
      if (url.pathname === "/v1/me/workspaces" && init.method === "POST") {
        const { name } = JSON.parse(String(init.body)) as { name: string };
        this.workspace = { id: "ws-1", slug: "acme", name, plan: "free", role: "owner", created_at: "2026-11-12T10:00:00Z" };
        this.access = "ok";
        return Promise.resolve(new Response(JSON.stringify(this.workspace), { status: 201 }));
      }
      return url.pathname.startsWith("/v1/admin/") ? this.admin(url, init) : auth(input, init);
    };
  }

  private admin(url: URL, init: RequestInit): Promise<Response> {
    return Promise.resolve(this.handleAdmin(url, init));
  }

  private handleAdmin(url: URL, init: RequestInit): Response {
    this.calls.push({ method: init.method ?? "GET", path: url.pathname + url.search, headers: new Headers(init.headers), body: undefined, credentials: init.credentials });
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    if (this.access === "mfa_required") return json(403, { status: 403, code: "mfa_required", detail: "Set up two-step verification." });
    if (this.access === "forbidden") return json(403, { status: 403, code: "forbidden", detail: "You don't have permission to do this." });
    const path = url.pathname.replace("/v1/admin", "");
    const method = init.method ?? "GET";
    const project = new Headers(init.headers).get("Og-Auth-Project") ?? "";
    if (method === "GET" && path === "/projects") return json(200, { data: this.projects });
    const current = this.projects.find((p) => p.id === project) ?? this.projects[0];
    if (method === "GET" && path === "/apps") return json(200, { data: this.apps });
    if (method === "GET" && path === "/analytics") {
      const app = url.searchParams.get("app_id");
      return json(200, {
        tz: url.searchParams.get("tz"),
        days: [{ date: "2026-11-10", sign_ups: app ? 1 : 3, sign_ins: app ? 2 : 5, failed_sign_ins: 0 }, { date: "2026-11-11", sign_ups: 1, sign_ins: 4, failed_sign_ins: 1 }],
        cohorts: [{ week: "2026-11-02", users: 4, active: [4, 1] }, { week: "2026-11-09", users: 0, active: [0] }],
        totals: { users: 9, mfa_users: 3, mfa_adoption: 1 / 3, active_sessions: 6, monthly_active_users: 7 },
      });
    }
    if (path === "/project-settings") {
      if (method === "PUT") this.settings = JSON.parse(String(init.body)) as Record<string, unknown>;
      const defaults = { email_from: "Og-Auth <no-reply@example.com>", password_min_length: 10, access_ttl: 600, refresh_ttl: 2592000, session_absolute_ttl: 7776000, session_idle_ttl: 1209600, new_device_alerts: true, auto_link_verified_email: true, webauthn_rp_id: "auth.example.com", max_sessions: null, session_limit_policy: "evict_oldest" };
      return json(200, { overrides: this.settings, effective: { ...defaults, ...this.settings }, defaults });
    }
    if (method === "POST" && path === "/user-imports") {
      this.uploads.push({ type: new Headers(init.headers).get("Content-Type"), body: "" });
      const blob = init.body as Blob;
      void blob.text().then((t) => (this.uploads[this.uploads.length - 1]!.body = t));
      return json(202, { id: "imp-1", status: "queued", format: "csv", total: 3, processed: 0, created: 0, skipped: 0, failed: 0, errors: [] });
    }
    if (method === "GET" && path === "/user-imports/imp-1") {
      this.importPolls++;
      return this.importPolls < 2
        ? json(200, { id: "imp-1", status: "running", total: 3, processed: 1, created: 1, skipped: 0, failed: 0, errors: [] })
        : json(200, { id: "imp-1", status: "succeeded", total: 3, processed: 3, created: 1, skipped: 1, failed: 1, errors: [{ index: 2, email: "bad", message: "Invalid email address." }] });
    }
    if (method === "POST" && path === "/users/u-1/impersonate") {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      this.impersonations.push(body);
      this.sessions.push({ id: "s-imp", device_label: "Support session", ip: "203.0.113.9", amr: ["imp"], last_active_at: new Date().toISOString(), created_at: "2026-11-09T11:00:00Z" });
      return json(200, {
        access_token: "at_x", refresh_token: "rt_x", expires_in: 900, session_id: "s-imp", session_expires_at: "2026-11-09T11:15:00Z",
        ...(body["redirect_uri"] ? { handoff_url: "https://auth.example/v1/support/handoff?token=one-time" } : {}),
      });
    }
    if (method === "DELETE" && path === "/sessions/s-imp") {
      this.revoked.push("s-imp");
      return new Response(null, { status: 204 });
    }
    if (method === "GET" && path === "/me") {
      return json(200, {
        actor_type: "admin", actor_id: "op-1", role: this.workspace?.role ?? this.role, scopes: this.scopes, project: current,
        can_manage_projects: !this.workspace && this.role === "owner", ...(this.workspace ? { workspace: this.workspace } : {}),
      });
    }
    if (method === "GET" && path === "/workspace" && this.workspace) {
      const plan = this.plans[Math.min(this.workspaceReads++, this.plans.length - 1)] ?? this.workspace.plan;
      return json(200, {
        workspace: { ...this.workspace, plan }, role: this.workspace.role,
        plan: { name: plan, projects: 2, members: 3, monthly_active_users: 10000, development_users: 100 },
        usage: { projects: 1, members: 1, monthly_active_users: 0, by_project: [] },
        billing: plan === "pro" ? { ...this.billing, can_upgrade: false } : this.billing,
      });
    }
    if (method === "GET" && path === "/workspace/members") return json(200, { data: [], invites: [] });
    if (method === "POST" && (path === "/workspace/billing/checkout" || path === "/workspace/billing/portal")) {
      return json(200, { url: "https://checkout.stripe.test/c/pay/cs_test" });
    }
    if (method === "GET" && path === "/users/u-1/roles") return json(200, { data: [] });
    if (method === "GET" && path === "/users") {
      const q = url.searchParams.get("q") ?? "";
      const pool = project ? (this.projectUsers[project] ?? []) : this.users;
      return json(200, { data: pool.filter((u) => u.email.startsWith(q)), next_cursor: null });
    }
    if (method === "GET" && path === "/users/u-1") return json(200, this.users[0]);
    if (method === "GET" && path === "/users/u-1/sessions") return json(200, { data: this.sessions });
    if (method === "DELETE" && path === "/sessions/s-1") {
      this.revoked.push("s-1");
      this.sessions = [];
      return new Response(null, { status: 204 });
    }
    return json(404, { status: 404, code: "not_found" });
  }
}

let server: FakeAdmin;

beforeEach(() => {
  server = new FakeAdmin();
  window.location.hash = "";
  setProject(""); // tests that switch project must not leak it
});

function renderApp() {
  const client = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: (i, init) => server.fetch(i, init) });
  render(
    <OgAuthProvider client={client}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <App />
      </QueryClientProvider>
    </OgAuthProvider>,
  );
}

test("signed-out visitors get the sign-in form, not the dashboard", async () => {
  renderApp();
  expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
  expect(server.calls.some((c) => c.path.startsWith("/v1/admin/"))).toBe(false);
});

test("an operator without two-step verification is walked through setting it up", async () => {
  server.cookie = true;
  server.access = "mfa_required";
  renderApp();
  expect(await screen.findByRole("heading", { name: "Set up two-step verification" })).toBeInTheDocument();
  expect(screen.queryByRole("navigation")).not.toBeInTheDocument();
});

test("a signed-in user who is not an operator is told so, with a way out", async () => {
  server.cookie = true;
  server.access = "forbidden";
  renderApp();
  expect(await screen.findByRole("heading", { name: "This account doesn’t have admin access" })).toBeInTheDocument();
  expect(screen.getByText(/signed in as dana@example.com/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
});

test("in hosted mode, an account without a workspace creates one", async () => {
  server.cookie = true;
  server.selfServe = true;
  server.access = "forbidden";
  server.scopes = ["users:read", "apps:read"];
  server.projects = [
    { id: "p-prod", slug: "acme", name: "Acme", environment: "production", workspace_id: "ws-1", created_at: "2026-11-12T10:00:00Z", updated_at: "2026-11-12T10:00:00Z" },
    { id: "p-dev", slug: "acme-dev", name: "Acme", environment: "development", workspace_id: "ws-1", production_id: "p-prod", created_at: "2026-11-12T10:00:00Z", updated_at: "2026-11-12T10:00:00Z" },
  ];
  renderApp();
  const user = userEvent.setup();
  expect(await screen.findByRole("heading", { name: "Create your workspace" })).toBeInTheDocument();
  await user.type(screen.getByLabelText("Workspace name"), "Acme");
  await user.click(screen.getByRole("button", { name: "Create workspace" }));
  // In: the workspace's name over its project, and no deployment-wide pages.
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(within(nav).queryByRole("link", { name: "Operators" })).not.toBeInTheDocument();
  expect(within(nav).queryByRole("link", { name: "Workspaces" })).not.toBeInTheDocument();
  expect(within(nav).getByRole("link", { name: "Members & plan" })).toBeInTheDocument();
  expect(screen.getAllByText("Acme").length).toBeGreaterThan(0);
});

test("a workspace member switches between production and development", async () => {
  server.cookie = true;
  server.workspace = { id: "ws-1", slug: "acme", name: "Acme Inc.", plan: "free", role: "admin", created_at: "2026-11-12T10:00:00Z" };
  server.projects = [
    { id: "p-prod", slug: "shop", name: "Shop", environment: "production", workspace_id: "ws-1", created_at: "2026-11-12T10:00:00Z", updated_at: "2026-11-12T10:00:00Z" },
    { id: "p-dev", slug: "shop-dev", name: "Shop", environment: "development", workspace_id: "ws-1", production_id: "p-prod", created_at: "2026-11-12T10:00:00Z", updated_at: "2026-11-12T10:00:00Z" },
  ];
  renderApp();
  const user = userEvent.setup();
  const envs = await screen.findByRole("radiogroup", { name: "Environment" });
  expect(within(envs).getByRole("radio", { name: "Production" })).toHaveAttribute("aria-checked", "true");
  expect(screen.queryByRole("note")).not.toBeInTheDocument();
  await user.click(within(envs).getByRole("radio", { name: "Development" }));
  expect(await screen.findByRole("note")).toHaveTextContent("Development environment");
  await expect.poll(() => server.calls.at(-1)?.headers.get("Og-Auth-Project")).toBe("p-dev");
});

test("operators can find a user and revoke one of their sessions", async () => {
  server.cookie = true;
  renderApp();
  const user = userEvent.setup();

  const table = await screen.findByRole("table", { name: "Users" });
  expect(within(table).getAllByRole("row")).toHaveLength(3); // header + 2 users
  expect(within(table).getByText("Disabled")).toBeInTheDocument();

  // Search narrows the list.
  await user.type(screen.getByLabelText("Search"), "ama");
  await expect.poll(() => within(screen.getByRole("table", { name: "Users" })).queryAllByRole("row")).toHaveLength(2);
  expect(screen.queryByText("kofi@example.com")).toBeNull();

  await user.click(screen.getByRole("link", { name: "ama@example.com" }));
  const sessions = await screen.findByRole("table", { name: "Active sessions" });
  expect(within(sessions).getByText("Chrome on macOS")).toBeInTheDocument();
  expect(within(sessions).getByText("203.0.113.7")).toBeInTheDocument();

  // Revoking asks first and names the consequence.
  await user.click(within(sessions).getByRole("button", { name: "Revoke" }));
  const dialog = await screen.findByRole("dialog", { name: "Revoke this session?" });
  expect(dialog).toHaveTextContent("Chrome on macOS will be signed out.");
  expect(server.revoked).toEqual([]);
  await user.click(within(dialog).getByRole("button", { name: "Revoke session" }));
  expect(await screen.findByText("Not signed in on any device.")).toBeInTheDocument();
  expect(server.revoked).toEqual(["s-1"]);
});

test("support starts a session as the user and gets a one-time link for a browser app", async () => {
  server.cookie = true;
  server.scopes = [...server.scopes, "users:impersonate"];
  renderApp();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("link", { name: "ama@example.com" }));
  await user.click(await screen.findByRole("button", { name: "Start support session" }));
  const dialog = await screen.findByRole("dialog", { name: "Sign in as ama@example.com?" });
  // Machine and third-party apps can't be chosen.
  await user.selectOptions(within(dialog).getByLabelText("App"), "Storefront");
  expect(within(dialog).getByLabelText("Open at")).toHaveValue("https://shop.example/callback");
  await user.type(within(dialog).getByLabelText("Reason"), "Ticket 4521");
  await user.click(within(dialog).getByRole("button", { name: "Start session" }));

  const started = await screen.findByRole("dialog", { name: "Support session started" });
  expect(started).toHaveTextContent("private window");
  expect(within(started).getByText("https://auth.example/v1/support/handoff?token=one-time")).toBeInTheDocument();
  expect(started).not.toHaveTextContent("rt_x");
  expect(server.impersonations).toEqual([{ app_id: "app-spa", reason: "Ticket 4521", minutes: 15, redirect_uri: "https://shop.example/callback" }]);

  await user.click(within(started).getByRole("button", { name: "End session now" }));
  await expect.poll(() => server.revoked).toEqual(["s-imp"]);
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("operators import a CSV of users and follow its progress", async () => {
  server.cookie = true;
  renderApp();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Import" }));
  const dialog = await screen.findByRole("dialog", { name: "Import users" });
  const csv = new File(["email\nama@example.com\nkofi@example.com\nbad\n"], "users.csv", { type: "text/csv" });
  await user.upload(within(dialog).getByLabelText("CSV file"), csv);
  await user.click(within(dialog).getByRole("button", { name: "Start import" }));
  expect(await within(dialog).findByText("Import finished.", {}, { timeout: 4000 })).toBeInTheDocument();
  const failed = within(dialog).getByRole("table", { name: "Rows that failed" });
  expect(within(failed).getByText("Invalid email address.")).toBeInTheDocument();
  expect(within(failed).getByText("3")).toBeInTheDocument();
  expect(server.uploads[0]).toEqual({ type: "text/csv", body: "email\nama@example.com\nkofi@example.com\nbad\n" });
});

test("project settings: blank fields keep the deployment's value", async () => {
  server.cookie = true;
  server.scopes = [...server.scopes, "apps:write"];
  window.location.hash = "#/settings";
  renderApp();
  const user = userEvent.setup();
  const min = await screen.findByLabelText("Minimum password length");
  expect(min).toHaveAttribute("placeholder", "10");
  await user.type(min, "14");
  await user.selectOptions(screen.getByLabelText("Email users about sign-ins from new devices"), "Off");
  await user.click(screen.getByRole("button", { name: "Save settings" }));
  await expect.poll(() => server.settings).toEqual({ password_min_length: 14, new_device_alerts: false });
  expect(await screen.findByLabelText("Minimum password length")).toHaveValue(14);
});

test("analytics: pick an app and a time zone, and read the retention table", async () => {
  server.cookie = true;
  window.location.hash = "#/analytics";
  renderApp();
  const user = userEvent.setup();
  expect(await screen.findByText("4 in 2 days")).toBeInTheDocument(); // sign-ups, all apps
  const table = screen.getByRole("table", { name: "Weekly retention cohorts" });
  expect(within(table).getByText("25%")).toHaveAttribute("title", "1 of 4");
  expect(within(table).getByText("–")).toBeInTheDocument(); // an empty cohort
  await user.selectOptions(screen.getByLabelText("App"), server.apps[0]!.id);
  expect(await screen.findByText("2 in 2 days")).toBeInTheDocument();
  await user.selectOptions(screen.getByLabelText("Time zone"), "UTC");
  await expect.poll(() => server.calls.some((c) => c.path.includes("tz=UTC") && c.path.includes(`app_id=${server.apps[0]!.id}`))).toBe(true);
});

test("native apps get tokens instead of a link, and operators without the scope see no button", async () => {
  server.cookie = true;
  server.scopes = [...server.scopes, "users:impersonate"];
  renderApp();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("link", { name: "ama@example.com" }));
  await user.click(await screen.findByRole("button", { name: "Start support session" }));
  const dialog = await screen.findByRole("dialog", { name: "Sign in as ama@example.com?" });
  await user.selectOptions(within(dialog).getByLabelText("App"), "iOS");
  expect(within(dialog).queryByLabelText("Open at")).not.toBeInTheDocument();
  await user.type(within(dialog).getByLabelText("Reason"), "Ticket 9");
  await user.click(within(dialog).getByRole("button", { name: "Start session" }));
  const started = await screen.findByRole("dialog", { name: "Support session started" });
  expect(within(started).getByText("rt_x")).toBeInTheDocument();
  expect(server.impersonations[0]).not.toHaveProperty("redirect_uri");
});

test("a viewer sees read-only navigation and no account actions", async () => {
  server.cookie = true;
  server.role = "viewer";
  server.scopes = ["users:read", "sessions:read", "audit:read"];
  renderApp();
  const nav = await screen.findByRole("navigation", { name: "Main" });
  expect(within(nav).getByRole("link", { name: "Users" })).toBeInTheDocument();
  expect(within(nav).getByRole("link", { name: "Audit log" })).toBeInTheDocument();
  expect(within(nav).queryByRole("link", { name: "Webhooks" })).not.toBeInTheDocument();
  expect(within(nav).queryByRole("link", { name: "Apps" })).not.toBeInTheDocument();
  await userEvent.setup().click(await screen.findByRole("link", { name: "ama@example.com" }));
  await screen.findByRole("heading", { name: "ama@example.com" });
  expect(screen.queryByRole("button", { name: "Disable account" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Delete user" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Start support session" })).not.toBeInTheDocument();
});

test("operators switch projects and see only that project's users", async () => {
  server.cookie = true;
  server.projects.push({ id: "p-acme", slug: "acme", name: "Acme", created_at: "2026-11-10T10:00:00Z", updated_at: "2026-11-10T10:00:00Z" });
  server.projectUsers["p-acme"] = [
    { id: "u-9", email: "zara@acme.test", display_name: null, status: "active", mfa_enabled: false, email_verified: true, created_at: "2026-11-10T10:00:00Z" },
  ];
  renderApp();
  const user = userEvent.setup();

  expect(await screen.findByText("ama@example.com")).toBeInTheDocument();
  await user.selectOptions(await screen.findByRole("combobox", { name: "Project" }), "Acme");
  expect(await screen.findByText("zara@acme.test")).toBeInTheDocument();
  expect(screen.queryByText("ama@example.com")).toBeNull();
  const scoped = server.calls.filter((c) => c.path.startsWith("/v1/admin/users"));
  expect(scoped.at(-1)?.headers.get("Og-Auth-Project")).toBe("p-acme");

  // Owners manage projects from their own page.
  await user.click(screen.getByRole("link", { name: "Projects" }));
  const table = await screen.findByRole("table", { name: "Projects" });
  expect(within(table).getByText("acme")).toBeInTheDocument();
  expect(within(table).getAllByRole("button", { name: "Delete" })).toHaveLength(1); // never the default project

  // Back to the default project for the other tests in this file.
  await user.selectOptions(screen.getByRole("combobox", { name: "Project" }), "Default");
  expect(await screen.findByText("ama@example.com")).toBeInTheDocument();
});

const ownerWorkspace = { id: "ws-1", slug: "acme", name: "Acme Inc.", plan: "free", role: "owner", created_at: "2026-11-12T10:00:00Z" };
const workspaceProjects = [
  { id: "p-prod", slug: "shop", name: "Shop", environment: "production", workspace_id: "ws-1", created_at: "2026-11-12T10:00:00Z", updated_at: "2026-11-12T10:00:00Z" },
];

test("without billing, the workspace page shows no billing at all", async () => {
  server.cookie = true;
  server.workspace = ownerWorkspace;
  server.projects = workspaceProjects;
  window.location.hash = "#/workspace";
  renderApp();
  expect(await screen.findByRole("meter", { name: "Projects" })).toBeInTheDocument();
  expect(screen.queryByText("Billing")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Upgrade to Pro" })).not.toBeInTheDocument();
});

test("an owner on the free plan upgrades through Stripe Checkout", async () => {
  server.cookie = true;
  server.workspace = ownerWorkspace;
  server.projects = workspaceProjects;
  server.billing = { ...server.billing, enabled: true, can_upgrade: true };
  window.location.hash = "#/workspace";
  renderApp();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Upgrade to Pro" }));
  await expect.poll(() => server.calls.some((c) => c.method === "POST" && c.path === "/v1/admin/workspace/billing/checkout")).toBe(true);
  expect(screen.queryByRole("button", { name: "Manage billing" })).not.toBeInTheDocument();
});

test("back from Checkout, the page waits for the plan to change and warns about overdue payments", async () => {
  server.cookie = true;
  server.workspace = ownerWorkspace;
  server.projects = workspaceProjects;
  server.plans = ["free", "pro"]; // the webhook lands after the first look
  server.billing = { enabled: true, status: "past_due", current_period_end: "2026-12-12T10:00:00Z", cancel_at_period_end: false, can_upgrade: true, can_manage: true };
  window.location.hash = "#/workspace?billing=success";
  renderApp();
  expect(await screen.findByText(/Your plan switches to Pro in a moment/)).toBeInTheDocument();
  expect(window.location.hash).toBe("#/workspace");
  expect(await screen.findByText("Payment received. Welcome to Pro.", {}, { timeout: 5000 })).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Your last payment didn’t go through");
  expect(screen.getByText(/Pro renews on/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Manage billing" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Upgrade to Pro" })).not.toBeInTheDocument();
}, 10_000);
