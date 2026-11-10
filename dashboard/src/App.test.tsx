import { createOgAuth } from "@og-auth/js";
import { FakeOgAuth } from "@og-auth/js/testing";
import { OgAuthProvider } from "@og-auth/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test } from "vitest";

import { App } from "./App";

/** The fake auth server plus the handful of admin endpoints the dashboard uses. */
class FakeAdmin extends FakeOgAuth {
  access: "ok" | "mfa_required" | "forbidden" = "ok";
  role = "owner";
  scopes = ["users:read", "users:write", "users:actions", "sessions:read", "sessions:write", "apps:read", "audit:read", "orgs:read", "roles:read", "webhooks:read", "templates:read"];
  revoked: string[] = [];
  users = [
    { id: "u-1", email: "ama@example.com", display_name: "Ama", status: "active", mfa_enabled: true, email_verified: true, created_at: "2026-11-01T10:00:00Z", identities: [{ id: "i-1", provider: "password", created_at: "2026-11-01T10:00:00Z" }] },
    { id: "u-2", email: "kofi@example.com", display_name: null, status: "disabled", mfa_enabled: false, email_verified: true, created_at: "2026-11-02T10:00:00Z" },
  ];
  projects = [
    { id: "00000000-0000-0000-0000-000000000001", slug: "default", name: "Default", created_at: "2026-11-01T10:00:00Z", updated_at: "2026-11-01T10:00:00Z" },
  ];
  // Users per project ID; the default project's are `users`.
  projectUsers: Record<string, { id: string; email: string; display_name: null; status: string; mfa_enabled: boolean; email_verified: boolean; created_at: string }[]> = {};
  sessions = [{ id: "s-1", device_label: "Chrome on macOS", ip: "203.0.113.7", amr: ["pwd", "mfa"], last_active_at: new Date().toISOString(), created_at: "2026-11-09T10:00:00Z" }];

  constructor() {
    super();
    const auth = this.fetch; // the base fake's handler, bound to this instance
    this.fetch = (input, init = {}) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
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
    if (method === "GET" && path === "/apps") return json(200, { data: [] });
    if (method === "GET" && path === "/me") {
      return json(200, { actor_type: "admin", actor_id: "op-1", role: this.role, scopes: this.scopes, project: current, can_manage_projects: this.role === "owner" });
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
