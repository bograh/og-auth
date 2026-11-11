import { UserButton } from "@og-auth/react";

import { Gate } from "./pages/Gate";
import { ApiKeysPage, AppsPage, ProvidersPage } from "./pages/Config";
import { OrgDetailPage, OrgsPage, RolesPage } from "./pages/Orgs";
import { AuditPage, OperatorsPage, SecurityPage, TemplatesPage, WebhookDetailPage, WebhooksPage } from "./pages/Platform";
import { ProjectsPage, ProjectSwitcher } from "./pages/Projects";
import { SettingsPage } from "./pages/Settings";
import { SsoPage } from "./pages/Sso";
import { AnalyticsPage } from "./pages/Analytics";
import { IntegrationsPage } from "./pages/Integrations";
import { UserDetailPage, UsersPage } from "./pages/Users";
import { href, useRoute } from "./router";
import { ScopeProvider, useCan, useMe } from "./scopes";

// Each page is shown only to operators who can read what it shows.
const nav = [
  { route: "users", label: "Users", scope: "users:read" },
  { route: "analytics", label: "Analytics", scope: "users:read" },
  { route: "orgs", label: "Organizations", scope: "orgs:read" },
  { route: "roles", label: "Roles", scope: "roles:read" },
  { route: "apps", label: "Apps", scope: "apps:read" },
  { route: "providers", label: "Social sign-in", scope: "providers:read" },
  { route: "sso", label: "Single sign-on", scope: "providers:read" },
  { route: "api-keys", label: "API keys", scope: "api_keys:read" },
  { route: "webhooks", label: "Webhooks", scope: "webhooks:read" },
  { route: "integrations", label: "Integrations", scope: "webhooks:read" },
  { route: "templates", label: "Emails", scope: "templates:read" },
  { route: "audit", label: "Audit log", scope: "audit:read" },
  { route: "operators", label: "Operators", scope: "users:read" },
  { route: "security", label: "Security", scope: "apps:read" },
  { route: "settings", label: "Settings", scope: "apps:read" },
  // Not a scope: owners and admins manage projects.
  { route: "projects", label: "Projects", scope: "@manage-projects" },
];

function Page({ route }: { route: string[] }) {
  switch (route[0] ?? "users") {
    case "users":
      return route[1] ? <UserDetailPage key={route[1]} id={route[1]} /> : <UsersPage />;
    case "orgs":
      return route[1] ? <OrgDetailPage key={route[1]} id={route[1]} /> : <OrgsPage />;
    case "roles":
      return <RolesPage />;
    case "webhooks":
      return route[1] ? <WebhookDetailPage key={route[1]} id={route[1]} /> : <WebhooksPage />;
    case "templates":
      return <TemplatesPage />;
    case "operators":
      return <OperatorsPage />;
    case "security":
      return <SecurityPage />;
    case "settings":
      return <SettingsPage />;
    case "apps":
      return <AppsPage />;
    case "providers":
      return <ProvidersPage />;
    case "sso":
      return <SsoPage />;
    case "analytics":
      return <AnalyticsPage />;
    case "integrations":
      return <IntegrationsPage />;
    case "api-keys":
      return <ApiKeysPage />;
    case "audit":
      return <AuditPage />;
    case "projects":
      return <ProjectsPage />;
    default:
      return (
        <p className="text-sm text-slate-600">
          Page not found.{" "}
          <a className="underline" href={href("users")}>
            Go to users
          </a>
        </p>
      );
  }
}

function Nav({ current }: { current: string }) {
  const can = useCan();
  const me = useMe();
  const allowed = (scope: string) => (scope === "@manage-projects" ? (me?.can_manage_projects ?? false) : can(scope));
  return (
    <nav aria-label="Main" className="flex flex-1 gap-1 overflow-x-auto">
      {nav
        .filter((item) => allowed(item.scope))
        .map((item) => (
          <a
            key={item.route}
            href={href(item.route)}
            aria-current={current === item.route ? "page" : undefined}
            className="rounded-md px-3 py-1.5 text-sm font-medium whitespace-nowrap text-slate-600 hover:bg-slate-100 hover:text-slate-900 aria-[current=page]:bg-slate-100 aria-[current=page]:text-slate-900"
          >
            {item.label}
          </a>
        ))}
    </nav>
  );
}

export function App() {
  const route = useRoute();
  const current = route[0] ?? "users";
  return (
    <Gate>
      <ScopeProvider>
      <div className="min-h-screen bg-slate-50 text-slate-900">
        <header className="border-b border-slate-200 bg-white">
          <div className="mx-auto flex max-w-6xl items-center gap-6 px-4 py-3">
            <a href={href("users")} className="text-base font-semibold">
              Og-Auth
            </a>
            <Nav current={current} />
            <ProjectSwitcher />
            <UserButton />
          </div>
        </header>
        <main className="mx-auto max-w-6xl px-4 py-8">
          <Page route={route} />
        </main>
      </div>
      </ScopeProvider>
    </Gate>
  );
}
