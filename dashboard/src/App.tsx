import { UserButton, useUser } from "@og-auth/react";
import {
  AppWindow,
  BarChart3,
  Boxes,
  Building2,
  Fingerprint,
  FolderKanban,
  KeyRound,
  LayoutDashboard,
  Mail,
  Menu,
  Monitor,
  Moon,
  Plug,
  ScrollText,
  FlaskConical,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  UserCog,
  UserSearch,
  Users,
  UsersRound,
  Webhook,
  X,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useState } from "react";

import { Logo } from "./Logo";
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
import { AccountsPage, ConsoleWorkspacePage, ConsoleWorkspacesPage, PlatformOverviewPage } from "./pages/Console";
import { WorkspacePage } from "./pages/Workspace";
import { href, useRoute } from "./router";
import { ScopeProvider, useCan, useMe } from "./scopes";
import { useTheme, type Theme } from "./theme";
import { usePlatform } from "./workspace";

interface NavItem {
  route: string;
  label: string;
  scope: string;
  icon: LucideIcon;
}

// Each page is shown only to operators who can read what it shows.
const sections: { title: string; items: NavItem[] }[] = [
  {
    // The deployment's own console (hosted mode): its customers.
    title: "Platform",
    items: [
      { route: "platform", label: "Overview", scope: "@deployment", icon: LayoutDashboard },
      { route: "workspaces", label: "Workspaces", scope: "@deployment", icon: Boxes },
      { route: "accounts", label: "Accounts", scope: "@deployment", icon: UserSearch },
    ],
  },
  {
    title: "Users",
    items: [
      { route: "users", label: "Users", scope: "users:read", icon: Users },
      { route: "orgs", label: "Organizations", scope: "orgs:read", icon: Building2 },
      { route: "roles", label: "Roles", scope: "roles:read", icon: UsersRound },
      { route: "analytics", label: "Analytics", scope: "users:read", icon: BarChart3 },
    ],
  },
  {
    title: "Sign-in",
    items: [
      { route: "apps", label: "Apps", scope: "apps:read", icon: AppWindow },
      { route: "providers", label: "Social sign-in", scope: "providers:read", icon: Fingerprint },
      { route: "sso", label: "Single sign-on", scope: "providers:read", icon: ShieldCheck },
      { route: "templates", label: "Emails", scope: "templates:read", icon: Mail },
    ],
  },
  {
    title: "Developers",
    items: [
      { route: "api-keys", label: "API keys", scope: "api_keys:read", icon: KeyRound },
      { route: "webhooks", label: "Webhooks", scope: "webhooks:read", icon: Webhook },
      { route: "integrations", label: "Integrations", scope: "webhooks:read", icon: Plug },
    ],
  },
  {
    title: "Security",
    items: [
      { route: "security", label: "Security", scope: "apps:read", icon: Shield },
      { route: "audit", label: "Audit log", scope: "audit:read", icon: ScrollText },
      { route: "operators", label: "Operators", scope: "@operators", icon: UserCog },
    ],
  },
  {
    title: "Project",
    items: [
      { route: "settings", label: "Settings", scope: "apps:read", icon: Settings },
      // Not scopes: owners and admins (of the deployment or the workspace)
      // manage projects.
      { route: "projects", label: "Projects", scope: "@manage-projects", icon: FolderKanban },
      { route: "workspace", label: "Members & plan", scope: "@workspace", icon: UsersRound },
    ],
  },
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
    case "workspace":
      return <WorkspacePage />;
    case "platform":
      return <PlatformOverviewPage />;
    case "workspaces":
      return route[1] ? <ConsoleWorkspacePage key={route[1]} id={route[1]} /> : <ConsoleWorkspacesPage />;
    case "accounts":
      return <AccountsPage />;
    default:
      return (
        <p className="text-sm text-muted">
          Page not found.{" "}
          <a className="text-accent underline-offset-2 hover:underline" href={href("users")}>
            Go to users
          </a>
        </p>
      );
  }
}

function Nav({ current, onNavigate }: { current: string; onNavigate: () => void }) {
  const can = useCan();
  const me = useMe();
  const selfServe = usePlatform().data?.self_serve ?? false;
  const workspaceManager = me?.workspace?.role === "owner" || me?.workspace?.role === "admin";
  const allowed = (scope: string) => {
    switch (scope) {
      case "@manage-projects":
        return (me?.can_manage_projects ?? false) || workspaceManager;
      case "@workspace":
        return !!me?.workspace;
      case "@deployment":
        // Unrestricted owners and admins (can_manage_projects is false for
        // operators limited to projects); the server checks it too.
        return selfServe && (me?.can_manage_projects ?? false) && !me?.workspace;
      case "@operators":
        return can("users:read") && !me?.workspace;
      default:
        return can(scope);
    }
  };
  return (
    <nav aria-label="Main" className="flex flex-col gap-5">
      {sections.map((section) => {
        const items = section.items.filter((item) => allowed(item.scope));
        if (items.length === 0) return null;
        return (
          <div key={section.title}>
            <p className="mb-1 px-2.5 text-[11px] font-medium tracking-[0.08em] text-side-muted/70 uppercase">{section.title}</p>
            <ul className="flex flex-col gap-px">
              {items.map(({ route, label, icon: Icon }) => (
                <li key={route}>
                  <a
                    href={href(route)}
                    onClick={onNavigate}
                    aria-current={current === route ? "page" : undefined}
                    className="group relative flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13.5px] text-side-muted transition-colors duration-150 hover:bg-side-2 hover:text-side-fg focus-visible:outline-2 focus-visible:outline-accent aria-[current=page]:bg-side-2 aria-[current=page]:text-side-fg"
                  >
                    <span
                      aria-hidden
                      className="absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-full bg-accent opacity-0 transition-opacity group-aria-[current=page]:opacity-100"
                    />
                    <Icon aria-hidden className="size-4 shrink-0 opacity-80 group-aria-[current=page]:text-accent group-aria-[current=page]:opacity-100" />
                    {label}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}

const themes: { value: Theme; label: string; icon: LucideIcon }[] = [
  { value: "system", label: "System theme", icon: Monitor },
  { value: "light", label: "Light theme", icon: Sun },
  { value: "dark", label: "Dark theme", icon: Moon },
];

const fallbackTheme = themes[0] as (typeof themes)[number];

/** One button that steps through system, light and dark. */
function ThemeSwitch() {
  const [theme, setTheme] = useTheme();
  const i = Math.max(0, themes.findIndex((t) => t.value === theme));
  const { label, icon: Icon } = themes[i] ?? fallbackTheme;
  const next = themes[(i + 1) % themes.length] ?? fallbackTheme;
  return (
    <button
      type="button"
      aria-label={`${label}. Switch to ${next.label.toLowerCase()}`}
      title={label}
      onClick={() => setTheme(next.value)}
      className="grid size-8 shrink-0 place-items-center rounded-md text-side-muted transition-colors hover:bg-side-2 hover:text-side-fg"
    >
      <Icon aria-hidden className="size-4" />
    </button>
  );
}

function Sidebar({ current, onNavigate }: { current: string; onNavigate: () => void }) {
  const me = useMe();
  const { user } = useUser();
  return (
    <div className="flex h-full flex-col bg-side text-side-fg">
      <div className="flex h-14 shrink-0 items-center px-4">
        <a href={href("users")} onClick={onNavigate} className="rounded-md focus-visible:outline-2 focus-visible:outline-accent">
          <Logo tone="side" />
        </a>
      </div>
      <div className="px-3 pb-3">
        <ProjectSwitcher />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-3 pt-2 pb-6 [scrollbar-color:var(--side-3)_transparent] [scrollbar-width:thin]">
        <Nav current={current} onNavigate={onNavigate} />
      </div>
      <div className="side-account flex shrink-0 items-center gap-2.5 border-t border-side-line px-4 py-3">
        <UserButton />
        <span className="min-w-0 flex-1 leading-tight">
          <span className="block truncate text-[12.5px] text-side-fg">{user?.display_name ?? user?.email ?? ""}</span>
          {me?.role && <span className="block truncate text-[11.5px] text-side-muted capitalize">{me.role}</span>}
        </span>
        <ThemeSwitch />
      </div>
    </div>
  );
}

/** A reminder, on every page, that this is a development environment. */
function DevelopmentBanner() {
  const me = useMe();
  if (me?.project?.environment !== "development") return null;
  return (
    <div role="note" className="flex items-center justify-center gap-2 border-b border-warn-line bg-warn-soft px-4 py-1.5 text-[12.5px] text-warn">
      <FlaskConical aria-hidden className="size-3.5" />
      Development environment: its users, apps and keys are separate from production.
    </div>
  );
}

export function App() {
  const route = useRoute();
  const current = route[0] ?? "users";
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenuOpen(false);
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [menuOpen]);
  const close = () => setMenuOpen(false);

  return (
    <Gate>
      <ScopeProvider>
        <div className="min-h-screen bg-canvas text-fg">
          {/* Wide screens: a fixed sidebar. */}
          <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-side-line lg:block">
            <Sidebar current={current} onNavigate={close} />
          </aside>

          {/* Narrow screens: a top bar, and the sidebar as a drawer. */}
          <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-side-line bg-side px-4 lg:hidden">
            <Logo tone="side" />
            <button
              type="button"
              aria-label="Open menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen(true)}
              className="grid size-9 place-items-center rounded-md text-side-muted hover:bg-side-2 hover:text-side-fg"
            >
              <Menu className="size-5" />
            </button>
          </header>
          {menuOpen && (
            <div className="fixed inset-0 z-40 lg:hidden">
              <button type="button" aria-label="Close menu" onClick={close} className="absolute inset-0 animate-fade bg-[oklch(0.1_0.01_60/0.5)]" />
              <div className="absolute inset-y-0 left-0 w-[min(18rem,85vw)] animate-[drawer_0.22s_cubic-bezier(0.2,0.7,0.2,1)_both] shadow-pop">
                <Sidebar current={current} onNavigate={close} />
                <button
                  type="button"
                  aria-label="Close menu"
                  onClick={close}
                  className="absolute top-3 right-3 grid size-8 place-items-center rounded-md text-side-muted hover:bg-side-2 hover:text-side-fg"
                >
                  <X className="size-4" />
                </button>
              </div>
            </div>
          )}

          <main className="lg:pl-60">
            <DevelopmentBanner />
            <div key={current} className="mx-auto max-w-6xl animate-rise px-4 py-8 sm:px-8 lg:px-10 lg:py-10">
              <Page route={route} />
            </div>
          </main>
        </div>
      </ScopeProvider>
    </Gate>
  );
}
