import { UserButton } from "@og-auth/react";

import { Gate } from "./pages/Gate";
import { ApiKeysPage, AppsPage, AuditPage, ProvidersPage } from "./pages/Config";
import { UserDetailPage, UsersPage } from "./pages/Users";
import { href, useRoute } from "./router";

const nav = [
  { route: "users", label: "Users" },
  { route: "apps", label: "Apps" },
  { route: "providers", label: "Social sign-in" },
  { route: "api-keys", label: "API keys" },
  { route: "audit", label: "Audit log" },
];

function Page({ route }: { route: string[] }) {
  switch (route[0] ?? "users") {
    case "users":
      return route[1] ? <UserDetailPage key={route[1]} id={route[1]} /> : <UsersPage />;
    case "apps":
      return <AppsPage />;
    case "providers":
      return <ProvidersPage />;
    case "api-keys":
      return <ApiKeysPage />;
    case "audit":
      return <AuditPage />;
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

export function App() {
  const route = useRoute();
  const current = route[0] ?? "users";
  return (
    <Gate>
      <div className="min-h-screen bg-slate-50 text-slate-900">
        <header className="border-b border-slate-200 bg-white">
          <div className="mx-auto flex max-w-6xl items-center gap-6 px-4 py-3">
            <a href={href("users")} className="text-base font-semibold">
              Og-Auth
            </a>
            <nav aria-label="Main" className="flex flex-1 gap-1 overflow-x-auto">
              {nav.map((item) => (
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
            <UserButton />
          </div>
        </header>
        <main className="mx-auto max-w-6xl px-4 py-8">
          <Page route={route} />
        </main>
      </div>
    </Gate>
  );
}
