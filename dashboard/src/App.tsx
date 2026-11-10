import { ServerStatus } from "./ServerStatus";

// Phase 0 shell. Admin sign-in, users, sessions, apps and providers arrive
// in Phase 1 (PRD §5.6).
export function App() {
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-4xl items-center px-4 py-4">
          <h1 className="text-lg font-semibold">Og-Auth</h1>
          <span className="ml-3 rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
            Admin
          </span>
        </div>
      </header>
      <main className="mx-auto max-w-4xl px-4 py-8">
        <ServerStatus />
      </main>
    </div>
  );
}
