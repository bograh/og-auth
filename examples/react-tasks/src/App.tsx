import { OrganizationSwitcher, SignedIn, SignedOut, SignIn, SignUp, UserButton, useSession } from "@og-auth/react";
import { useEffect, useRef, useState, type KeyboardEvent } from "react";

import { API_URL, checkHealth } from "./api";
import { AccountPanel } from "./panels/Account";
import { ActivityPanel } from "./panels/Activity";
import { ExportPanel } from "./panels/Export";
import { TasksPanel } from "./panels/Tasks";
import { TokenPanel } from "./panels/Token";

const TABS = [
  { id: "tasks", label: "Tasks" },
  { id: "export", label: "Export" },
  { id: "token", label: "Token" },
  { id: "account", label: "Account" },
  { id: "activity", label: "Activity" },
] as const;
type TabId = (typeof TABS)[number]["id"];

/** The URL hash, so tabs and the sign-in/sign-up toggle survive a reload and can be linked to. */
function useHash(): [string, (h: string) => void] {
  const [hash, setHash] = useState(() => window.location.hash.slice(1));
  useEffect(() => {
    const onChange = () => setHash(window.location.hash.slice(1));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return [hash, (h) => (window.location.hash = h)];
}

export function App() {
  const { isLoaded } = useSession();
  return (
    <>
      {!isLoaded && (
        <div className="splash" role="status">
          <Logo />
          <span className="visually-hidden">Loading…</span>
        </div>
      )}
      <SignedOut>
        <AuthScreen />
      </SignedOut>
      <SignedIn>
        <Workspace />
      </SignedIn>
    </>
  );
}

function Logo() {
  return (
    <span className="logo" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="18" height="18">
        <path d="M5 12.5l4.2 4.2L19 7" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  );
}

/** Signed out: the SDK's <SignIn> and <SignUp>, which link to each other through the hash. */
function AuthScreen() {
  const [hash] = useHash();
  const signingUp = hash === "sign-up";
  return (
    <main className="auth">
      <div className="auth-intro">
        <div className="brand">
          <Logo />
          <span>Acme Tasks</span>
        </div>
        <h1>One to-do list for your whole team.</h1>
        <p>
          A demo of Og-Auth's React SDK: sign-in, organizations and roles, step-up for sensitive actions, and an API that checks every
          request with <code>@og-auth/node</code> or the Python SDK.
        </p>
      </div>
      <div className="auth-card">
        {/* The sandbox has no passkeys (WebAuthn needs a real server), so it hides the button. */}
        {signingUp ? <SignUp signInUrl="#sign-in" /> : <SignIn signUpUrl="#sign-up" passkeys={import.meta.env.MODE !== "sandbox"} />}
      </div>
    </main>
  );
}

function Workspace() {
  const [hash, setHash] = useHash();
  const tab: TabId = TABS.some((t) => t.id === hash) ? (hash as TabId) : "tasks";
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  // Arrow keys move between tabs, as the ARIA tabs pattern expects.
  function onKeyDown(e: KeyboardEvent) {
    const i = TABS.findIndex((t) => t.id === tab);
    const next = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : e.key === "Home" ? 0 : e.key === "End" ? TABS.length - 1 : null;
    if (next === null) return;
    e.preventDefault();
    const target = TABS[(next + TABS.length) % TABS.length];
    if (!target) return;
    setHash(target.id);
    tabRefs.current[target.id]?.focus();
  }

  return (
    <div className="app">
      <header className="topbar">
        <div className="topbar-inner">
          <a className="brand" href="#tasks">
            <Logo />
            <span>Acme Tasks</span>
          </a>
          <div className="topbar-controls">
            <OrganizationSwitcher />
            <UserButton onManageAccount={() => setHash("account")} onSignedOut={() => setHash("")} />
          </div>
        </div>
        <nav className="tabs-wrap" aria-label="Sections">
          <div role="tablist" aria-label="Sections" className="tabs" onKeyDown={onKeyDown}>
            {TABS.map((t) => (
              <button
                key={t.id}
                ref={(el) => {
                  tabRefs.current[t.id] = el;
                }}
                id={`tab-${t.id}`}
                role="tab"
                type="button"
                aria-selected={tab === t.id}
                aria-controls={`panel-${t.id}`}
                tabIndex={tab === t.id ? 0 : -1}
                className="tab"
                onClick={() => setHash(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
        </nav>
      </header>
      <main id={`panel-${tab}`} role="tabpanel" aria-labelledby={`tab-${tab}`} className="content" tabIndex={-1}>
        {tab === "tasks" && <TasksPanel />}
        {tab === "export" && <ExportPanel />}
        {tab === "token" && <TokenPanel />}
        {tab === "account" && <AccountPanel />}
        {tab === "activity" && <ActivityPanel />}
      </main>
      <ApiStatus />
    </div>
  );
}

/** Which API the app talks to (Node or Python), and whether it answers. */
function ApiStatus() {
  const [up, setUp] = useState<boolean | null>(null);
  useEffect(() => {
    let cancelled = false;
    const check = () =>
      checkHealth()
        .then((r) => !cancelled && setUp(r.ok))
        .catch(() => !cancelled && setUp(false));
    void check();
    const id = setInterval(check, 15_000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, []);
  return (
    <footer className="footer">
      <span className={`dot ${up === null ? "" : up ? "dot-ok" : "dot-down"}`} aria-hidden="true" />
      <span>
        API <code>{API_URL}</code>
        {import.meta.env.MODE === "sandbox" ? " (simulated in this tab)" : ""} {up === false ? "isn't answering" : up ? "is up" : ""}
      </span>
    </footer>
  );
}
