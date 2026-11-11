import { OgAuthProvider } from "@og-auth/react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { HostedApp } from "./App";
import { toBrand, type PublicAppearance } from "./brand";
import "./index.css";

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

// Served by the Og-Auth server, so the issuer is this origin (the server's,
// or the project's custom domain). The portal app's ID comes from its app
// URL (…/hosted/?app=<id>), which every link Og-Auth sends here carries.
const appId = new URLSearchParams(window.location.search).get("app") ?? "";
const issuer = (import.meta.env.VITE_OGAUTH_ISSUER as string | undefined) ?? window.location.origin;

async function start(target: HTMLElement) {
  if (!appId) {
    createRoot(target).render(<p role="alert">This sign-in page was opened without an app. Go back to the app you came from and try again.</p>);
    return;
  }
  // The app's branding, before the first paint, so the page doesn't change
  // colour or language as it loads. Without it, the defaults.
  let appearance: PublicAppearance | undefined;
  try {
    const res = await fetch(`${issuer}/v1/apps/${encodeURIComponent(appId)}`);
    if (res.ok) appearance = ((await res.json()) as { appearance?: PublicAppearance }).appearance;
  } catch {
    // offline or blocked: unbranded
  }
  const brand = toBrand(appearance);
  createRoot(target).render(
    <StrictMode>
      <OgAuthProvider issuer={issuer} appId={appId} appearance={brand.appearance} localization={brand.localization}>
        <HostedApp brand={brand} />
      </OgAuthProvider>
    </StrictMode>,
  );
}

void start(root);
