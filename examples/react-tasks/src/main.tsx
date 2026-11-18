import "@fontsource-variable/instrument-sans";
import "@fontsource-variable/jetbrains-mono";
import "./styles.css";

import { OgAuthProvider } from "@og-auth/react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";

const issuer = import.meta.env.VITE_OGAUTH_ISSUER ?? "http://localhost:8080";
const appId = import.meta.env.VITE_OGAUTH_APP_ID;

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

createRoot(root).render(
  <StrictMode>
    {appId ? (
      // No `appearance` prop: the components are themed from styles.css
      // through their --ogauth-* variables, so they follow light and dark.
      <OgAuthProvider issuer={issuer} appId={appId}>
        <App />
      </OgAuthProvider>
    ) : (
      <main className="setup-needed">
        <h1>Acme Tasks needs an app ID</h1>
        <p>
          Run <code>node examples/setup.mjs</code> to create the demo app (it writes <code>examples/.env.demo</code>, which this app reads), or
          set <code>VITE_OGAUTH_APP_ID</code> and restart <code>pnpm dev</code>.
        </p>
      </main>
    )}
  </StrictMode>,
);
