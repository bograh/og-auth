import { OgAuthProvider } from "@og-auth/react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { HostedApp } from "./App";
import "./index.css";

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

// Served by the Og-Auth server, so the issuer is this origin. The portal
// app's ID comes from its app URL (…/hosted/?app=<id>), which every link
// Og-Auth sends here (authorize, email links) carries.
const appId = new URLSearchParams(window.location.search).get("app") ?? "";
const issuer = (import.meta.env.VITE_OGAUTH_ISSUER as string | undefined) ?? window.location.origin;

createRoot(root).render(
  <StrictMode>
    {appId ? (
      <OgAuthProvider issuer={issuer} appId={appId}>
        <HostedApp />
      </OgAuthProvider>
    ) : (
      <p role="alert">This sign-in page was opened without an app. Go back to the app you came from and try again.</p>
    )}
  </StrictMode>,
);
