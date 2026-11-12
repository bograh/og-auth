import { OgAuthProvider } from "@og-auth/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { DASHBOARD_APP_ID } from "./api";
import { App } from "./App";
import "./index.css";
import { applyStoredTheme } from "./theme";

applyStoredTheme();

const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 1, staleTime: 5_000 } } });
const root = document.getElementById("root");
if (!root) throw new Error("#root element missing from index.html");

// The dashboard is served by the Og-Auth server itself, so the issuer is
// this origin. In development, Vite proxies API calls to the server.
const issuer = (import.meta.env.VITE_OGAUTH_ISSUER as string | undefined) ?? window.location.origin;

createRoot(root).render(
  <StrictMode>
    <OgAuthProvider issuer={issuer} appId={DASHBOARD_APP_ID}>
      <QueryClientProvider client={queryClient}>
        <App />
      </QueryClientProvider>
    </OgAuthProvider>
  </StrictMode>,
);
