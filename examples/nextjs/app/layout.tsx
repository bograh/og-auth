import { OgAuthProvider } from "@og-auth/nextjs";
import type { ReactNode } from "react";

export const metadata = { title: "Acme Notes" };

// Read the settings when serving, not when building, so one build runs
// against any Og-Auth server. The server-side helpers use the same two
// variables.
export const dynamic = "force-dynamic";

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "system-ui, sans-serif", maxWidth: 720, margin: "0 auto", padding: "24px 16px" }}>
        <OgAuthProvider issuer={process.env.OGAUTH_ISSUER} appId={process.env.OGAUTH_APP_ID}>
          {children}
        </OgAuthProvider>
      </body>
    </html>
  );
}
