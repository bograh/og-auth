"use client";

import { SignIn } from "@og-auth/nextjs";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";

function SignInPage() {
  const params = useSearchParams();
  // authMiddleware only ever sets a path on this site, but check anyway:
  // anything else could be an open redirect.
  const next = params.get("redirect_url") ?? "/account";
  const target = next.startsWith("/") && !next.startsWith("//") ? next : "/account";
  return (
    <main>
      <h1>Acme Notes</h1>
      {/*
        A full page load, not router.replace: the client router may hold the
        redirect it got for this page while signed out, and replay it.
      */}
      <SignIn onSignedIn={() => window.location.replace(target)} />
    </main>
  );
}

export default function Page() {
  return (
    <Suspense>
      <SignInPage />
    </Suspense>
  );
}
