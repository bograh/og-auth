import { useEffect, type ReactNode } from "react";

import { useSession } from "./context";

/** Renders its children only for a signed-in user. Renders nothing while loading. */
export function SignedIn({ children }: { children: ReactNode }) {
  const { isSignedIn } = useSession();
  return isSignedIn ? <>{children}</> : null;
}

/** Renders its children only when nobody is signed in. Renders nothing while loading. */
export function SignedOut({ children }: { children: ReactNode }) {
  const { isLoaded, isSignedIn } = useSession();
  return isLoaded && !isSignedIn ? <>{children}</> : null;
}

/**
 * Renders its children only if the signed-in user's token carries `role`;
 * otherwise `fallback`.
 *
 * This hides UI; it is not access control. Your API must check the role
 * itself, because anything in the browser can be bypassed.
 */
export function RequireRole({ role, fallback = null, children }: { role: string; fallback?: ReactNode; children: ReactNode }) {
  const { isLoaded, session } = useSession();
  if (!isLoaded) return null;
  return session?.roles.includes(role) ? <>{children}</> : <>{fallback}</>;
}

/** Sends signed-out visitors to your sign-in page. Renders nothing. */
export function RedirectToSignIn({ url }: { url: string }) {
  const { isLoaded, isSignedIn } = useSession();
  useEffect(() => {
    if (isLoaded && !isSignedIn) window.location.assign(url);
  }, [isLoaded, isSignedIn, url]);
  return null;
}
