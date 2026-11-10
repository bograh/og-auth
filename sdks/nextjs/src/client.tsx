"use client";

import { OgAuthProvider as BaseProvider, type OgAuthProviderProps } from "@og-auth/react";

/** Name of the cookie the browser mirrors the access token into. */
export const SESSION_COOKIE = "og_session";

/**
 * <OgAuthProvider> for Next.js: the same provider as @og-auth/react, with
 * the session cookie switched on so server components, route handlers and
 * middleware can read who is signed in.
 */
export function OgAuthProvider(props: OgAuthProviderProps) {
  return <BaseProvider sessionCookie={SESSION_COOKIE} {...props} />;
}

export * from "@og-auth/react";
