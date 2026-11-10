/**
 * @og-auth/js — framework-agnostic browser SDK for Og-Auth.
 *
 * ```ts
 * const auth = createOgAuth({ issuer: "https://auth.example.com", appId: "…" });
 * await auth.start();
 * const res = await auth.fetch("/api/orders"); // token attached and refreshed for you
 * ```
 *
 * Importing this module touches no browser globals, so it is safe to import
 * during server-side rendering.
 */
export { createOgAuth, decodeClaims, OgAuthClient } from "./client";
export { OgAuthError } from "./errors";
export { passkeysSupported } from "./webauthn";
export type {
  AuthState,
  AuthStatus,
  MfaFactor,
  OgAuthOptions,
  PendingAction,
  Problem,
  Provider,
  PublicApp,
  Schemas,
  Session,
  SignInResult,
  TokenClaims,
  TotpEnrollment,
  User,
} from "./types";
export type { components, operations, paths } from "./generated/api";
