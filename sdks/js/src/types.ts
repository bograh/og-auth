import type { components } from "./generated/api";

/** Schemas from the OpenAPI spec, by name. */
export type Schemas = components["schemas"];
export type Problem = Schemas["Problem"];
export type User = Schemas["User"];
export type Session = Schemas["Session"];
export type MfaFactor = Schemas["MfaFactor"];
export type TotpEnrollment = Schemas["TotpEnrollment"];
export type PublicApp = Schemas["PublicApp"];
/** A built-in provider type, or a generic OIDC provider's slug. */
export type Provider = Exclude<Schemas["ProviderType"], "oidc"> | (string & {});

/** Claims carried by an access token, decoded for convenience (not verified in the browser). */
export interface TokenClaims {
  sub: string;
  sid: string;
  aud: string[] | string;
  exp: number;
  iat: number;
  auth_time: number;
  amr: string[];
  roles?: string[];
  perms?: string[];
  org_id?: string;
}

export type AuthStatus = "loading" | "signedIn" | "signedOut";

/** What the client knows right now. Treat as immutable. */
export interface AuthState {
  status: AuthStatus;
  user: User | null;
  /** Decoded claims of the current access token, or null. */
  claims: TokenClaims | null;
}

/**
 * Something the page was opened to do, from an emailed link or a social
 * sign-in redirect. The SDK removes these parameters from the address bar.
 */
export type PendingAction =
  | { type: "reset_password"; token: string }
  | { type: "mfa"; mfaToken: string }
  /** A policy requires two-step verification and the user has no second factor yet. */
  | { type: "mfa_enroll"; mfaToken: string }
  | { type: "email_verified" }
  | { type: "signed_in" }
  | { type: "identity_linked" }
  | { type: "accept_invitation"; token: string }
  /** A third-party app asked to sign the user in (OIDC provider portal). */
  | { type: "authorize"; requestId: string; silent?: boolean }
  | { type: "error"; code: string; message: string };

export type SignInResult =
  | { status: "signedIn"; user: User }
  | { status: "mfaRequired"; mfaToken: string; factors: string[] }
  /** A policy requires two-step verification: enroll with beginMfaEnrollment. */
  | { status: "mfaEnrollmentRequired"; mfaToken: string };

export interface OgAuthOptions {
  /** Your Og-Auth server, e.g. `https://auth.example.com`. */
  issuer: string;
  /** The app ID from the Og-Auth dashboard. */
  appId: string;
  /**
   * Name of a first-party cookie to mirror the access token into, so a
   * server rendering your pages can read the session (see @og-auth/nextjs).
   * Off by default.
   */
  sessionCookie?: string;
  /** Custom fetch, mainly for tests. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}
