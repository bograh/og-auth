/**
 * @og-auth/react — React SDK for Og-Auth.
 *
 * ```tsx
 * <OgAuthProvider issuer="https://auth.example.com" appId="…">
 *   <SignedIn><Dashboard /></SignedIn>
 *   <SignedOut><SignIn /></SignedOut>
 * </OgAuthProvider>
 * ```
 *
 * Safe to import during server-side rendering: nothing here touches
 * `window` at import time.
 */
export { OgAuthProvider, useOgAuth, useOrganization, useSession, useSessions, useSignIn, useSignUp, useStrings, useUser } from "./context";
export type { OgAuthProviderProps, UseOrganizationResult, UseSessionResult, UseSessionsResult, UseSignInResult, UseSignUpResult, UseUserResult } from "./context";
export { RedirectToSignIn, RequireRole, SignedIn, SignedOut } from "./guards";
export { SignIn } from "./components/SignIn";
export type { SignInProps } from "./components/SignIn";
export { SignUp } from "./components/SignUp";
export type { SignUpProps } from "./components/SignUp";
export { UserButton } from "./components/UserButton";
export type { UserButtonProps } from "./components/UserButton";
export { UserProfile } from "./components/UserProfile";
export type { UserProfileProps } from "./components/UserProfile";
export { SessionList } from "./components/SessionList";
export { MfaEnrollment, MfaSetup } from "./components/MfaSetup";
export { OrganizationSwitcher } from "./components/OrganizationSwitcher";
export { OAuthConsent } from "./components/OAuthConsent";
export type { OAuthConsentProps } from "./components/OAuthConsent";
export type { Appearance } from "./styles";
export { en } from "./strings";
export type { Localization, Strings } from "./strings";
export { createOgAuth, OgAuthError } from "@og-auth/js";
export type { OgAuthClient, PendingAction, Problem, Schemas, Session, User } from "@og-auth/js";
