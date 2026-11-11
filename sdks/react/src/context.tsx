import { createOgAuth, OgAuthError, type AuthState, type OgAuthClient, type PendingAction, type Provider, type Schemas, type Session, type User } from "@og-auth/js";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";

import { en, type Localization, type Strings } from "./strings";
import { css, type Appearance } from "./styles";

interface ContextValue {
  client: OgAuthClient;
  /** An action from the page URL that a component still has to handle. */
  pendingAction: PendingAction | null;
  clearPendingAction: () => void;
  appearance: Appearance | undefined;
  strings: Strings;
}

const OgAuthContext = createContext<ContextValue | null>(null);

export interface OgAuthProviderProps {
  /** Your Og-Auth server, e.g. `https://auth.example.com`. */
  issuer?: string;
  /** The app ID from the Og-Auth dashboard. */
  appId?: string;
  /** An existing client, instead of `issuer` and `appId`. */
  client?: OgAuthClient;
  /** Theme for every Og-Auth component below this provider. */
  appearance?: Appearance;
  /** Replace any of the components' text (UI-4); missing keys stay English. */
  localization?: Localization;
  /** Mirror the access token into this first-party cookie for server rendering (see @og-auth/nextjs). */
  sessionCookie?: string;
  /** Called when an emailed invitation link was accepted. */
  onInvitationAccepted?: (org: Schemas["Organization"]) => void;
  children: ReactNode;
}

/**
 * Makes authentication available to the component tree. Render it once,
 * near the root of your app.
 */
export function OgAuthProvider({ issuer, appId, client: provided, appearance, localization, sessionCookie, onInvitationAccepted, children }: OgAuthProviderProps) {
  const [client] = useState(() => {
    if (provided) return provided;
    if (!issuer || !appId) throw new Error("<OgAuthProvider> needs `issuer` and `appId`, or a `client`.");
    return createOgAuth({ issuer, appId, ...(sessionCookie ? { sessionCookie } : {}) });
  });
  const strings = useMemo(() => ({ ...en, ...localization }) as Strings, [localization]);
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);

  useEffect(() => {
    let cancelled = false;
    void client.start().then(async (action) => {
      if (cancelled || !action) return;
      // An invitation link: accept it straight away if signed in.
      if (action.type === "accept_invitation" && client.getState().status === "signedIn") {
        try {
          const org = await client.acceptInvitation(action.token);
          onInvitationAccepted?.(org);
          return;
        } catch (err) {
          const e = err as OgAuthError;
          setPendingAction({ type: "error", code: e.code, message: e.message });
          return;
        }
      }
      setPendingAction(action);
    });
    return () => {
      cancelled = true;
      if (!provided) client.stop();
    };
  }, [client, provided, onInvitationAccepted]);

  const clearPendingAction = useCallback(() => setPendingAction(null), []);
  const value = useMemo(
    () => ({ client, pendingAction, clearPendingAction, appearance, strings }),
    [client, pendingAction, clearPendingAction, appearance, strings],
  );
  return (
    <OgAuthContext.Provider value={value}>
      <style data-ogauth="">{css}</style>
      {children}
    </OgAuthContext.Provider>
  );
}

export function useOgAuthContext(): ContextValue {
  const ctx = useContext(OgAuthContext);
  if (!ctx) throw new Error("Og-Auth hooks and components must be used inside <OgAuthProvider>.");
  return ctx;
}

/** The underlying client, for anything the hooks don't cover. */
export function useOgAuth(): OgAuthClient {
  return useOgAuthContext().client;
}

function useAuthState(): AuthState {
  const { client } = useOgAuthContext();
  const subscribe = useCallback((notify: () => void) => client.subscribe(notify), [client]);
  // The server snapshot is the initial "loading" state, so server and
  // client render the same markup before hydration.
  return useSyncExternalStore(subscribe, () => client.getState(), () => client.getState());
}

export interface UseSessionResult {
  /** False until the SDK knows whether the user is signed in. */
  isLoaded: boolean;
  isSignedIn: boolean;
  /** Session ID, authentication methods and roles from the access token. */
  session: { id: string; amr: string[]; roles: string[]; expiresAt: Date } | null;
  /** A valid access token for calling your API, or null when signed out. */
  getToken: () => Promise<string | null>;
  /** `fetch` that attaches the token and retries once after a 401. */
  fetch: OgAuthClient["fetch"];
  signOut: () => Promise<void>;
}

export function useSession(): UseSessionResult {
  const { client } = useOgAuthContext();
  const state = useAuthState();
  return useMemo(() => {
    const c = state.claims;
    return {
      isLoaded: state.status !== "loading",
      isSignedIn: state.status === "signedIn",
      session: c ? { id: c.sid, amr: c.amr, roles: c.roles ?? [], expiresAt: new Date(c.exp * 1000) } : null,
      getToken: () => client.getToken(),
      fetch: (input, init) => client.fetch(input, init),
      signOut: () => client.signOut(),
    };
  }, [client, state]);
}

export interface UseUserResult {
  isLoaded: boolean;
  user: User | null;
  update: (patch: Schemas["UpdateMeRequest"]) => Promise<User>;
  reload: () => Promise<User>;
}

export function useUser(): UseUserResult {
  const { client } = useOgAuthContext();
  const state = useAuthState();
  return useMemo(
    () => ({
      isLoaded: state.status !== "loading",
      user: state.user,
      update: (patch) => client.updateProfile(patch),
      reload: () => client.reloadUser(),
    }),
    [client, state],
  );
}

/** Tracks a submit: loading flag plus the last error, as a typed OgAuthError. */
function useAction() {
  const [isLoading, setLoading] = useState(false);
  const [error, setError] = useState<OgAuthError | null>(null);
  const run = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setLoading(true);
    setError(null);
    try {
      return await fn();
    } catch (err) {
      setError(err instanceof OgAuthError ? err : new OgAuthError(0, "unknown_error", "Something went wrong. Try again."));
      return undefined;
    } finally {
      setLoading(false);
    }
  }, []);
  return { isLoading, error, run, clearError: useCallback(() => setError(null), []) };
}

export interface UseSignInResult {
  /** Signs in. Resolves to true when signed in, false if a code is needed or it failed. */
  signIn: (email: string, password: string) => Promise<boolean>;
  /** True after `signIn` when the account needs a second factor. */
  mfaRequired: boolean;
  /** Completes sign-in with an authenticator or recovery code. */
  verifyMfa: (code: string, method?: "totp" | "recovery_code") => Promise<boolean>;
  /** Redirects to a social provider. `redirectUri` must be registered on the app. */
  signInWith: (provider: Provider, redirectUri?: string) => void;
  isLoading: boolean;
  error: OgAuthError | null;
  /** Abandons a pending MFA step and clears the error. */
  reset: () => void;
  /** Completes the pending MFA step with a passkey. */
  verifyWithPasskey: (mfaToken?: string) => Promise<boolean>;
  /** Enters the MFA step for a challenge obtained elsewhere (e.g. a passkey without user verification). */
  continueWithMfa: (mfaToken: string) => void;
  /**
   * Set when an MFA policy requires the user to set up two-step
   * verification before signing in: pass it to `<MfaEnrollment>` or to
   * `client.beginMfaEnrollment`.
   */
  enrollmentToken: string | null;
  /** Enters the enrollment step for a token obtained elsewhere. */
  continueWithEnrollment: (mfaToken: string) => void;
}

/** Headless sign-in, for building your own form. */
export function useSignIn(): UseSignInResult {
  const { client, pendingAction, clearPendingAction } = useOgAuthContext();
  const { isLoading, error, run, clearError } = useAction();
  const [challenge, setChallenge] = useState<string | null>(null);
  const [enrollment, setEnrollment] = useState<string | null>(null);
  // A social sign-in can come back needing a second factor, or enrollment.
  const mfaToken = challenge ?? (pendingAction?.type === "mfa" ? pendingAction.mfaToken : null);
  const enrollmentToken = enrollment ?? (pendingAction?.type === "mfa_enroll" ? pendingAction.mfaToken : null);

  const signIn = useCallback(
    async (email: string, password: string) => {
      const res = await run(() => client.signIn({ email, password }));
      if (res?.status === "mfaRequired") setChallenge(res.mfaToken);
      if (res?.status === "mfaEnrollmentRequired") setEnrollment(res.mfaToken);
      return res?.status === "signedIn";
    },
    [client, run],
  );
  const verifyMfa = useCallback(
    async (code: string, method: "totp" | "recovery_code" = "totp") => {
      if (!mfaToken) return false;
      const user = await run(() => client.verifyMfa({ mfaToken, code, method }));
      if (user) {
        setChallenge(null);
        clearPendingAction();
      }
      return Boolean(user);
    },
    [client, run, mfaToken, clearPendingAction],
  );
  const reset = useCallback(() => {
    setChallenge(null);
    setEnrollment(null);
    clearError();
    if (pendingAction?.type === "mfa" || pendingAction?.type === "mfa_enroll") clearPendingAction();
  }, [clearError, pendingAction, clearPendingAction]);
  const signInWith = useCallback((provider: Provider, redirectUri?: string) => client.signInWith(provider, redirectUri), [client]);
  const verifyWithPasskey = useCallback(
    async (token?: string) => {
      const t = token ?? mfaToken;
      if (!t) return false;
      const user = await run(() => client.verifyMfaWithPasskey(t));
      if (user) {
        setChallenge(null);
        clearPendingAction();
      }
      return Boolean(user);
    },
    [client, run, mfaToken, clearPendingAction],
  );
  const continueWithMfa = useCallback((token: string) => setChallenge(token), []);
  const continueWithEnrollment = useCallback((token: string) => setEnrollment(token), []);

  return {
    signIn,
    mfaRequired: mfaToken !== null,
    verifyMfa,
    signInWith,
    isLoading,
    error,
    reset,
    verifyWithPasskey,
    continueWithMfa,
    enrollmentToken,
    continueWithEnrollment,
  };
}

export interface UseSignUpResult {
  /** Registers the account. Resolves to true when the confirmation email is on its way. */
  signUp: (input: { email: string; password: string; displayName?: string }) => Promise<boolean>;
  /** The address awaiting confirmation, once sign-up succeeded. */
  pendingEmail: string | null;
  resendVerification: () => Promise<boolean>;
  isLoading: boolean;
  error: OgAuthError | null;
}

/** Headless sign-up, for building your own form. */
export function useSignUp(): UseSignUpResult {
  const { client } = useOgAuthContext();
  const { isLoading, error, run } = useAction();
  const [pendingEmail, setPendingEmail] = useState<string | null>(null);

  const signUp = useCallback(
    async (input: { email: string; password: string; displayName?: string }) => {
      const ok = (await run(async () => (await client.signUp(input), true))) === true;
      if (ok) setPendingEmail(input.email);
      return ok;
    },
    [client, run],
  );
  const resendVerification = useCallback(async () => {
    if (!pendingEmail) return false;
    return (await run(async () => (await client.resendVerification(pendingEmail), true))) === true;
  }, [client, run, pendingEmail]);

  return { signUp, pendingEmail, resendVerification, isLoading, error };
}

/** The component text for the current localization. */
export function useStrings(): Strings {
  return useOgAuthContext().strings;
}

export interface UseSessionsResult {
  sessions: Session[];
  isLoading: boolean;
  error: OgAuthError | null;
  refresh: () => Promise<void>;
  revoke: (sessionId: string) => Promise<void>;
  revokeOthers: () => Promise<void>;
}

/** The signed-in user's devices, with sign-out controls. */
export function useSessions(): UseSessionsResult {
  const { client } = useOgAuthContext();
  const state = useAuthState();
  const [sessions, setSessions] = useState<Session[]>([]);
  const { isLoading, error, run } = useAction();
  const refresh = useCallback(async () => {
    const list = await run(() => client.listSessions());
    if (list) setSessions(list);
  }, [client, run]);
  useEffect(() => {
    // Fetch when signed in; refresh sets a loading flag first, by design.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (state.status === "signedIn") void refresh();
  }, [state.status, refresh]);
  const revoke = useCallback(async (id: string) => {
    await run(() => client.revokeSession(id));
    await refresh();
  }, [client, run, refresh]);
  const revokeOthers = useCallback(async () => {
    await run(() => client.revokeOtherSessions());
    await refresh();
  }, [client, run, refresh]);
  return { sessions, isLoading, error, refresh, revoke, revokeOthers };
}

export interface UseOrganizationResult {
  /** The active organization's ID, from the token, or null. */
  orgId: string | null;
  organizations: Schemas["MyOrganization"][];
  isLoading: boolean;
  switchTo: (orgId: string | null) => Promise<void>;
}

/** The user's organizations and the one the session acts for (USR-10). */
export function useOrganization(): UseOrganizationResult {
  const { client } = useOgAuthContext();
  const state = useAuthState();
  const [organizations, setOrganizations] = useState<Schemas["MyOrganization"][]>([]);
  const { isLoading, run } = useAction();
  useEffect(() => {
    if (state.status !== "signedIn") return;
    let cancelled = false;
    void run(() => client.listOrganizations()).then((list) => {
      if (list && !cancelled) setOrganizations(list);
    });
    return () => {
      cancelled = true;
    };
  }, [client, run, state.status]);
  const switchTo = useCallback(async (orgId: string | null) => void (await run(() => client.switchOrganization(orgId))), [client, run]);
  return { orgId: state.claims?.org_id ?? null, organizations, isLoading, switchTo };
}
