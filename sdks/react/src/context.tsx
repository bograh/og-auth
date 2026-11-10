import { createOgAuth, OgAuthError, type AuthState, type OgAuthClient, type PendingAction, type Provider, type Schemas, type User } from "@og-auth/js";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from "react";

import { css, type Appearance } from "./styles";

interface ContextValue {
  client: OgAuthClient;
  /** An action from the page URL that a component still has to handle. */
  pendingAction: PendingAction | null;
  clearPendingAction: () => void;
  appearance: Appearance | undefined;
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
  children: ReactNode;
}

/**
 * Makes authentication available to the component tree. Render it once,
 * near the root of your app.
 */
export function OgAuthProvider({ issuer, appId, client: provided, appearance, children }: OgAuthProviderProps) {
  const [client] = useState(() => {
    if (provided) return provided;
    if (!issuer || !appId) throw new Error("<OgAuthProvider> needs `issuer` and `appId`, or a `client`.");
    return createOgAuth({ issuer, appId });
  });
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);

  useEffect(() => {
    let cancelled = false;
    void client.start().then((action) => {
      if (!cancelled && action) setPendingAction(action);
    });
    return () => {
      cancelled = true;
      if (!provided) client.stop();
    };
  }, [client, provided]);

  const clearPendingAction = useCallback(() => setPendingAction(null), []);
  const value = useMemo(
    () => ({ client, pendingAction, clearPendingAction, appearance }),
    [client, pendingAction, clearPendingAction, appearance],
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
}

/** Headless sign-in, for building your own form. */
export function useSignIn(): UseSignInResult {
  const { client, pendingAction, clearPendingAction } = useOgAuthContext();
  const { isLoading, error, run, clearError } = useAction();
  const [challenge, setChallenge] = useState<string | null>(null);
  // A social sign-in can come back needing a second factor.
  const mfaToken = challenge ?? (pendingAction?.type === "mfa" ? pendingAction.mfaToken : null);

  const signIn = useCallback(
    async (email: string, password: string) => {
      const res = await run(() => client.signIn({ email, password }));
      if (res?.status === "mfaRequired") setChallenge(res.mfaToken);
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
    clearError();
    if (pendingAction?.type === "mfa") clearPendingAction();
  }, [clearError, pendingAction, clearPendingAction]);
  const signInWith = useCallback((provider: Provider, redirectUri?: string) => client.signInWith(provider, redirectUri), [client]);

  return { signIn, mfaRequired: mfaToken !== null, verifyMfa, signInWith, isLoading, error, reset };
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
