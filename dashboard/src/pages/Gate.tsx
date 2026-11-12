import { OgAuthError } from "@og-auth/js";
import { SignIn, SignUp, useOgAuth, useSession, useUser } from "@og-auth/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import qrcode from "qrcode-generator";
import { useMemo, useState, type FormEvent, type ReactNode } from "react";

import { adminApi, errorMessage } from "../api";
import { Logo } from "../Logo";
import { currentProject, setProject } from "../project";
import { navigate, useRoute } from "../router";
import { usePlatform } from "../workspace";
import { CreateWorkspace, useAcceptInvite } from "./Onboarding";
import { Button, Copyable, ErrorNote, TextField } from "../ui";

const points = [
  "Passwords, passkeys, social and enterprise SSO",
  "Organizations, roles and SCIM provisioning",
  "Tokens verified locally, revoked in seconds",
];

/** A split screen: the brand on a dark panel, the task on the right. */
function Centered({ children }: { children: ReactNode }) {
  return (
    <div className="grid min-h-screen bg-canvas lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
      <aside className="relative hidden overflow-hidden bg-side p-10 text-side-fg lg:flex lg:flex-col">
        <div
          aria-hidden
          className="absolute inset-0 opacity-[0.35] [background-image:linear-gradient(var(--side-line)_1px,transparent_1px),linear-gradient(90deg,var(--side-line)_1px,transparent_1px)] [background-size:40px_40px] [mask-image:radial-gradient(ellipse_at_30%_40%,black,transparent_75%)]"
        />
        <div aria-hidden className="absolute -bottom-40 -left-24 size-[28rem] rounded-full bg-accent opacity-20 blur-[120px]" />
        <div className="relative">
          <Logo tone="side" />
        </div>
        <div className="relative mt-auto max-w-sm">
          <p className="text-[26px] leading-[1.2] font-semibold tracking-[-0.02em] text-balance">The control room for your users and their sessions.</p>
          <ul className="mt-6 flex flex-col gap-2.5 text-[13.5px] text-side-muted">
            {points.map((p, i) => (
              <li key={p} className="flex animate-rise items-center gap-2.5" style={{ animationDelay: `${150 + i * 90}ms` }}>
                <span aria-hidden className="size-1.5 rounded-full bg-accent" />
                {p}
              </li>
            ))}
          </ul>
        </div>
      </aside>
      <main className="flex flex-col items-center justify-center gap-8 px-4 py-12">
        <div className="lg:hidden">
          <Logo />
        </div>
        <div className="flex w-full animate-rise justify-center">{children}</div>
        <p className="text-xs text-subtle">Admin dashboard</p>
      </main>
    </div>
  );
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="w-full max-w-md rounded-2xl border border-line bg-surface p-7 shadow-card">
      <h1 className="text-[17px] font-semibold tracking-tight text-fg">{title}</h1>
      <div className="mt-4 flex flex-col gap-4 text-[13.5px] leading-relaxed text-fg-2">{children}</div>
    </div>
  );
}

/** An SVG QR code for the authenticator secret, generated locally: the secret never leaves the page. */
function QrCode({ value }: { value: string }) {
  const svg = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(value);
    qr.make();
    return qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
  }, [value]);
  return <div role="img" aria-label="QR code for your authenticator app" className="mx-auto w-44 rounded-lg bg-white p-2" dangerouslySetInnerHTML={{ __html: svg }} />;
}

/** SEC-15: operators must use two-step verification before the admin API opens. */
function MfaSetup({ onDone }: { onDone: () => void }) {
  const client = useOgAuth();
  const [enrollment, setEnrollment] = useState<{ factor_id: string; secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await fn();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (recovery) {
    return (
      <Panel title="Save your recovery codes">
        <p>
          Each code signs you in once if you lose your authenticator. Store them somewhere safe, like a password manager. They won’t be shown
          again.
        </p>
        <ul className="grid grid-cols-2 gap-x-4 gap-y-1 rounded-md bg-surface-3 p-3 font-mono text-xs">
          {recovery.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <Copyable value={recovery.join("\n")} label="recovery codes" />
        <Button variant="primary" onClick={onDone}>
          I’ve saved them
        </Button>
      </Panel>
    );
  }

  if (!enrollment) {
    return (
      <Panel title="Set up two-step verification">
        <p>Admin access requires a second step at sign-in. You’ll need an authenticator app such as Google Authenticator, 1Password or Authy.</p>
        <ErrorNote>{error}</ErrorNote>
        <Button variant="primary" disabled={busy} onClick={() => void run(async () => setEnrollment(await client.enrollTotp("Dashboard")))}>
          {busy ? "Starting…" : "Set up authenticator"}
        </Button>
        <Button onClick={() => void client.signOut()}>Sign out</Button>
      </Panel>
    );
  }

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const codes = await client.confirmTotp(enrollment.factor_id, code.trim());
      if (codes) setRecovery(codes);
      else onDone();
    });
  };
  return (
    <Panel title="Scan with your authenticator app">
      <QrCode value={enrollment.otpauth_uri} />
      <div>
        <p className="mb-1 text-muted">Can’t scan? Enter this key instead:</p>
        <Copyable value={enrollment.secret} label="setup key" />
      </div>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <TextField
          label="6-digit code from the app"
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          value={code}
          onChange={(e) => setCode(e.target.value)}
          error={error || undefined}
        />
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? "Checking…" : "Turn on two-step verification"}
        </Button>
      </form>
    </Panel>
  );
}

/**
 * Decides what the visitor sees: the sign-in form, MFA setup, a "no access"
 * notice, or the dashboard itself.
 */
export function Gate({ children }: { children: ReactNode }) {
  const client = useOgAuth();
  const { isLoaded, isSignedIn, signOut } = useSession();
  const { user } = useUser();
  const queryClient = useQueryClient();
  const route = useRoute();
  const selfServe = usePlatform().data?.self_serve ?? false;
  // #/invite/<token> from an invitation email; #/sign-up/<token> keeps it
  // while the invitee creates an account.
  const inviteToken = route[0] === "invite" || route[0] === "sign-up" ? route[1] : undefined;
  const accept = useAcceptInvite(inviteToken, isSignedIn === true);

  // The admin API is the authority on whether this session may use it.
  const access = useQuery({
    queryKey: ["access", user?.id],
    enabled: isSignedIn,
    retry: false,
    queryFn: async () => {
      const probe = () => adminApi(client)("/apps").then(() => null, (err: unknown) => err);
      let err = await probe();
      if (err instanceof OgAuthError && err.code === "workspace_suspended" && currentProject()) {
        // A remembered project in a suspended workspace: try where the
        // account lands by default, which prefers an active workspace.
        setProject("");
        err = await probe();
      }
      if (err === null) return "ok" as const;
      if (err instanceof OgAuthError && err.code === "workspace_suspended") return "suspended" as const;
      if (err instanceof OgAuthError && err.code === "mfa_required") return "mfa" as const;
      if (err instanceof OgAuthError && err.status === 403) return "forbidden" as const;
      throw err;
    },
  });

  if (!isLoaded || (isSignedIn && access.isPending)) {
    return (
      <Centered>
        <p role="status" className="text-sm text-muted">
          Loading…
        </p>
      </Centered>
    );
  }
  if (!isSignedIn) {
    const signUpUrl = inviteToken ? `#/sign-up/${inviteToken}` : "#/sign-up";
    const signInUrl = inviteToken ? `#/invite/${inviteToken}` : "#/sign-in";
    return (
      <Centered>
        <div className="flex w-full max-w-[400px] flex-col gap-4">
          {inviteToken && (
            <p role="status" className="rounded-lg border border-accent/30 bg-accent-soft px-3.5 py-2.5 text-[13px] text-fg-2">
              You’ve been invited to a workspace. Sign in, or create an account, with the address the invitation was sent to.
            </p>
          )}
          {selfServe && route[0] === "sign-up" ? <SignUp signInUrl={signInUrl} /> : <SignIn {...(selfServe ? { signUpUrl } : {})} />}
        </div>
      </Centered>
    );
  }
  if (inviteToken && (accept.isPending || accept.isFetching)) {
    return (
      <Centered>
        <p role="status" className="text-sm text-muted">
          Joining the workspace…
        </p>
      </Centered>
    );
  }
  if (inviteToken && accept.isError) {
    return (
      <Centered>
        <Panel title="This invitation can’t be used">
          <p>{errorMessage(accept.error)}</p>
          <Button variant="primary" onClick={() => navigate("users")}>
            Continue
          </Button>
        </Panel>
      </Centered>
    );
  }
  if (access.isError) {
    return (
      <Centered>
        <Panel title="Can’t reach the server">
          <p>{errorMessage(access.error)}</p>
          <Button variant="primary" onClick={() => void access.refetch()}>
            Try again
          </Button>
        </Panel>
      </Centered>
    );
  }
  if (access.data === "mfa") {
    return (
      <Centered>
        <MfaSetup onDone={() => void queryClient.invalidateQueries({ queryKey: ["access"] })} />
      </Centered>
    );
  }
  if (access.data === "suspended") {
    return (
      <Centered>
        <Panel title="This workspace is suspended">
          <p>Its dashboard and its apps’ sign-in are paused. Contact the service’s support to restore it.</p>
          <Button variant="primary" onClick={() => void signOut()}>
            Sign out
          </Button>
        </Panel>
      </Centered>
    );
  }
  if (access.data === "forbidden" && selfServe) {
    return (
      <Centered>
        <CreateWorkspace
          panel={(title, body) => <Panel title={title}>{body}</Panel>}
          onSignOut={() => void signOut()}
        />
      </Centered>
    );
  }
  if (access.data === "forbidden") {
    return (
      <Centered>
        <Panel title="This account doesn’t have admin access">
          <p>
            You’re signed in as {user?.email}. Ask an existing operator for access, or create an operator with{" "}
            <code className="rounded bg-surface-3 px-1 py-0.5 text-xs">og-auth admin create</code>.
          </p>
          <Button variant="primary" onClick={() => void signOut()}>
            Sign out
          </Button>
        </Panel>
      </Centered>
    );
  }
  return <>{children}</>;
}
