import { OgAuthError } from "@og-auth/js";
import { SignIn, useOgAuth, useSession, useUser } from "@og-auth/react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import qrcode from "qrcode-generator";
import { useMemo, useState, type FormEvent, type ReactNode } from "react";

import { adminApi, errorMessage } from "../api";
import { Button, Copyable, ErrorNote, TextField } from "../ui";

function Centered({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-6 bg-slate-50 px-4 py-10">
      <div className="text-center">
        <p className="text-lg font-semibold text-slate-900">Og-Auth</p>
        <p className="text-sm text-slate-600">Admin dashboard</p>
      </div>
      {children}
    </div>
  );
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-7">
      <h1 className="text-lg font-semibold text-slate-900">{title}</h1>
      <div className="mt-3 flex flex-col gap-4 text-sm text-slate-700">{children}</div>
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
  return <div role="img" aria-label="QR code for your authenticator app" className="mx-auto w-44" dangerouslySetInnerHTML={{ __html: svg }} />;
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
        <ul className="grid grid-cols-2 gap-x-4 gap-y-1 rounded-md bg-slate-100 p-3 font-mono text-xs">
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
        <p className="mb-1 text-slate-600">Can’t scan? Enter this key instead:</p>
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

  // The admin API is the authority on whether this session may use it.
  const access = useQuery({
    queryKey: ["access", user?.id],
    enabled: isSignedIn,
    retry: false,
    queryFn: async () => {
      try {
        await adminApi(client)("/apps");
        return "ok" as const;
      } catch (err) {
        if (err instanceof OgAuthError && err.code === "mfa_required") return "mfa" as const;
        if (err instanceof OgAuthError && err.status === 403) return "forbidden" as const;
        throw err;
      }
    },
  });

  if (!isLoaded || (isSignedIn && access.isPending)) {
    return (
      <Centered>
        <p role="status" className="text-sm text-slate-600">
          Loading…
        </p>
      </Centered>
    );
  }
  if (!isSignedIn) {
    return (
      <Centered>
        <SignIn />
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
  if (access.data === "forbidden") {
    return (
      <Centered>
        <Panel title="This account doesn’t have admin access">
          <p>
            You’re signed in as {user?.email}. Ask an existing operator for access, or create an operator with{" "}
            <code className="rounded bg-slate-100 px-1 py-0.5 text-xs">og-auth admin create</code>.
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
