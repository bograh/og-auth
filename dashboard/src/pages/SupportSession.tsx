import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { adminApi, errorMessage, formatDate, type App } from "../api";
import { Button, Copyable, Dialog, ErrorNote, TextField } from "../ui";

interface Impersonation {
  access_token: string;
  refresh_token: string;
  session_id: string;
  session_expires_at: string;
  handoff_url?: string;
}

const browserApp = (a: App) => a.type === "spa" || a.type === "web";

/**
 * Starts a support session as the user (impersonation). The reason is
 * audited, and the session shows in the user's own session list. Browser
 * apps open through a one-time link; other apps get tokens to paste into a
 * development build.
 */
export function SupportSessionButton({ userId, email }: { userId: string; email: string }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ data: App[] }>("/apps") });
  const [open, setOpen] = useState(false);
  const [appId, setAppId] = useState("");
  const [redirect, setRedirect] = useState("");
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState("15");
  const [result, setResult] = useState<Impersonation | null>(null);
  const app = apps.data?.data.find((a) => a.id === appId);

  const start = useMutation({
    mutationFn: () =>
      api<Impersonation>(`/users/${userId}/impersonate`, {
        body: { app_id: appId, reason, minutes: Number(minutes), ...(app && browserApp(app) && redirect ? { redirect_uri: redirect } : {}) },
      }),
    onSuccess: (r) => {
      setResult(r);
      void qc.invalidateQueries({ queryKey: ["user", userId] });
    },
  });
  const end = useMutation({
    mutationFn: (sid: string) => api(`/sessions/${sid}`, { method: "DELETE" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["user", userId] });
      close();
    },
  });
  const close = () => {
    setOpen(false);
    setResult(null);
    setReason("");
    start.reset();
    end.reset();
  };
  const chooseApp = (id: string) => {
    setAppId(id);
    setRedirect(apps.data?.data.find((a) => a.id === id)?.redirect_uris[0] ?? "");
  };

  return (
    <>
      <Button onClick={() => setOpen(true)}>Start support session</Button>
      <Dialog title={result ? "Support session started" : `Sign in as ${email}?`} open={open} onClose={close}>
        {result ? (
          <div className="flex flex-col gap-4 text-sm">
            <p className="text-slate-600">
              The session ends at {formatDate(result.session_expires_at)}. Password, email and two-step changes are blocked in it, and
              the user can see it in their session list.
            </p>
            {result.handoff_url ? (
              <div className="flex flex-col gap-1">
                <p className="font-medium">Open this link in a private window within two minutes</p>
                <p className="text-slate-600">It works once. A private window keeps your own dashboard session separate.</p>
                <Copyable value={result.handoff_url} label="support link" />
              </div>
            ) : (
              <div className="flex flex-col gap-2">
                <p className="text-slate-600">Paste these into a development build of the app. They aren’t shown again.</p>
                <Copyable value={result.access_token} label="access token" />
                <Copyable value={result.refresh_token} label="refresh token" />
              </div>
            )}
            <ErrorNote>{end.isError && errorMessage(end.error)}</ErrorNote>
            <div className="flex justify-end gap-2">
              <Button variant="danger" disabled={end.isPending} onClick={() => end.mutate(result.session_id)}>
                End session now
              </Button>
              <Button variant="primary" onClick={close}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); start.mutate(); }}>
            <p className="text-sm text-slate-600">You act as this user in one app, for a limited time. The reason is recorded in the audit log.</p>
            <div className="flex flex-col gap-1 text-sm">
              <label htmlFor="support-app" className="font-medium">App</label>
              <select id="support-app" required value={appId} onChange={(e) => chooseApp(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
                <option value="">Choose an app…</option>
                {apps.data?.data.filter((a) => a.type !== "m2m" && a.type !== "oidc").map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
            </div>
            {app && browserApp(app) && app.redirect_uris.length > 0 && (
              <div className="flex flex-col gap-1 text-sm">
                <label htmlFor="support-redirect" className="font-medium">Open at</label>
                <select id="support-redirect" value={redirect} onChange={(e) => setRedirect(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
                  {app.redirect_uris.map((u) => <option key={u} value={u}>{u}</option>)}
                </select>
              </div>
            )}
            <TextField label="Reason" hint="For example, the support ticket number." required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
            <TextField label="Minutes" type="number" min={1} max={60} required value={minutes} onChange={(e) => setMinutes(e.target.value)} />
            <ErrorNote>{start.isError && errorMessage(start.error)}</ErrorNote>
            <div className="flex justify-end gap-2">
              <Button onClick={close}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={start.isPending}>
                Start session
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </>
  );
}
