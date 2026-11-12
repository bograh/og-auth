import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { adminApi, errorMessage, type App } from "../api";
import { Button, Dialog, ErrorNote, TextArea, TextField } from "../ui";

interface Options {
  subject_type: "public" | "pairwise";
  post_logout_redirect_uris: string[];
  backchannel_logout_uri: string | null;
}

const lines = (s: string) => s.split("\n").map((l) => l.trim()).filter(Boolean);

/** A relying party's protocol options (GAP-025). */
export function OidcClientButton({ app }: { app: App }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>Sign-in options</Button>
      {open && <OptionsDialog app={app} onClose={() => setOpen(false)} />}
    </>
  );
}

function OptionsDialog({ app, onClose }: { app: App; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const current = useQuery({ queryKey: ["oidc-client", app.id], queryFn: () => api<Options>(`/apps/${app.id}/oidc-client`) });
  return (
    <Dialog title={`Sign-in options for ${app.name}`} open onClose={onClose}>
      {current.data ? <OptionsForm app={app} initial={current.data} onClose={onClose} /> : <ErrorNote>{current.isError ? errorMessage(current.error) : null}</ErrorNote>}
    </Dialog>
  );
}

function OptionsForm({ app, initial, onClose }: { app: App; initial: Options; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const [subject, setSubject] = useState(initial.subject_type);
  const [logoutURIs, setLogoutURIs] = useState(initial.post_logout_redirect_uris.join("\n"));
  const [backchannel, setBackchannel] = useState(initial.backchannel_logout_uri ?? "");
  const save = useMutation({
    mutationFn: () =>
      api<Options>(`/apps/${app.id}/oidc-client`, {
        method: "PUT",
        body: { subject_type: subject, post_logout_redirect_uris: lines(logoutURIs), backchannel_logout_uri: backchannel.trim() || null },
      }),
    onSuccess: onClose,
  });
  return (
    <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <div className="flex flex-col gap-1 text-sm">
        <label htmlFor="subject-type" className="font-medium">User IDs this app sees</label>
        <select id="subject-type" value={subject} onChange={(e) => setSubject(e.target.value as Options["subject_type"])} className="rounded-md border border-line-strong bg-surface px-3 py-2">
          <option value="public">The user’s ID (public)</option>
          <option value="pairwise">An ID only this app sees (pairwise)</option>
        </select>
      </div>
      <TextArea label="After sign-out, allow returning to" hint="One URL per line (post_logout_redirect_uri)." value={logoutURIs} onChange={setLogoutURIs} />
      <TextField label="Back-channel logout URL" hint="Receives a logout token when one of this app’s sessions ends." value={backchannel} onChange={(e) => setBackchannel(e.target.value)} />
      <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={save.isPending}>Save</Button>
      </div>
    </form>
  );
}
