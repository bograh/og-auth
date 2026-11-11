import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { adminApi, errorMessage, type App } from "../api";
import { Button, Dialog, ErrorNote, TextArea, TextField } from "../ui";

interface Appearance {
  logo_url?: string;
  color_primary?: string;
  color_primary_text?: string;
  color_background?: string;
  locale?: string;
  strings?: Record<string, string>;
}

const fields = [
  ["logo_url", "Logo URL", "https://cdn.example.com/logo.svg"],
  ["color_primary", "Button colour", "#0f172a"],
  ["color_primary_text", "Button text colour", "#ffffff"],
  ["color_background", "Page background", "#f5f6f8"],
  ["locale", "Language", "en"],
] as const;

/** Brands an app's sign-in pages (GAP-031): logo, colours, language, text. */
export function AppearanceButton({ app }: { app: App }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>Appearance</Button>
      {open && <AppearanceDialog app={app} onClose={() => setOpen(false)} />}
    </>
  );
}

function AppearanceDialog({ app, onClose }: { app: App; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const current = useQuery({ queryKey: ["appearance", app.id], queryFn: () => api<Appearance>(`/apps/${app.id}/appearance`) });
  return (
    <Dialog title={`Appearance of ${app.name}`} open onClose={onClose}>
      {current.data ? <AppearanceForm app={app} initial={current.data} onClose={onClose} /> : <ErrorNote>{current.isError ? errorMessage(current.error) : null}</ErrorNote>}
    </Dialog>
  );
}

function AppearanceForm({ app, initial, onClose }: { app: App; initial: Appearance; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const [form, setForm] = useState<Record<string, string>>(() => {
    const f: Record<string, string> = {};
    for (const [k] of fields) f[k] = initial[k] ?? "";
    f["strings"] = initial.strings ? JSON.stringify(initial.strings, null, 2) : "";
    return f;
  });
  const [stringsError, setStringsError] = useState("");
  const save = useMutation({
    mutationFn: (body: Appearance) => api<Appearance>(`/apps/${app.id}/appearance`, { method: "PUT", body }),
    onSuccess: onClose,
  });
  const submit = () => {
    const body: Appearance = {};
    for (const [k] of fields) if (form[k]) body[k] = form[k];
    if (form["strings"]?.trim()) {
      try {
        body.strings = JSON.parse(form["strings"]) as Record<string, string>;
      } catch {
        setStringsError("Texts must be a JSON object, such as {\"signInTitle\": \"Connexion\"}.");
        return;
      }
    }
    setStringsError("");
    save.mutate(body);
  };
  return (
    <form className="flex flex-col gap-3" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      <p className="text-sm text-slate-600">Shown on the hosted sign-in pages. Leave a field blank for the default.</p>
      {fields.map(([k, label, placeholder]) => (
        <TextField key={k} label={label} placeholder={placeholder} value={form[k] ?? ""} onChange={(e) => setForm({ ...form, [k]: e.target.value })}
          error={save.error && "fields" in save.error ? (save.error as { fields: Record<string, string> }).fields[k] : undefined} />
      ))}
      <TextArea label="Texts (JSON)" hint="Replace any of the components' texts by key; {1}, {2}… stand for values." rows={4} value={form["strings"] ?? ""}
        onChange={(v) => setForm({ ...form, strings: v })} />
      <ErrorNote>{stringsError || (save.isError && errorMessage(save.error))}</ErrorNote>
      <div className="flex justify-end gap-2">
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={save.isPending}>Save</Button>
      </div>
    </form>
  );
}
