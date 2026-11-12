import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, errorMessage, formatDate, type Project } from "../api";
import { setProject, useProject } from "../project";
import { navigate } from "../router";
import { useMe } from "../scopes";
import { useNameAndSlug } from "../slug";
import { Badge, Button, cell, Dialog, Empty, ErrorNote, PageHeader, Table, TextField } from "../ui";

const DEFAULT_PROJECT_ID = "00000000-0000-0000-0000-000000000001";

function useProjects() {
  const api = adminApi(useOgAuth());
  return useQuery({ queryKey: ["projects"], queryFn: () => api<{ data: Project[] }>("/projects"), staleTime: 30_000 });
}

/**
 * Switching projects drops every cached answer, so nothing from one project
 * is ever shown while looking at another.
 */
function useSwitchProject() {
  const qc = useQueryClient();
  return (id: string) => {
    setProject(id === DEFAULT_PROJECT_ID ? "" : id);
    qc.clear();
    navigate("users");
  };
}

/** The project picker in the header. Hidden while only one project exists. */
export function ProjectSwitcher() {
  const projects = useProjects();
  const selected = useProject();
  const me = useMe();
  const switchTo = useSwitchProject();
  const list = projects.data?.data ?? [];
  if (list.length < 2) return null;
  const value = selected || me?.project?.id || DEFAULT_PROJECT_ID;
  return (
    <label className="flex items-center gap-2 text-sm">
      <span className="sr-only">Project</span>
      <select
        value={value}
        onChange={(e) => switchTo(e.target.value)}
        className="max-w-48 rounded-md border border-slate-300 bg-white px-2 py-1.5 text-sm"
      >
        {list.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </select>
    </label>
  );
}

export function ProjectsPage() {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const me = useMe();
  const projects = useProjects();
  const switchTo = useSwitchProject();
  const [creating, setCreating] = useState(false);
  const form = useNameAndSlug();
  const [renaming, setRenaming] = useState<Project | null>(null);
  const [newName, setNewName] = useState("");
  const [deleting, setDeleting] = useState<Project | null>(null);
  const [typed, setTyped] = useState("");

  const create = useMutation({
    mutationFn: () => api<Project>("/projects", { body: form.body() }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      setCreating(false);
      form.reset();
    },
  });
  const rename = useMutation({
    mutationFn: (p: Project) => api<Project>(`/projects/${p.id}`, { method: "PATCH", body: { name: newName } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["projects"] });
      setRenaming(null);
    },
  });
  const remove = useMutation({
    mutationFn: (p: Project) => api(`/projects/${p.id}`, { method: "DELETE" }),
    onSuccess: (_, p) => {
      setDeleting(null);
      setTyped("");
      if (me?.project?.id === p.id) switchTo(DEFAULT_PROJECT_ID);
      else void qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });

  const canManage = me?.can_manage_projects ?? false;
  return (
    <>
      <PageHeader
        title="Projects"
        description="Each project is a separate user pool with its own apps, users, organizations, roles, webhooks, social sign-in and emails. The same email address can have an account in each."
        actions={canManage && <Button variant="primary" onClick={() => setCreating(true)}>New project</Button>}
      />
      <section className="rounded-lg border border-slate-200 bg-white">
        {projects.isError ? (
          <div className="p-5"><ErrorNote>{errorMessage(projects.error)}</ErrorNote></div>
        ) : !projects.data ? (
          <Empty>Loading…</Empty>
        ) : (
          <Table label="Projects" head={["Name", "Slug", "Created", ""]}>
            {projects.data.data.map((p) => (
              <tr key={p.id}>
                <td className={cell}>
                  <span className="font-medium">{p.name}</span>{" "}
                  {me?.project?.id === p.id && <Badge tone="green">Current</Badge>}
                </td>
                <td className={`${cell} font-mono text-xs`}>{p.slug}</td>
                <td className={`${cell} text-slate-600`}>{formatDate(p.created_at)}</td>
                <td className={`${cell} text-right whitespace-nowrap`}>
                  <span className="inline-flex gap-2">
                    {me?.project?.id !== p.id && <Button onClick={() => switchTo(p.id)}>Switch to</Button>}
                    {canManage && (
                      <Button onClick={() => { setRenaming(p); setNewName(p.name); }}>Rename</Button>
                    )}
                    {canManage && p.id !== DEFAULT_PROJECT_ID && (
                      <Button variant="danger" onClick={() => { setDeleting(p); setTyped(""); }}>Delete</Button>
                    )}
                  </span>
                </td>
              </tr>
            ))}
          </Table>
        )}
      </section>

      <Dialog title="New project" open={creating} onClose={() => setCreating(false)}>
        <form className="flex flex-col gap-4" onSubmit={(e: FormEvent) => { e.preventDefault(); create.mutate(); }}>
          <TextField label="Name" required value={form.name} onChange={(e) => form.setName(e.target.value)} />
          <TextField
            label="Slug"
            pattern="[a-z0-9][a-z0-9\-]{0,62}"
            placeholder="project"
            hint={`${form.edited ? "Lower-case letters, digits and hyphens; leave it empty to have one made from the name." : "Made from the name, with a number added if it’s taken."} It can’t be changed later.`}
            value={form.slug}
            onChange={(e) => form.setSlug(e.target.value)}
          />
          <ErrorNote>{create.isError && errorMessage(create.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setCreating(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={create.isPending}>Create project</Button>
          </div>
        </form>
      </Dialog>

      <Dialog title={`Rename ${renaming?.name ?? ""}`} open={renaming !== null} onClose={() => setRenaming(null)}>
        <form className="flex flex-col gap-4" onSubmit={(e: FormEvent) => { e.preventDefault(); if (renaming) rename.mutate(renaming); }}>
          <TextField label="Name" required value={newName} onChange={(e) => setNewName(e.target.value)} />
          <ErrorNote>{rename.isError && errorMessage(rename.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setRenaming(null)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={rename.isPending}>Save</Button>
          </div>
        </form>
      </Dialog>

      <Dialog title={`Delete ${deleting?.name ?? ""}?`} open={deleting !== null} onClose={() => setDeleting(null)}>
        <form className="flex flex-col gap-4" onSubmit={(e: FormEvent) => { e.preventDefault(); if (deleting) remove.mutate(deleting); }}>
          <p className="text-sm text-slate-600">
            This permanently deletes every user, app, organization, API key and webhook in the project, and signs its users out
            at once. It can’t be undone.
          </p>
          <TextField
            label={`Type ${deleting?.slug ?? ""} to confirm`}
            autoComplete="off"
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
          />
          <ErrorNote>{remove.isError && errorMessage(remove.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setDeleting(null)}>Cancel</Button>
            <Button type="submit" variant="danger" disabled={remove.isPending || typed !== deleting?.slug}>Delete project</Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}
