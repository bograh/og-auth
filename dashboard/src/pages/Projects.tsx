import { useOgAuth } from "@og-auth/react";
import { ChevronsUpDown } from "lucide-react";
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

/** Production or development, for a workspace project. */
function EnvironmentToggle({ current, production, development, onSwitch }: { current: string; production: Project; development: Project; onSwitch: (id: string) => void }) {
  const envs = [
    { project: production, label: "Production" },
    { project: development, label: "Development" },
  ];
  return (
    <div role="radiogroup" aria-label="Environment" className="mt-2 grid grid-cols-2 gap-0.5 rounded-lg bg-side-2 p-0.5">
      {envs.map(({ project, label }) => (
        <button
          key={project.id}
          type="button"
          role="radio"
          aria-checked={current === project.id}
          onClick={() => current !== project.id && onSwitch(project.id)}
          className="flex h-7 items-center justify-center gap-1.5 rounded-md text-[12px] font-medium text-side-muted transition-colors hover:text-side-fg aria-checked:bg-side-3 aria-checked:text-side-fg"
        >
          <span aria-hidden className={`size-1.5 rounded-full ${project.environment === "development" ? "bg-warn" : "bg-success"}`} />
          {label}
        </button>
      ))}
    </div>
  );
}

/**
 * The project picker at the top of the sidebar. A label while only one
 * project exists. Workspace projects are picked once, with their
 * environment below.
 */
export function ProjectSwitcher() {
  const projects = useProjects();
  const selected = useProject();
  const me = useMe();
  const switchTo = useSwitchProject();
  const all = projects.data?.data ?? [];
  const inWorkspace = !!me?.workspace;
  const value = selected || me?.project?.id || DEFAULT_PROJECT_ID;
  const current = all.find((p) => p.id === value) ?? me?.project;
  const options = inWorkspace ? all.filter((p) => p.environment !== "development") : all;
  const productionId = current?.production_id ?? current?.id ?? value;
  const production = all.find((p) => p.id === productionId);
  const development = all.find((p) => p.production_id === productionId);
  const initial = ((inWorkspace ? production?.name : current?.name) ?? "P").charAt(0).toUpperCase();
  const badge = (
    <span aria-hidden className="grid size-6 shrink-0 place-items-center rounded-md bg-side-3 text-[11px] font-semibold text-side-fg">
      {initial}
    </span>
  );
  return (
    <div>
      {me?.workspace && (
        <p className="mb-1.5 truncate px-1 text-[11px] font-medium tracking-[0.08em] text-side-muted/70 uppercase">{me.workspace.name}</p>
      )}
      {options.length < 2 ? (
        <div className="flex h-10 items-center gap-2.5 rounded-lg border border-side-line px-2.5">
          {badge}
          <span className="min-w-0 truncate text-[13px] font-medium text-side-fg">{(inWorkspace ? production?.name : current?.name) ?? "Default"}</span>
        </div>
      ) : (
        <label className="relative flex h-10 items-center gap-2.5 rounded-lg border border-side-line px-2.5 transition-colors focus-within:border-accent hover:bg-side-2">
          <span className="sr-only">Project</span>
          {badge}
          <select
            value={inWorkspace ? productionId : value}
            onChange={(e) => switchTo(e.target.value)}
            className="min-w-0 flex-1 cursor-pointer appearance-none truncate bg-transparent pr-5 text-[13px] font-medium text-side-fg outline-none [&>option]:bg-side [&>option]:text-side-fg"
          >
            {options.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <ChevronsUpDown aria-hidden className="pointer-events-none absolute right-2.5 size-3.5 text-side-muted" />
        </label>
      )}
      {inWorkspace && production && development && (
        <EnvironmentToggle current={value} production={production} development={development} onSwitch={switchTo} />
      )}
    </div>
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

  const inWorkspace = !!me?.workspace;
  const create = useMutation({
    mutationFn: () => api<Project>("/projects", { body: inWorkspace ? { name: form.name } : form.body() }),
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
      const current = me?.project;
      if (current && (current.id === p.id || current.production_id === p.id)) switchTo(inWorkspace ? "" : DEFAULT_PROJECT_ID);
      else void qc.invalidateQueries({ queryKey: ["projects"] });
    },
  });

  const canManage = (me?.can_manage_projects ?? false) || me?.workspace?.role === "owner" || me?.workspace?.role === "admin";
  const all = projects.data?.data ?? [];
  // A workspace's projects are listed once, by their production environment.
  const rows = inWorkspace ? all.filter((p) => p.environment !== "development") : all;
  const devOf = (p: Project) => all.find((d) => d.production_id === p.id);
  const isCurrent = (p: Project) => me?.project?.id === p.id || (inWorkspace && me?.project?.production_id === p.id);
  return (
    <>
      <PageHeader
        title="Projects"
        description={
          inWorkspace
            ? "Each project has a production and a development environment, each with its own users, apps, keys and settings. Build against development; your customers sign in to production."
            : "Each project is a separate user pool with its own apps, users, organizations, roles, webhooks, social sign-in and emails. The same email address can have an account in each."
        }
        actions={canManage && <Button variant="primary" onClick={() => setCreating(true)}>New project</Button>}
      />
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {projects.isError ? (
          <div className="p-5"><ErrorNote>{errorMessage(projects.error)}</ErrorNote></div>
        ) : !projects.data ? (
          <Empty>Loading…</Empty>
        ) : (
          <Table label="Projects" head={["Name", inWorkspace ? "Environments" : "Slug", "Created", ""]}>
            {rows.map((p) => (
              <tr key={p.id}>
                <td className={cell}>
                  <span className="font-medium">{p.name}</span>{" "}
                  {isCurrent(p) && <Badge tone="green">Current</Badge>}
                </td>
                <td className={`${cell} font-mono text-xs`}>
                  {inWorkspace ? (
                    <span className="inline-flex flex-wrap gap-1.5">
                      <Badge tone="slate">{p.slug}</Badge>
                      {devOf(p) && <Badge tone="amber">{devOf(p)?.slug}</Badge>}
                    </span>
                  ) : (
                    p.slug
                  )}
                </td>
                <td className={`${cell} text-muted`}>{formatDate(p.created_at)}</td>
                <td className={`${cell} text-right whitespace-nowrap`}>
                  <span className="inline-flex gap-2">
                    {!isCurrent(p) && <Button onClick={() => switchTo(p.id)}>Switch to</Button>}
                    {canManage && (
                      <Button onClick={() => { setRenaming(p); setNewName(p.name); }}>Rename</Button>
                    )}
                    {canManage && p.id !== DEFAULT_PROJECT_ID && !(inWorkspace && rows.length < 2) && (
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
          {inWorkspace ? (
            <p className="text-[13px] text-subtle">
              Creates <span className="font-mono">{form.slug || "project"}</span> (production) and{" "}
              <span className="font-mono">{(form.slug || "project") + "-dev"}</span> (development). A number is added if a slug is taken.
            </p>
          ) : (
          <TextField
            label="Slug"
            pattern="[a-z0-9][a-z0-9\-]{0,62}"
            placeholder="project"
            hint={`${form.edited ? "Lower-case letters, digits and hyphens; leave it empty to have one made from the name." : "Made from the name, with a number added if it’s taken."} It can’t be changed later.`}
            value={form.slug}
            onChange={(e) => form.setSlug(e.target.value)}
          />
          )}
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
          <p className="text-sm text-muted">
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
