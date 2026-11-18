import { RequireRole, useOrganization } from "@og-auth/react";
import { useCallback, useEffect, useId, useState, type FormEvent } from "react";

import { ApiError, describe, relative, useApi, type Task } from "../api";
import { Notice, PanelHeader, SdkNote } from "../ui";

export function TasksPanel() {
  const { orgId, organizations, isLoading: orgsLoading } = useOrganization();
  const orgName = organizations.find((o) => o.organization.id === orgId)?.organization.name;

  return (
    <section className="panel">
      <PanelHeader title={orgName ? `${orgName}'s tasks` : "Tasks"}>Everyone in the organization shares one list.</PanelHeader>
      {orgId ? (
        // Keyed by organization: switching starts from a fresh list.
        <TaskList key={orgId} />
      ) : (
        <div className="empty">
          <h3>Tasks live in an organization</h3>
          {orgsLoading ? (
            <p>Loading your organizations…</p>
          ) : organizations.length > 0 ? (
            <p>
              You're in your personal account, where your token carries no roles or permissions, so the API answers{" "}
              <code>403 insufficient_permission</code>. Choose an organization with the switcher at the top of the page.
            </p>
          ) : (
            <p>
              You don't belong to any organization yet. Ask an admin to invite you, or run <code>node examples/setup.mjs</code> to create
              the demo organization and add yourself.
              {import.meta.env.MODE === "sandbox" ? " In the sandbox, use Sandbox tools → Your role in Acme instead." : ""}
            </p>
          )}
          <SdkNote>
            <code>useOrganization()</code> reads <code>org_id</code> from the token; <code>&lt;OrganizationSwitcher&gt;</code> gets a new
            token for the organization you pick.
          </SdkNote>
        </div>
      )}
    </section>
  );
}

function TaskList() {
  const api = useApi();
  const [tasks, setTasks] = useState<Task[] | null>(null);
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const inputId = useId();

  const load = useCallback(async () => {
    try {
      setTasks((await api<{ tasks: Task[] }>("/api/tasks")).tasks);
      setError("");
    } catch (err) {
      setError(describe(err));
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  async function add(e: FormEvent) {
    e.preventDefault();
    if (!title.trim()) return;
    setBusy(true);
    try {
      const task = await api<Task>("/api/tasks", { method: "POST", body: { title } });
      setTasks((ts) => [...(ts ?? []), task]);
      setTitle("");
      setError("");
      setStatus(`Added "${task.title}".`);
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  }

  async function toggle(task: Task) {
    try {
      const updated = await api<Task>(`/api/tasks/${encodeURIComponent(task.id)}`, { method: "PATCH", body: { done: !task.done } });
      setTasks((ts) => ts?.map((t) => (t.id === task.id ? updated : t)) ?? null);
      setError("");
    } catch (err) {
      setError(describe(err));
      if (err instanceof ApiError && err.code === "not_found") void load();
    }
  }

  async function remove(task: Task) {
    try {
      await api(`/api/tasks/${encodeURIComponent(task.id)}`, { method: "DELETE" });
      setTasks((ts) => ts?.filter((t) => t.id !== task.id) ?? null);
      setError("");
      setStatus(`Deleted "${task.title}".`);
    } catch (err) {
      // The button is only shown to tasks:admin, but the API decides: roles
      // can change after the token was issued, and the UI can be bypassed.
      setError(err instanceof ApiError && err.code === "insufficient_permission" ? "Only admins can delete tasks, and the API says you're not one." : describe(err));
      if (err instanceof ApiError && err.code === "not_found") void load();
    }
  }

  const open = tasks?.filter((t) => !t.done).length ?? 0;

  return (
    <>
      <form className="add-task" onSubmit={(e) => void add(e)}>
        <label htmlFor={inputId} className="visually-hidden">
          New task
        </label>
        <input
          id={inputId}
          className="input"
          placeholder="Add a task…"
          maxLength={200}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          autoComplete="off"
        />
        <button type="submit" className="button button-primary" disabled={busy || !title.trim()}>
          Add
        </button>
      </form>
      <Notice>{error}</Notice>
      {/* Announced to screen readers only: the list itself shows the change. */}
      <p className="visually-hidden" role="status" aria-live="polite">
        {status}
      </p>

      {tasks === null ? (
        !error && <p className="muted">Loading tasks…</p>
      ) : tasks.length === 0 ? (
        <p className="empty-inline">No tasks yet. Add the first one above.</p>
      ) : (
        <>
          <p className="muted count">
            {open} open · {tasks.length - open} done
          </p>
          <ul className="task-list">
            {tasks.map((t) => (
              <li key={t.id} className={t.done ? "task done" : "task"}>
                <label className="task-check">
                  <input type="checkbox" checked={t.done} onChange={() => void toggle(t)} />
                  <span className="task-title">{t.title}</span>
                </label>
                <span className="task-meta">{relative(t.created_at)}</span>
                <RequireRole role="tasks:admin">
                  <button type="button" className="button button-ghost button-small" onClick={() => void remove(t)} aria-label={`Delete "${t.title}"`}>
                    Delete
                  </button>
                </RequireRole>
              </li>
            ))}
          </ul>
        </>
      )}
      <SdkNote>
        Requests go through <code>useSession().fetch</code>, which adds the access token and refreshes it on a 401. The Delete button is
        wrapped in <code>&lt;RequireRole role="tasks:admin"&gt;</code>, which only hides it: the API checks <code>tasks:delete</code> itself.
      </SdkNote>
    </>
  );
}
