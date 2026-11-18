/** A task, as the API returns it. */
export interface Task {
  id: string;
  title: string;
  done: boolean;
  /** The user ID that created it (the token's `sub`). */
  created_by: string;
  /** Unix seconds, like every time this API returns. */
  created_at: number;
}

/** A webhook delivery we accepted, for GET /api/activity. */
export interface ActivityEvent {
  id: string;
  type: string;
  created_at: string;
}

/**
 * Tasks kept in memory, one list per organization. A real API would use a
 * database; the point here is that every read and write is keyed by the
 * organization from the verified token, never by anything the client sends.
 */
export class TaskStore {
  private byOrg = new Map<string, Task[]>();

  list(orgId: string): Task[] {
    return this.byOrg.get(orgId) ?? [];
  }

  add(orgId: string, title: string, createdBy: string): Task {
    const task: Task = { id: crypto.randomUUID(), title, done: false, created_by: createdBy, created_at: Math.floor(Date.now() / 1000) };
    this.byOrg.set(orgId, [...this.list(orgId), task]);
    return task;
  }

  setDone(orgId: string, id: string, done: boolean): Task | undefined {
    const task = this.list(orgId).find((t) => t.id === id);
    if (task) task.done = done;
    return task;
  }

  remove(orgId: string, id: string): boolean {
    const tasks = this.list(orgId);
    const next = tasks.filter((t) => t.id !== id);
    this.byOrg.set(orgId, next);
    return next.length !== tasks.length;
  }

  summary(): { org_id: string; total: number; done: number }[] {
    return [...this.byOrg].map(([org_id, tasks]) => ({ org_id, total: tasks.length, done: tasks.filter((t) => t.done).length }));
  }
}

/** The latest webhook events, newest first. */
export class ActivityLog {
  private events: ActivityEvent[] = [];
  private readonly limit: number;

  constructor(limit = 20) {
    this.limit = limit;
  }

  /** Records an event once: Og-Auth retries deliveries, so the same ID can arrive twice. */
  record(e: ActivityEvent): void {
    if (this.events.some((x) => x.id === e.id)) return;
    this.events = [e, ...this.events].slice(0, this.limit);
  }

  latest(): ActivityEvent[] {
    return this.events;
  }
}
