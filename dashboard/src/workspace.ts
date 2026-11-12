import { OgAuthError, type OgAuthClient } from "@og-auth/js";
import { useOgAuth } from "@og-auth/react";
import { useQuery } from "@tanstack/react-query";

import type { Project } from "./api";

export type WorkspaceRole = "owner" | "admin" | "member";
export interface Workspace {
  id: string;
  slug: string;
  name: string;
  plan: "free" | "pro" | "enterprise";
  created_at: string;
  /** Set while the deployment's operators have suspended it. */
  suspended_at?: string | null;
}
export interface MyWorkspace extends Workspace {
  role: WorkspaceRole;
}

/** Calls the signed-in account's own API (/v1/...), outside any project. */
export function accountApi(client: OgAuthClient) {
  return async function call<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
    let res: Response;
    try {
      res = await client.fetch(`${client.issuer}/v1${path}`, {
        method: init.method ?? (init.body === undefined ? "GET" : "POST"),
        headers: init.body === undefined ? {} : { "Content-Type": "application/json" },
        ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
      });
    } catch {
      throw new OgAuthError(0, "network_error", "Can’t reach the server. Check your connection and try again.");
    }
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const fields: Record<string, string> = {};
      for (const f of (body["errors"] as { field: string; message: string }[] | undefined) ?? []) fields[f.field] = f.message;
      throw new OgAuthError(res.status, String(body["code"] ?? "request_failed"), String(body["detail"] || "Something went wrong. Try again."), fields);
    }
    return body as T;
  };
}

/** Whether this deployment lets people sign up and create workspaces. */
export function usePlatform() {
  const client = useOgAuth();
  return useQuery({
    queryKey: ["platform"],
    staleTime: Infinity,
    queryFn: async () => {
      const res = await client.fetch(`${client.issuer}/v1/platform`).catch(() => null);
      if (!res?.ok) return { self_serve: false };
      return (await res.json()) as { self_serve: boolean };
    },
  });
}

/**
 * Workspace projects come in pairs. Returns the production project for any
 * environment, and the other environment of the pair, from a project list.
 */
export function pairOf(projects: Project[], id: string): { production?: Project; development?: Project } {
  const p = projects.find((x) => x.id === id);
  if (!p) return {};
  const production = p.production_id ? projects.find((x) => x.id === p.production_id) : p;
  const development = production ? projects.find((x) => x.production_id === production.id) : undefined;
  return { ...(production ? { production } : {}), ...(development ? { development } : {}) };
}

export const roleLabels: Record<WorkspaceRole, string> = { owner: "Owner", admin: "Admin", member: "Member" };
