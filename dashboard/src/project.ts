import { useSyncExternalStore } from "react";

/**
 * The project the dashboard acts in (multi-project tenancy), sent as the
 * Og-Auth-Project header. "" means the server's default project. Remembered
 * per browser; storage may be unavailable (private windows), so it only
 * ever falls back to the default.
 */
const STORAGE_KEY = "og-auth:project";
const listeners = new Set<() => void>();

function read(): string {
  try {
    return window.localStorage.getItem(STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

let current = typeof window === "undefined" ? "" : read();

export function currentProject(): string {
  return current;
}

export function setProject(id: string): void {
  current = id;
  try {
    if (id) window.localStorage.setItem(STORAGE_KEY, id);
    else window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Not remembered; the choice still holds for this tab.
  }
  for (const l of listeners) l();
}

export function useProject(): string {
  return useSyncExternalStore(
    (notify) => {
      listeners.add(notify);
      return () => listeners.delete(notify);
    },
    () => current,
    () => "",
  );
}
