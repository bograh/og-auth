import { useSyncExternalStore } from "react";

/** A minimal hash router: `#/users/123` → `["users", "123"]`. */
function subscribe(notify: () => void): () => void {
  window.addEventListener("hashchange", notify);
  return () => window.removeEventListener("hashchange", notify);
}

function getHash(): string {
  return window.location.hash;
}

export function useRoute(): string[] {
  const hash = useSyncExternalStore(subscribe, getHash, () => "");
  return hash.replace(/^#\/?/, "").split("/").filter(Boolean);
}

export function href(...parts: string[]): string {
  return "#/" + parts.map(encodeURIComponent).join("/");
}

export function navigate(...parts: string[]): void {
  window.location.hash = href(...parts);
}
