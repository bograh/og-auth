import { useState } from "react";

export type Theme = "system" | "light" | "dark";
const KEY = "ogauth.dashboard.theme";

function stored(): Theme {
  try {
    const v = localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system";
  }
}

function apply(theme: Theme) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}

/** Applies the saved theme; called before the first render so there's no flash. */
export function applyStoredTheme() {
  apply(stored());
}

/** The theme choice: follow the system, or force light or dark. Remembered per browser. */
export function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(stored);
  return [
    theme,
    (t) => {
      setTheme(t);
      apply(t);
      try {
        if (t === "system") localStorage.removeItem(KEY);
        else localStorage.setItem(KEY, t);
      } catch {
        // Storage blocked: the choice lasts for this page only.
      }
    },
  ];
}
