import { en, type Appearance, type Localization } from "@og-auth/react";

/** An app's appearance as the server publishes it (GAP-031). */
export interface PublicAppearance {
  logo_url?: string;
  color_primary?: string;
  color_primary_text?: string;
  color_background?: string;
  locale?: string;
  strings?: Record<string, string>;
}

export interface Brand {
  appearance: Appearance;
  localization: Localization;
  logo?: string;
  background?: string;
  locale?: string;
}

/**
 * Turns the published appearance into provider props. Texts replace the
 * English ones by key; for texts that take values ({1}, {2}…) the template
 * becomes a function. Unknown keys are ignored.
 */
export function toBrand(a: PublicAppearance | undefined): Brand {
  const variables: NonNullable<Appearance["variables"]> = {};
  if (a?.color_primary) variables.colorPrimary = a.color_primary;
  if (a?.color_primary_text) variables.colorPrimaryText = a.color_primary_text;
  const localization: Record<string, unknown> = {};
  for (const [key, template] of Object.entries(a?.strings ?? {})) {
    const base = (en as Record<string, unknown>)[key];
    if (typeof base === "string") localization[key] = template;
    else if (typeof base === "function") {
      localization[key] = (...args: unknown[]) => template.replace(/\{(\d+)\}/g, (_, n: string) => String(args[Number(n) - 1] ?? ""));
    }
  }
  variables.fontFamily = '"Instrument Sans Variable", system-ui, -apple-system, "Segoe UI", sans-serif';
  return {
    // Follow the visitor's light or dark setting, unless the app chose its
    // own background, which the defaults must then sit on.
    appearance: { variables, theme: a?.color_background ? "light" : "auto" },
    localization: localization as Localization,
    ...(a?.logo_url ? { logo: a.logo_url } : {}),
    ...(a?.color_background ? { background: a.color_background } : {}),
    ...(a?.locale ? { locale: a.locale } : {}),
  };
}
