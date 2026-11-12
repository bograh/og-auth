import { useState } from "react";

/**
 * The server's slug rules, for a live preview: lower-case ASCII letters and
 * digits joined by single hyphens, accents dropped, at most 63 characters.
 */
export function slugify(name: string): string {
  return name
    .normalize("NFKD")
    .replace(/\p{Mn}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+/, "")
    .slice(0, 63)
    .replace(/-+$/, "");
}

/**
 * Name and slug fields where the slug follows the name until the person
 * edits it. `body` leaves the slug out when it was never edited, so the
 * server picks a free one (adding -2, -3, … if the plain one is taken).
 */
export function useNameAndSlug() {
  const [name, setName] = useState("");
  const [custom, setCustom] = useState<string | null>(null);
  const slug = custom ?? slugify(name);
  return {
    name,
    slug,
    edited: custom !== null,
    setName,
    setSlug: (v: string) => setCustom(v),
    reset: () => {
      setName("");
      setCustom(null);
    },
    body: () => (custom ? { name, slug: custom } : { name }),
  };
}
