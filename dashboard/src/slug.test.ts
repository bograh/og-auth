import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { slugify, useNameAndSlug } from "./slug";

describe("slugify", () => {
  it("matches the server's rules", () => {
    expect(slugify("Acme Inc.")).toBe("acme-inc");
    expect(slugify("  Café Zürich & Co ")).toBe("cafe-zurich-co");
    expect(slugify("株式会社")).toBe("");
    expect(slugify("ab".repeat(40))).toBe("ab".repeat(31) + "a");
  });
});

describe("useNameAndSlug", () => {
  it("follows the name until edited, and leaves an unedited slug to the server", () => {
    const { result } = renderHook(() => useNameAndSlug());
    act(() => result.current.setName("Acme Inc."));
    expect(result.current.slug).toBe("acme-inc");
    expect(result.current.body()).toEqual({ name: "Acme Inc." });

    act(() => result.current.setSlug("acme"));
    act(() => result.current.setName("Acme Incorporated"));
    expect(result.current.slug).toBe("acme");
    expect(result.current.body()).toEqual({ name: "Acme Incorporated", slug: "acme" });

    act(() => result.current.reset());
    expect(result.current.slug).toBe("");
    expect(result.current.edited).toBe(false);
  });
});
