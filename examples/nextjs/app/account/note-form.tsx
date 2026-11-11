"use client";

import { useState } from "react";

/** Posts to a route handler protected by withAuth, with the session cookie. */
export function NoteForm() {
  const [result, setResult] = useState("");
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const text = new FormData(e.currentTarget).get("note");
        void fetch("/api/notes", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) })
          .then(async (res) => setResult(res.ok ? `Saved for ${((await res.json()) as { owner: string }).owner}` : `Refused (${res.status})`));
      }}
    >
      <label>
        Note <input name="note" required />
      </label>
      <button type="submit">Save note</button>
      <p role="status">{result}</p>
    </form>
  );
}
