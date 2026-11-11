import { getAuth } from "@og-auth/nextjs/server";
import { redirect } from "next/navigation";

import { NoteForm } from "./note-form";

// Rendered on the server for each request, from the session cookie.
export const dynamic = "force-dynamic";

export default async function Account() {
  const auth = await getAuth();
  if (!auth) redirect("/sign-in?redirect_url=/account");
  return (
    <main>
      <h1>Your account</h1>
      <p>
        Signed in on the server as <code data-testid="user-id">{auth.sub}</code>, with {auth.amr.join(", ")}.
      </p>
      <NoteForm />
    </main>
  );
}
