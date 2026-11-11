import { withAuth } from "@og-auth/nextjs/server";

// Cookie-authenticated POSTs must come from this site (CSRF protection).
export const POST = withAuth(async (req, { auth }) => {
  const { text } = (await req.json()) as { text?: string };
  return Response.json({ owner: auth.sub, text: text ?? "" });
});
