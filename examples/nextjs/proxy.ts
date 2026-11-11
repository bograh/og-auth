import { authMiddleware } from "@og-auth/nextjs/server";

// Signed-out visitors to anything but these go to /sign-in?redirect_url=…
// API routes check their own requests with withAuth, answering 401 rather
// than redirecting.
export default authMiddleware({ publicRoutes: ["/", "/api"] });

export const config = { matcher: ["/((?!_next/|favicon.ico).*)"] };
