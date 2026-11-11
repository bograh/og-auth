/**
 * @og-auth/node — server-side SDK for Og-Auth.
 *
 * Verification uses only Web Crypto, so it runs on Node 20+, Bun, Deno and
 * edge runtimes (Vercel, Cloudflare Workers).
 */
export { createVerifier, OgAuthVerifyError, Verifier } from "./verifier";
export type { Claims, VerifierOptions } from "./verifier";
export {
  authenticate,
  expressAuth,
  fastifyAuth,
  honoAuth,
  problemBody,
  requireMFA,
  requirePermission,
  requireRecentAuth,
  requireRole,
  requireScope,
} from "./middleware";
export type { AuthFailure, Check } from "./middleware";
export { AdminClient, OgAuthAdminError } from "./admin";
export type { AdminClientOptions, Project, Session, User } from "./admin";
export { OgAuthWebhookError, verifyWebhook } from "./webhook";
export type { WebhookEvent } from "./webhook";
