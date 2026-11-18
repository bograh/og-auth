/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** The Og-Auth server. Default http://localhost:8080. */
  readonly VITE_OGAUTH_ISSUER?: string;
  /** The Acme Tasks app's ID. */
  readonly VITE_OGAUTH_APP_ID?: string;
  /** The Acme Tasks API: Node (8091, default) or Python (8092). */
  readonly VITE_API_URL?: string;
}
